import Foundation

// MARK: - DNS Wire Constants

public enum DNSRecordType: UInt16, Sendable {
    case a = 1
    case ns = 2
    case soa = 6
    case ptr = 12
    case aaaa = 28
    case opt = 41
    case svcb = 64
    case https = 65
    case any = 255
}

public enum DNSRCode: UInt16, Sendable {
    case noError = 0
    case formErr = 1
    case servFail = 2
    case nxDomain = 3
    case notImp = 4
    case refused = 5
    case badVers = 16
}

public struct DNSQuestion: Hashable, Sendable {
    public let rawQNameWire: [UInt8] // preserved verbatim for 0x20 casing echo
    public let normalizedName: String // lowercase, no trailing dot
    public let qtype: UInt16
    public let qclass: UInt16
}

public struct DNSEDNSOption: Hashable, Sendable {
    public let udpPayloadSize: UInt16
    public let version: UInt8
    public let doBit: Bool
}

public struct DNSParsedQuery: Hashable, Sendable {
    public let txID: UInt16
    public let opcode: UInt8
    public let rd: Bool
    public let qdCount: UInt16
    public let question: DNSQuestion?
    public let edns: DNSEDNSOption?
    public let rawQuestionBytes: [UInt8]
}

// MARK: - Authoritative Zone Snapshot

public struct MagicDNSZone: Sendable {
    public let suffix: String // validated, lowercase, no trailing dot (e.g. "tail123456.ts.net")
    public let records: [String: (ipv4: [IPv4Address], ipv6: [IPv6Address])]
    public let updatedAt: Date

    public init(
        suffix: String,
        records: [String: (ipv4: [IPv4Address], ipv6: [IPv6Address])],
        updatedAt: Date = Date()
    ) {
        self.suffix = suffix
        self.records = records
        self.updatedAt = updatedAt
    }

    public static func from(snapshot: TailscaleSnapshot) -> MagicDNSZone? {
        guard snapshot.backendState == "Running",
              snapshot.magicDNSEnabled,
              let suffix = snapshot.magicDNSSuffix else {
            return nil
        }
        var map: [String: (ipv4: [IPv4Address], ipv6: [IPv6Address])] = [:]
        for node in snapshot.allNodes {
            // Serve FQDNs inside this tailnet suffix only.
            guard node.fqdn == suffix || node.fqdn.hasSuffix(".\(suffix)") else { continue }
            var existing = map[node.fqdn] ?? ([], [])
            for ip4 in node.ipv4 where !existing.ipv4.contains(ip4) {
                existing.ipv4.append(ip4)
            }
            for ip6 in node.ipv6 where !existing.ipv6.contains(ip6) {
                existing.ipv6.append(ip6)
            }
            map[node.fqdn] = existing
        }
        return MagicDNSZone(suffix: suffix, records: map, updatedAt: snapshot.capturedAt)
    }

    public func isInZone(_ normalizedName: String) -> Bool {
        normalizedName == suffix || normalizedName.hasSuffix(".\(suffix)")
    }
}

// MARK: - Strict RFC 1035 + RFC 6891 Wire Codec & Responder

public enum DNSWire {
    public static let maxUDPPayloadSize: UInt16 = 1232
    public static let maxTCPMessageSize: Int = 4096
    public static let maxCompressionJumps: Int = 16
    public static let maxLabelLength: Int = 63
    public static let maxNameLength: Int = 255
    public static let recordTTL: UInt32 = 30
    public static let negativeSOAMinTTL: UInt32 = 5

    public enum ParseResult: Sendable {
        case drop // e.g., QR=1 response packet or <12 bytes
        case formErr(txID: UInt16, rd: Bool)
        case parsed(DNSParsedQuery)
    }

    /// Strictly bounds-checked RFC 1035 + RFC 6891 DNS query parser.
    /// Zero panics on arbitrary/fuzz input; rejects compression loops and out-of-bounds offsets.
    public static func parseQuery(_ data: Data) -> ParseResult {
        let bytes = Array(data)
        guard bytes.count >= 12 else { return .drop }

        let txID = readUInt16(bytes, at: 0)
        let flags = readUInt16(bytes, at: 2)
        let qr = (flags & 0x8000) != 0
        if qr { return .drop } // Never respond to a response (prevents reflection loops).

        let opcode = UInt8((flags >> 11) & 0x0F)
        let rd = (flags & 0x0100) != 0
        let qdCount = readUInt16(bytes, at: 4)
        let anCount = readUInt16(bytes, at: 6)
        let nsCount = readUInt16(bytes, at: 8)
        let arCount = readUInt16(bytes, at: 10)

        if qdCount != 1 {
            return .parsed(DNSParsedQuery(
                txID: txID,
                opcode: opcode,
                rd: rd,
                qdCount: qdCount,
                question: nil,
                edns: nil,
                rawQuestionBytes: []
            ))
        }

        // Parse QNAME.
        guard let (name, qnameEnd) = decodeName(bytes, startOffset: 12) else {
            return .formErr(txID: txID, rd: rd)
        }
        guard qnameEnd + 4 <= bytes.count else {
            return .formErr(txID: txID, rd: rd)
        }

        let qtype = readUInt16(bytes, at: qnameEnd)
        let qclass = readUInt16(bytes, at: qnameEnd + 2)
        let rawQuestionBytes = Array(bytes[12..<(qnameEnd + 4)])

        // Re-encode uncompressed wire QNAME preserving raw case for clean echoing if compressed.
        guard let rawQNameWire = encodeRawCasePreservingName(bytes, startOffset: 12) else {
            return .formErr(txID: txID, rd: rd)
        }

        let question = DNSQuestion(
            rawQNameWire: rawQNameWire,
            normalizedName: name,
            qtype: qtype,
            qclass: qclass
        )

        // Skip Answer + Authority sections if present, then inspect Additional for EDNS0 OPT (type 41).
        var cursor = qnameEnd + 4
        let skipCount = Int(anCount) + Int(nsCount)
        for _ in 0..<skipCount {
            guard let next = skipRR(bytes, offset: cursor) else {
                return .formErr(txID: txID, rd: rd)
            }
            cursor = next
        }

        var edns: DNSEDNSOption? = nil
        for _ in 0..<Int(arCount) {
            guard let (_, rrNameEnd) = decodeName(bytes, startOffset: cursor),
                  rrNameEnd + 10 <= bytes.count else {
                return .formErr(txID: txID, rd: rd)
            }
            let rrType = readUInt16(bytes, at: rrNameEnd)
            let rrClass = readUInt16(bytes, at: rrNameEnd + 2)
            let rrTTL = readUInt32(bytes, at: rrNameEnd + 4)
            let rdLen = Int(readUInt16(bytes, at: rrNameEnd + 8))
            let rdataEnd = rrNameEnd + 10 + rdLen
            guard rdataEnd <= bytes.count else {
                return .formErr(txID: txID, rd: rd)
            }
            if rrType == DNSRecordType.opt.rawValue {
                // RFC 6891 §6.1.2: OPT owner name MUST be root ("") and at most one OPT RR per message.
                guard let (rrOwner, _) = decodeName(bytes, startOffset: cursor),
                      rrOwner.isEmpty,
                      edns == nil else {
                    return .formErr(txID: txID, rd: rd)
                }
                let version = UInt8((rrTTL >> 16) & 0xFF)
                let doBit = (rrTTL & 0x0000_8000) != 0
                edns = DNSEDNSOption(udpPayloadSize: rrClass, version: version, doBit: doBit)
            }
            cursor = rdataEnd
        }

        return .parsed(DNSParsedQuery(
            txID: txID,
            opcode: opcode,
            rd: rd,
            qdCount: qdCount,
            question: question,
            edns: edns,
            rawQuestionBytes: rawQuestionBytes
        ))
    }

    /// Answers a parsed query authoritatively against `zone`, enforcing EDNS0, stale-map SERVFAIL,
    /// HTTPS/SVCB NODATA+SOA, out-of-zone REFUSED, and UDP TC=1 truncation.
    public static func respond(
        to queryData: Data,
        zone: MagicDNSZone?,
        isTCP: Bool,
        now: Date = Date(),
        staleThreshold: TimeInterval = 300
    ) -> (reply: Data, wasInZoneNXDomain: Bool)? {
        switch parseQuery(queryData) {
        case .drop:
            return nil
        case .formErr(let txID, let rd):
            return (encodeEmptyReply(txID: txID, rd: rd, rcode: .formErr, aa: false, questionWire: nil, includeEDNS: false), false)
        case .parsed(let q):
            let includeEDNS = q.edns != nil
            let maxUDP: Int = {
                guard let edns = q.edns else { return 512 }
                return Int(min(max(edns.udpPayloadSize, 512), maxUDPPayloadSize))
            }()

            // Check OPCODE and QDCOUNT first (echoing query OPCODE on NOTIMP).
            if q.opcode != 0 {
                return (encodeEmptyReply(txID: q.txID, opcode: q.opcode, rd: q.rd, rcode: .notImp, aa: false, questionWire: nil, includeEDNS: includeEDNS), false)
            }
            guard q.qdCount == 1, let question = q.question else {
                return (encodeEmptyReply(txID: q.txID, rd: q.rd, rcode: .formErr, aa: false, questionWire: nil, includeEDNS: includeEDNS), false)
            }

            let qSection = question.rawQNameWire + uint16Bytes(question.qtype) + uint16Bytes(question.qclass)

            // RFC 6891 §6.1.3: EDNS version != 0 MUST return BADVERS (16).
            if let edns = q.edns, edns.version != 0 {
                return (encodeEmptyReply(txID: q.txID, rd: q.rd, rcode: .badVers, aa: false, questionWire: qSection, includeEDNS: true), false)
            }

            // No zone loaded yet -> SERVFAIL.
            guard let zone else {
                return (encodeEmptyReply(txID: q.txID, rd: q.rd, rcode: .servFail, aa: false, questionWire: qSection, includeEDNS: includeEDNS), false)
            }

            // Out-of-zone queries (including _dns.resolver.arpa DDR SVCB) -> REFUSED.
            guard zone.isInZone(question.normalizedName) else {
                return (encodeEmptyReply(txID: q.txID, rd: q.rd, rcode: .refused, aa: false, questionWire: qSection, includeEDNS: includeEDNS), false)
            }

            // Stale map beyond grace threshold -> SERVFAIL (never hang).
            if now.timeIntervalSince(zone.updatedAt) > staleThreshold {
                return (encodeEmptyReply(txID: q.txID, rd: q.rd, rcode: .servFail, aa: false, questionWire: qSection, includeEDNS: includeEDNS), false)
            }

            // Only IN (1) or ANY (255) class supported.
            if question.qclass != 1 && question.qclass != 255 {
                return (encodeEmptyReply(txID: q.txID, rd: q.rd, rcode: .refused, aa: true, questionWire: qSection, includeEDNS: includeEDNS), false)
            }

            var answers: [[UInt8]] = []
            var authorities: [[UInt8]] = []
            var rcode: DNSRCode = .noError
            var wasNXDomain = false

            let isApex = (question.normalizedName == zone.suffix)
            let record = zone.records[question.normalizedName]

            if isApex {
                if question.qtype == DNSRecordType.soa.rawValue || question.qtype == DNSRecordType.any.rawValue {
                    answers.append(encodeSOARR(zoneSuffix: zone.suffix))
                }
                if question.qtype == DNSRecordType.ns.rawValue || question.qtype == DNSRecordType.any.rawValue {
                    answers.append(encodeNSRR(zoneSuffix: zone.suffix))
                }
                if let record {
                    if question.qtype == DNSRecordType.a.rawValue || question.qtype == DNSRecordType.any.rawValue {
                        for ip4 in record.ipv4 {
                            answers.append(encodeARR(ownerWire: question.rawQNameWire, ip: ip4, ttl: recordTTL))
                        }
                    }
                    if question.qtype == DNSRecordType.aaaa.rawValue || question.qtype == DNSRecordType.any.rawValue {
                        for ip6 in record.ipv6 {
                            answers.append(encodeAAAARR(ownerWire: question.rawQNameWire, ip: ip6, ttl: recordTTL))
                        }
                    }
                }
                if answers.isEmpty {
                    authorities.append(encodeSOARR(zoneSuffix: zone.suffix))
                }
            } else if let record {
                if question.qtype == DNSRecordType.a.rawValue || question.qtype == DNSRecordType.any.rawValue {
                    for ip4 in record.ipv4 {
                        answers.append(encodeARR(ownerWire: question.rawQNameWire, ip: ip4, ttl: recordTTL))
                    }
                }
                if question.qtype == DNSRecordType.aaaa.rawValue || question.qtype == DNSRecordType.any.rawValue {
                    for ip6 in record.ipv6 {
                        answers.append(encodeAAAARR(ownerWire: question.rawQNameWire, ip: ip6, ttl: recordTTL))
                    }
                }
                // NODATA + synthetic SOA for HTTPS (65), SVCB (64), missing AAAA/A, or other RR types.
                if answers.isEmpty {
                    authorities.append(encodeSOARR(zoneSuffix: zone.suffix))
                }
            } else {
                // Unknown host inside <tailnet>.ts.net -> NXDOMAIN + synthetic SOA.
                rcode = .nxDomain
                wasNXDomain = true
                authorities.append(encodeSOARR(zoneSuffix: zone.suffix))
            }

            let full = assembleMessage(
                txID: q.txID,
                rd: q.rd,
                aa: true,
                tc: false,
                rcode: rcode,
                questionWire: qSection,
                answers: answers,
                authorities: authorities,
                includeEDNS: includeEDNS
            )

            if !isTCP && full.count > maxUDP {
                let truncated = assembleMessage(
                    txID: q.txID,
                    rd: q.rd,
                    aa: true,
                    tc: true,
                    rcode: rcode,
                    questionWire: qSection,
                    answers: [],
                    authorities: [],
                    includeEDNS: includeEDNS
                )
                return (truncated, wasNXDomain)
            }

            return (full, wasNXDomain)
        }
    }

    // MARK: - Health Probe Builders

    public static func buildSOAProbeQuery(txID: UInt16, suffix: String) -> Data {
        let qname = encodeDomainName(suffix)
        var msg: [UInt8] = []
        msg += uint16Bytes(txID)
        msg += uint16Bytes(0x0100) // standard query, RD=1
        msg += uint16Bytes(1)      // QDCOUNT=1
        msg += uint16Bytes(0)      // ANCOUNT=0
        msg += uint16Bytes(0)      // NSCOUNT=0
        msg += uint16Bytes(1)      // ARCOUNT=1 (EDNS0)
        msg += qname
        msg += uint16Bytes(DNSRecordType.soa.rawValue)
        msg += uint16Bytes(1)      // IN
        msg += encodeEDNS0OPT(extRCode: 0)
        return Data(msg)
    }

    /// Verifies that an SOA response matches `expectedTxID`, has RCODE=NOERROR, AA=1,
    /// and carries TwinTailed's distinct synthetic SOA MNAME (`ns1.twintailed.internal`).
    public static func verifySOAProbeResponse(_ data: Data, expectedTxID: UInt16) -> Bool {
        let bytes = Array(data)
        guard bytes.count >= 12 else { return false }
        let txID = readUInt16(bytes, at: 0)
        let flags = readUInt16(bytes, at: 2)
        guard txID == expectedTxID else { return false }
        guard (flags & 0x8000) != 0 else { return false } // QR=1
        guard (flags & 0x0400) != 0 else { return false } // AA=1
        guard (flags & 0x000F) == 0 else { return false } // NOERROR

        let qdCount = Int(readUInt16(bytes, at: 4))
        let anCount = Int(readUInt16(bytes, at: 6))
        guard qdCount == 1, anCount >= 1 else { return false }

        guard let (_, qEnd) = decodeName(bytes, startOffset: 12), qEnd + 4 <= bytes.count else {
            return false
        }
        var cursor = qEnd + 4
        for _ in 0..<anCount {
            guard let (_, rrNameEnd) = decodeName(bytes, startOffset: cursor),
                  rrNameEnd + 10 <= bytes.count else { return false }
            let rrType = readUInt16(bytes, at: rrNameEnd)
            let rrClass = readUInt16(bytes, at: rrNameEnd + 2)
            let rdLen = Int(readUInt16(bytes, at: rrNameEnd + 8))
            let rdataStart = rrNameEnd + 10
            let rdataEnd = rdataStart + rdLen
            guard rdataEnd <= bytes.count else { return false }

            if rrType == DNSRecordType.soa.rawValue && rrClass == 1 {
                if let (mname, nextOff) = decodeName(bytes, startOffset: rdataStart), nextOff <= rdataEnd {
                    let expected = TwinTailedConstants.syntheticSOAMName.dropLast().lowercased()
                    if mname == expected { return true }
                }
            }
            cursor = rdataEnd
        }
        return false
    }

    // MARK: - Wire Encoding Helpers

    private static func encodeEmptyReply(
        txID: UInt16,
        opcode: UInt8 = 0,
        rd: Bool,
        rcode: DNSRCode,
        aa: Bool,
        questionWire: [UInt8]?,
        includeEDNS: Bool
    ) -> Data {
        assembleMessage(
            txID: txID,
            opcode: opcode,
            rd: rd,
            aa: aa,
            tc: false,
            rcode: rcode,
            questionWire: questionWire,
            answers: [],
            authorities: [],
            includeEDNS: includeEDNS
        )
    }

    private static func assembleMessage(
        txID: UInt16,
        opcode: UInt8 = 0,
        rd: Bool,
        aa: Bool,
        tc: Bool,
        rcode: DNSRCode,
        questionWire: [UInt8]?,
        answers: [[UInt8]],
        authorities: [[UInt8]],
        includeEDNS: Bool
    ) -> Data {
        let lowRCode = rcode.rawValue & 0x000F
        let extRCode = UInt8((rcode.rawValue >> 4) & 0xFF)
        var flags: UInt16 = 0x8000 | (UInt16(opcode & 0x0F) << 11) | lowRCode // QR=1, RA=0, AD=0, CD=0
        if aa { flags |= 0x0400 }
        if tc { flags |= 0x0200 }
        if rd { flags |= 0x0100 }

        var out: [UInt8] = []
        out.reserveCapacity(256)
        out += uint16Bytes(txID)
        out += uint16Bytes(flags)
        out += uint16Bytes(questionWire == nil ? 0 : 1)
        out += uint16Bytes(UInt16(answers.count))
        out += uint16Bytes(UInt16(authorities.count))
        out += uint16Bytes(includeEDNS ? 1 : 0)

        if let q = questionWire { out += q }
        for a in answers { out += a }
        for au in authorities { out += au }
        if includeEDNS {
            out += encodeEDNS0OPT(extRCode: extRCode)
        }
        return Data(out)
    }

    private static func encodeEDNS0OPT(extRCode: UInt8) -> [UInt8] {
        // Root label (0x00), TYPE=OPT(41), CLASS=UDP payload(1232), TTL=(extRCode<<24 | ver=0 | DO=0), RDLEN=0
        [
            0x00,
            0x00, 0x29,
            UInt8((maxUDPPayloadSize >> 8) & 0xFF), UInt8(maxUDPPayloadSize & 0xFF),
            extRCode, 0x00, 0x00, 0x00,
            0x00, 0x00
        ]
    }

    private static func encodeARR(ownerWire: [UInt8], ip: IPv4Address, ttl: UInt32) -> [UInt8] {
        var out = ownerWire
        out += uint16Bytes(DNSRecordType.a.rawValue)
        out += uint16Bytes(1) // IN
        out += uint32Bytes(ttl)
        out += uint16Bytes(4)
        out += ip.wireBytes
        return out
    }

    private static func encodeAAAARR(ownerWire: [UInt8], ip: IPv6Address, ttl: UInt32) -> [UInt8] {
        var out = ownerWire
        out += uint16Bytes(DNSRecordType.aaaa.rawValue)
        out += uint16Bytes(1) // IN
        out += uint32Bytes(ttl)
        out += uint16Bytes(16)
        out += ip.bytes
        return out
    }

    private static func encodeNSRR(zoneSuffix: String) -> [UInt8] {
        let rdata = encodeDomainName(TwinTailedConstants.syntheticSOAMName)
        var out = encodeDomainName(zoneSuffix)
        out += uint16Bytes(DNSRecordType.ns.rawValue)
        out += uint16Bytes(1)
        out += uint32Bytes(recordTTL)
        out += uint16Bytes(UInt16(rdata.count))
        out += rdata
        return out
    }

    private static func encodeSOARR(zoneSuffix: String) -> [UInt8] {
        var rdata: [UInt8] = []
        rdata += encodeDomainName(TwinTailedConstants.syntheticSOAMName)
        rdata += encodeDomainName(TwinTailedConstants.syntheticSOARName)
        rdata += uint32Bytes(1)                  // serial
        rdata += uint32Bytes(60)                 // refresh
        rdata += uint32Bytes(15)                 // retry
        rdata += uint32Bytes(3600)               // expire
        rdata += uint32Bytes(negativeSOAMinTTL)  // minimum (negative cache TTL)

        var out = encodeDomainName(zoneSuffix)
        out += uint16Bytes(DNSRecordType.soa.rawValue)
        out += uint16Bytes(1)
        out += uint32Bytes(negativeSOAMinTTL)
        out += uint16Bytes(UInt16(rdata.count))
        out += rdata
        return out
    }

    public static func encodeDomainName(_ name: String) -> [UInt8] {
        var trimmed = name
        if trimmed.hasSuffix(".") { trimmed.removeLast() }
        if trimmed.isEmpty { return [0x00] }
        var out: [UInt8] = []
        for label in trimmed.split(separator: ".") {
            let utf8 = Array(label.utf8)
            out.append(UInt8(min(utf8.count, maxLabelLength)))
            out.append(contentsOf: utf8.prefix(maxLabelLength))
        }
        out.append(0x00)
        return out
    }

    // MARK: - Safe Name Decoding (Compression-Loop Proof)

    private static func decodeName(_ bytes: [UInt8], startOffset: Int) -> (String, Int)? {
        guard let (labels, nextOffset) = readLabels(bytes, startOffset: startOffset) else {
            return nil
        }
        let joined = labels.map { String(decoding: $0, as: UTF8.self).lowercased() }.joined(separator: ".")
        return (joined, nextOffset)
    }

    private static func encodeRawCasePreservingName(_ bytes: [UInt8], startOffset: Int) -> [UInt8]? {
        guard let (labels, _) = readLabels(bytes, startOffset: startOffset) else {
            return nil
        }
        var out: [UInt8] = []
        for l in labels {
            out.append(UInt8(l.count))
            out.append(contentsOf: l)
        }
        out.append(0x00)
        return out
    }

    private static func readLabels(_ bytes: [UInt8], startOffset: Int) -> ([[UInt8]], Int)? {
        var labels: [[UInt8]] = []
        var pos = startOffset
        var jumped = false
        var endAfterFirstJump = startOffset
        var jumps = 0
        var visited = Set<Int>()
        var totalWireLen = 0

        while pos < bytes.count {
            if !visited.insert(pos).inserted {
                return nil // Compression pointer cycle detected.
            }
            let lenByte = bytes[pos]
            if lenByte == 0 {
                if !jumped {
                    endAfterFirstJump = pos + 1
                }
                totalWireLen += 1
                guard totalWireLen <= maxNameLength else { return nil }
                return (labels, endAfterFirstJump)
            }
            let topBits = lenByte & 0xC0
            if topBits == 0xC0 {
                guard pos + 1 < bytes.count else { return nil }
                jumps += 1
                guard jumps <= maxCompressionJumps else { return nil }
                let ptr = (Int(lenByte & 0x3F) << 8) | Int(bytes[pos + 1])
                guard ptr < bytes.count else { return nil }
                if !jumped {
                    endAfterFirstJump = pos + 2
                    jumped = true
                }
                pos = ptr
            } else if topBits == 0x00 {
                let l = Int(lenByte)
                guard l <= maxLabelLength, pos + 1 + l <= bytes.count else { return nil }
                totalWireLen += 1 + l
                guard totalWireLen <= maxNameLength else { return nil }
                labels.append(Array(bytes[(pos + 1)..<(pos + 1 + l)]))
                pos += 1 + l
            } else {
                return nil // Reserved label type (01 or 10).
            }
        }
        return nil // Missing terminating zero label.
    }

    private static func skipRR(_ bytes: [UInt8], offset: Int) -> Int? {
        guard let (_, nameEnd) = decodeName(bytes, startOffset: offset),
              nameEnd + 10 <= bytes.count else { return nil }
        let rdLen = Int(readUInt16(bytes, at: nameEnd + 8))
        let end = nameEnd + 10 + rdLen
        guard end <= bytes.count else { return nil }
        return end
    }

    private static func readUInt16(_ b: [UInt8], at i: Int) -> UInt16 {
        (UInt16(b[i]) << 8) | UInt16(b[i + 1])
    }

    private static func readUInt32(_ b: [UInt8], at i: Int) -> UInt32 {
        (UInt32(b[i]) << 24) | (UInt32(b[i + 1]) << 16) | (UInt32(b[i + 2]) << 8) | UInt32(b[i + 3])
    }

    private static func uint16Bytes(_ v: UInt16) -> [UInt8] {
        [UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    }

    private static func uint32Bytes(_ v: UInt32) -> [UInt8] {
        [
            UInt8((v >> 24) & 0xFF),
            UInt8((v >> 16) & 0xFF),
            UInt8((v >> 8) & 0xFF),
            UInt8(v & 0xFF)
        ]
    }
}
