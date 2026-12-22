import Darwin
import Foundation
import IOKit
import IOKit.pwr_mgt
import SystemConfiguration

/// Public SystemConfiguration (SCDynamicStore) + getifaddrs() network state provider.
/// Zero private Apple SPIs (no <dnsinfo.h> / dns_configuration_copy).
public final class SystemNetworkStateProvider: NetworkStateProviding, @unchecked Sendable {
    public init() {}

    public func snapshot() -> GlobalNetworkSnapshot {
        let store = SCDynamicStoreCreate(nil, "dev.twintailed.snapshot" as CFString, nil, nil)
        let interfaces = Self.readInterfaces()

        guard let store else {
            return GlobalNetworkSnapshot(
                primaryInterface: nil,
                primaryServiceID: nil,
                globalDNSServers: [],
                globalDNSInterfaceIndex: nil,
                services: [],
                interfaces: interfaces,
                consoleUser: Self.readConsoleUser(store: nil)
            )
        }

        let globalIPv4 = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any]
        let globalDNS = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any]

        let primaryInterface = globalIPv4?["PrimaryInterface"] as? String
        let primaryServiceID = globalIPv4?["PrimaryService"] as? String
        let globalDNSServers = Self.parseIPv4Array(globalDNS?["ServerAddresses"])
        let globalDNSIfIndex: UInt32? = {
            if let num = globalDNS?["__IF_INDEX__"] as? NSNumber {
                let val = num.int64Value
                return val > 0 ? UInt32(val) : nil
            }
            return nil
        }()

        // Enumerate runtime State:/Network/Service/*/DNS keys (NEVER Setup: or scutil --nc).
        let dnsKeyPattern = "State:/Network/Service/[^/]+/DNS" as CFString
        let matchedKeys = (SCDynamicStoreCopyKeyList(store, dnsKeyPattern) as? [String]) ?? []

        var services: [ServiceNetworkState] = []
        for dnsKey in matchedKeys.sorted() {
            let parts = dnsKey.split(separator: "/")
            guard parts.count == 5 else { continue }
            let uuid = String(parts[3])

            let dnsDict = SCDynamicStoreCopyValue(store, dnsKey as CFString) as? [String: Any]
            let ipv4Key = "State:/Network/Service/\(uuid)/IPv4" as CFString
            let ipv4Dict = SCDynamicStoreCopyValue(store, ipv4Key) as? [String: Any]

            let dnsServers = Self.parseIPv4Array(dnsDict?["ServerAddresses"])
            let ifName = (ipv4Dict?["InterfaceName"] as? String) ?? (dnsDict?["InterfaceName"] as? String)
            let ipv4Addrs = Self.parseIPv4Array(ipv4Dict?["Addresses"])

            var addRouteDests: [IPv4Address] = []
            if let addRoutes = ipv4Dict?["AdditionalRoutes"] as? [[String: Any]] {
                for r in addRoutes {
                    if let destStr = r["DestinationAddress"] as? String,
                       let dest = IPv4Address(string: destStr) {
                        addRouteDests.append(dest)
                    }
                }
            }

            services.append(ServiceNetworkState(
                serviceID: uuid,
                interfaceName: ifName,
                ipv4Addresses: ipv4Addrs,
                dnsServers: dnsServers,
                additionalRouteDestinations: addRouteDests
            ))
        }

        let consoleUser = Self.readConsoleUser(store: store)
        return GlobalNetworkSnapshot(
            primaryInterface: primaryInterface,
            primaryServiceID: primaryServiceID,
            globalDNSServers: globalDNSServers,
            globalDNSInterfaceIndex: globalDNSIfIndex,
            services: services,
            interfaces: interfaces,
            consoleUser: consoleUser
        )
    }

    public static func readConsoleUser(store: SCDynamicStore?) -> String? {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard let cfName = SCDynamicStoreCopyConsoleUser(store, &uid, &gid) else { return nil }
        let name = cfName as String
        if name.isEmpty || name == "loginwindow" { return nil }
        return name
    }

    public static func readConsoleUserUID() -> uid_t? {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard let cfName = SCDynamicStoreCopyConsoleUser(nil, &uid, &gid) else { return nil }
        let name = cfName as String
        if name.isEmpty || name == "loginwindow" { return nil }
        return uid
    }

    public static func readInterfaces() -> [NetworkInterfaceInfo] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return [] }
        defer { freeifaddrs(ifaddrPtr) }

        struct Builder {
            var index: UInt32
            var isUp: Bool
            var isRunning: Bool
            var addrs: [IPv4Address]
        }

        var byName: [String: Builder] = [:]
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let node = cur {
            let ifa = node.pointee
            let name = String(cString: ifa.ifa_name)
            let flags = Int32(ifa.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isRunning = (flags & IFF_RUNNING) != 0
            let idx = if_nametoindex(ifa.ifa_name)

            var b = byName[name] ?? Builder(index: idx, isUp: isUp, isRunning: isRunning, addrs: [])
            b.isUp = b.isUp || isUp
            b.isRunning = b.isRunning || isRunning
            if idx > 0 { b.index = idx }

            if let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = IPv4Address(UInt32(bigEndian: sin.sin_addr.s_addr))
                if !b.addrs.contains(ip) {
                    b.addrs.append(ip)
                }
            }

            byName[name] = b
            cur = ifa.ifa_next
        }

        return byName.keys.sorted().compactMap { name in
            guard let b = byName[name], b.index > 0 else { return nil }
            return NetworkInterfaceInfo(
                name: name,
                index: b.index,
                isUp: b.isUp,
                isRunning: b.isRunning,
                ipv4Addresses: b.addrs
            )
        }
    }

    private static func parseIPv4Array(_ raw: Any?) -> [IPv4Address] {
        guard let arr = raw as? [String] else { return [] }
        return arr.compactMap { IPv4Address(string: $0) }
    }
}

/// Retained, lock-protected callback context preventing use-after-free when SCDynamicStore
/// or IOKit callbacks race with stop()/deinit.
private final class WatcherCallbackBox: @unchecked Sendable {
    private let lock = NSLock()
    private var active = true
    private var powerRootPort: io_connect_t = 0
    private let onChange: @Sendable () -> Void

    init(onChange: @escaping @Sendable () -> Void) {
        self.onChange = onChange
    }

    func setPowerRootPort(_ port: io_connect_t) {
        lock.lock()
        powerRootPort = port
        lock.unlock()
    }

    func disableUserCallbacks() {
        lock.lock()
        active = false
        lock.unlock()
    }

    func clearAndTakePowerRootPort() -> io_connect_t {
        lock.lock()
        active = false
        let port = powerRootPort
        powerRootPort = 0
        lock.unlock()
        return port
    }

    func fireChange() {
        lock.lock()
        let isActive = active
        lock.unlock()
        if isActive { onChange() }
    }

    func handlePowerMessage(_ messageType: UInt32, argument: UnsafeMutableRawPointer?) {
        let canSleep: UInt32 = 0xE000_0270
        let willSleep: UInt32 = 0xE000_0280
        let hasPoweredOn: UInt32 = 0xE000_0300

        switch messageType {
        case canSleep, willSleep:
            // Hold lock across IOAllowPowerChange so stop() cannot close the port mid-ack,
            // and allow sleep immediately so lid-close never stalls for 30s.
            lock.lock()
            let port = powerRootPort
            if port != 0 {
                IOAllowPowerChange(port, Int(bitPattern: argument))
            }
            lock.unlock()
        case hasPoweredOn:
            fireChange()
        default:
            break
        }
    }
}

/// Event-driven SCDynamicStore watcher + IOKit sleep/wake monitor (UAF-safe, zero sleep-stall).
public final class SystemEventWatcher: @unchecked Sendable {
    private let lock = NSLock()
    private var store: SCDynamicStore?
    private var powerRootPort: io_connect_t = 0
    private var powerNotifyPort: IONotificationPortRef?
    private var powerNotifier: io_object_t = 0
    private var callbackBox: WatcherCallbackBox?
    private var retainedPowerBox: Unmanaged<WatcherCallbackBox>?
    private var deliveryQueue: DispatchQueue?

    public init() {}

    public func start(on queue: DispatchQueue, onChange: @escaping @Sendable () -> Void) {
        stop()

        let box = WatcherCallbackBox(onChange: onChange)

        var ctx = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(box).toOpaque(),
            retain: { ptr in
                UnsafeRawPointer(Unmanaged<WatcherCallbackBox>.fromOpaque(ptr).retain().toOpaque())
            },
            release: { ptr in
                Unmanaged<WatcherCallbackBox>.fromOpaque(ptr).release()
            },
            copyDescription: nil
        )

        let scCallback: SCDynamicStoreCallBack = { _, _, info in
            guard let info else { return }
            let box = Unmanaged<WatcherCallbackBox>.fromOpaque(info).takeUnretainedValue()
            box.fireChange()
        }

        let createdStore = SCDynamicStoreCreate(nil, "dev.twintailed.watcher" as CFString, scCallback, &ctx)
        if let s = createdStore {
            let exactKeys: [CFString] = [
                "State:/Network/Global/IPv4" as CFString,
                "State:/Network/Global/DNS" as CFString,
                "State:/Users/ConsoleUser" as CFString
            ]
            let patterns: [CFString] = [
                "State:/Network/Service/.*/DNS" as CFString,
                "State:/Network/Service/.*/IPv4" as CFString,
                "State:/Network/Interface/.*/IPv4" as CFString
            ]
            SCDynamicStoreSetNotificationKeys(s, exactKeys as CFArray, patterns as CFArray)
            SCDynamicStoreSetDispatchQueue(s, queue)
        }

        // Retain callback box for IOKit lifetime; assign powerRootPort BEFORE setting dispatch queue!
        let retained = Unmanaged.passRetained(box)
        let powerCallback: IOServiceInterestCallback = { refcon, _, messageType, messageArgument in
            guard let refcon else { return }
            let box = Unmanaged<WatcherCallbackBox>.fromOpaque(refcon).takeUnretainedValue()
            box.handlePowerMessage(messageType, argument: messageArgument)
        }

        var notifyPort: IONotificationPortRef?
        var notifier: io_object_t = 0
        let rootPort = IORegisterForSystemPower(
            retained.toOpaque(),
            &notifyPort,
            powerCallback,
            &notifier
        )

        lock.lock()
        self.callbackBox = box
        self.store = createdStore
        self.deliveryQueue = queue
        if rootPort != 0, let notifyPort {
            box.setPowerRootPort(rootPort)
            self.powerRootPort = rootPort
            self.powerNotifyPort = notifyPort
            self.powerNotifier = notifier
            self.retainedPowerBox = retained
            lock.unlock()
            // Safe: powerRootPort is already initialized before enabling GCD delivery.
            IONotificationPortSetDispatchQueue(notifyPort, queue)
        } else {
            lock.unlock()
            if rootPort != 0 {
                if notifier != 0 {
                    IODeregisterForSystemPower(&notifier)
                }
                IOServiceClose(rootPort)
            }
            retained.release()
        }
    }

    public func stop() {
        lock.lock()
        let box = callbackBox
        let s = store
        let rootPort = powerRootPort
        let notifyPort = powerNotifyPort
        var notifier = powerNotifier
        let retained = retainedPowerBox
        let q = deliveryQueue

        callbackBox = nil
        store = nil
        powerRootPort = 0
        powerNotifyPort = nil
        powerNotifier = 0
        retainedPowerBox = nil
        deliveryQueue = nil
        lock.unlock()

        box?.disableUserCallbacks()
        if let s {
            SCDynamicStoreSetDispatchQueue(s, nil)
        }
        if rootPort != 0 {
            IODeregisterForSystemPower(&notifier)
            if let notifyPort {
                IONotificationPortDestroy(notifyPort)
            }
            if let retained {
                let boxRef = retained.takeRetainedValue()
                if let q {
                    // Defer IOServiceClose + box release onto a barrier on the delivery queue so any
                    // already-queued IOKit sleep callback completes IOAllowPowerChange before close.
                    q.async(flags: .barrier) {
                        let portToClose = boxRef.clearAndTakePowerRootPort()
                        if portToClose != 0 {
                            IOServiceClose(portToClose)
                        } else {
                            IOServiceClose(rootPort)
                        }
                        withExtendedLifetime(boxRef) {}
                    }
                } else {
                    _ = boxRef.clearAndTakePowerRootPort()
                    IOServiceClose(rootPort)
                }
            } else {
                IOServiceClose(rootPort)
            }
        }
    }

    deinit {
        stop()
    }
}
