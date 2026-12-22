# TwinTailed

A zero-dependency, split-privilege macOS daemon (`twintailed`) that lets **Tailscale** and commercial VPNs (like **NordVPN** across NordLynx, NordWhisper, OpenVPN UDP/TCP, or any VPN using CGNAT DNS) coexist cleanly with **both** VPN DNS (zero ISP DNS leak) and **Tailscale MagicDNS** (`*.<tailnet>.ts.net`).

No userspace Tailscale slowdown. No SOCKS5 proxy. No Full Disk Access. No SIP changes.

## What It Solves

Running Tailscale alongside a commercial VPN on macOS fails in two ways:
1. **CGNAT DNS Black Hole:** Commercial VPNs like NordVPN (NordLynx) put their internal VPN DNS at `100.64.0.2` (inside `100.64.0.0/10`), which Tailscale's `100.64.0.0/10` route swallows.
2. **MagicDNS vs. VPN DNS Conflict:** Turning Tailscale `--accept-dns=true` hijacks global DNS (forwarding to your LAN router instead of the VPN); turning `--accept-dns=false` leaves NordVPN's port-53 filter dropping queries to `100.100.100.100:53`.

**TwinTailed** keeps `tailscale set --accept-dns=false` and solves both halves natively:
- **Root `LaunchDaemon` (`dev.twintailed.route`):** Watches macOS `SCDynamicStore` + kernel `PF_ROUTE` events and dynamically pins `/32` host routes (keyed by `if_index`) for any non-Tailscale VPN's CGNAT DNS IP, plus health-gates `/etc/resolver/<tailnet>.ts.net`.
- **Unprivileged User `LaunchAgent` (`dev.twintailed.dns`):** Reads Tailscale peers directly via LocalAPI (read-only token) and serves authoritative loopback MagicDNS on `127.0.0.1:10535` (RFC 1035 + RFC 6891 EDNS0, UDP + TCP).

## File Map

| Path | Purpose |
|---|---|
| `Package.swift` | SwiftPM manifest (macOS 14+, zero external dependencies) |
| `Sources/TwinTailedCore/Types.swift` | Core `Sendable` network, route, Tailscale, state models & strict validators |
| `Sources/TwinTailedCore/Protocols.swift` | Single-responsibility DI protocols for deterministic testing |
| `Sources/TwinTailedCore/RoutePlanner.swift` | Pure functional CGNAT DNS discovery & `if_index`-keyed route diff engine |
| `Sources/TwinTailedCore/PFRoute.swift` | Native macOS `sysctl(NET_RT_DUMP2)` reader, XNU `PF_ROUTE` writer & monitor |
| `Sources/TwinTailedCore/SCDynamicStoreProvider.swift` | Public `SCDynamicStore` + `getifaddrs` + IOKit sleep/wake (`IOAllowPowerChange`) |
| `Sources/TwinTailedCore/TailscaleLocalAPI.swift` | Direct LocalAPI RO-token / Unix-socket client + signature-verified MAS fallback |
| `Sources/TwinTailedCore/DNSWire.swift` | Strict RFC 1035 + RFC 6891 (EDNS0) DNS parser, encoder & zone responder |
| `Sources/TwinTailedCore/MagicDNSServer.swift` | Unprivileged loopback `127.0.0.1:10535` UDP + TCP server & SOA health prober |
| `Sources/TwinTailedCore/SecureFileStore.swift` | Fail-closed root path hierarchy checks & TOCTOU-safe `O_NOFOLLOW` atomic I/O |
| `Sources/TwinTailedCore/ResolverManager.swift` | Marker-guarded `/etc/resolver/<tailnet>.ts.net` writer/cleaner |
| `Sources/TwinTailedCore/RouteDaemonCoordinator.swift` | Root reconciliation loop & ConsoleUser/SOA health-gated resolver lifecycle |
| `Sources/TwinTailedCore/DoctorAndInstaller.swift` | Non-root `doctor`/`status` + fail-closed split-privilege `install`/`uninstall` |
| `Sources/twintailed/main.swift` | CLI entrypoint |
| `Tests/TwinTailedTests/TwinTailedTests.swift` | Comprehensive Swift Testing suite |

## Build & Test (Local, Unprivileged)

```sh
swift build -c release
swift test
```

## Setup & Usage

1. Disable Tailscale's global DNS takeover:
   ```sh
   tailscale set --accept-dns=false
   ```
2. Run a read-only diagnostic check first (no root needed):
   ```sh
   .build/release/twintailed doctor
   .build/release/twintailed route-daemon --dry-run
   ```
3. Install the split-privilege `LaunchDaemon` + `LaunchAgent`:
   ```sh
   sudo .build/release/twintailed install
   ```
   *(If you use Mac App Store Tailscale without Standalone LocalAPI, pass `--tailnet-suffix <your-tailnet>.ts.net --allow-peer-collision` during install. Never run `sudo brew services` for `twintailed` — `install` copies the binary into root-owned `/Library/PrivilegedHelperTools/twintailed`.)*
4. Verify live coexistence:
   ```sh
   twintailed doctor
   twintailed status
   dig +short whoami.akamai.net                               # Should return VPN exit IP (no ISP leak)
   dscacheutil -q host -a name <node>.<your-tailnet>.ts.net   # Should return Tailscale 100.x.y.z IP
   ```
   *(Note: `dig`, `host`, and `nslookup` bypass macOS `/etc/resolver/`; use `dscacheutil`, `curl`, `ssh`, or `ping` to test MagicDNS resolution.)*

## Uninstall (Zero Residue)

```sh
sudo /Library/PrivilegedHelperTools/twintailed uninstall
```

Unloads both launchd jobs, deletes only TwinTailed-created `/32` host routes (Tailscale's `100.64.0.0/10` is untouched), deletes only `# managed-by: twintailed` files in `/etc/resolver/`, and removes `/var/db/twintailed`, plists, and `/Library/PrivilegedHelperTools/twintailed`.

## Troubleshooting & Known Limits

- **Stale macOS negative cache** after resolver changes: `sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder`.
- **VPN Kill Switch / `IncludeAllNetworks` / outbound application firewalls:** TwinTailed fixes routing and DNS coexistence; it does not modify VPN kill-switch or application firewall rules. Use `twintailed doctor` to separate route issues from firewall drops.
- **Logs:** Apple Unified Logging (`/usr/bin/log show --predicate 'subsystem == "dev.twintailed"' --info --last 15m`; omit `--info` for warnings/errors only).
