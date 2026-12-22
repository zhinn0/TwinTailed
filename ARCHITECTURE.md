# TwinTailed Architecture

## Component Topology & Data Flow

TwinTailed uses a **split-privilege** architecture so no network-facing DNS parser ever runs as `root`:

```text
  macOS Kernel (PF_ROUTE) + configd (SCDynamicStore) + IOKit Power
                              │
                              ▼
     ┌───────────────────────────────────────────────────┐
     │  dev.twintailed.route (LaunchDaemon, root:wheel)  │
     │  Binary: /Library/PrivilegedHelperTools/twintailed│
     │  - Zero network listeners, zero DNS wire parsing  │
     │  - Pins /32 CGNAT VPN DNS routes via PF_ROUTE     │
     │  - Writes /var/db/twintailed/state.json (0644)    │
     │  - Health-gates /etc/resolver/<tailnet>.ts.net    │
     └────────────────────────┬──────────────────────────┘
                              │ Loopback SOA probe (MNAME check)
                              ▼
     ┌───────────────────────────────────────────────────┐
     │  dev.twintailed.dns (LaunchAgent, console user)   │
     │  - Reads Tailscale LocalAPI (RO token / socket)   │
     │  - Serves authoritative RFC 1035 + RFC 6891 DNS   │
     │    strictly on 127.0.0.1:10535 (UDP + TCP)        │
     └───────────────────────────────────────────────────┘
```

## Load-Bearing Invariants (Do Not Undo in Refactors)

1. **No DNS parser in `root`:** All UDP/TCP packet parsing runs in the unprivileged `dev.twintailed.dns` `LaunchAgent`.
2. **Fail-closed root binary path:** `dev.twintailed.route` runs exclusively from `/Library/PrivilegedHelperTools/twintailed` (`0755 root:wheel`) after walking every ancestor via `lstat`. Never point a `LaunchDaemon` at `/opt/homebrew/*` or user-writable `/usr/local/*`.
3. **No private Apple SPIs:** Discovery uses exclusively public `SCDynamicStore` (`State:/Network/Service/*/DNS` paired with `.../IPv4`), `getifaddrs()`, `sysctl(NET_RT_DUMP2)`, and `PF_ROUTE`. Never link private `<dnsinfo.h>` / `dns_configuration_copy()` or trust `scutil --nc list`.
4. **Track `if_index`, not just interface name:** macOS reuses `utunN` names with new `if_index` values across VPN reconnects and protocol switches. Every managed route tracks `(dnsIP, ifName, ifIndex, createdByTwinTailed)`. Foreign `/32` routes are never adopted or overwritten.
5. **XNU `PF_ROUTE` interface-route encoding:** `RTM_ADD`/`RTM_CHANGE` encodes `RTA_DST` (`sockaddr_in`) + `RTA_GATEWAY` (live `AF_LINK` `sockaddr_dl` copied from `getifaddrs`, matching Apple `route(8)`) with `RTF_UP | RTF_HOST | RTF_STATIC` and **without** `RTF_GATEWAY`. `RTM_DELETE` sends `RTA_DST` only (`RTF_HOST`). `.replace` tries atomic in-place `RTM_CHANGE` first with delete+add fallback.
6. **Never identify Tailscale via service DNS:** Under `CorpDNS = false`, Tailscale's service DNS advertises the host's LAN resolver (e.g., `192.0.2.1`), not `100.100.100.100`. Always identify Tailscale interfaces via `100.64.0.0/10` / `100.100.100.100` kernel routes and `Self.TailscaleIPs`.
7. **Always call `IOAllowPowerChange`:** `IORegisterForSystemPower` MUST immediately call `IOAllowPowerChange` on `kIOMessageCanSystemSleep` and `kIOMessageSystemWillSleep` (holding the callback-box lock across the call and deferring `IOServiceClose` onto a delivery-queue barrier) so macOS never stalls MacBook lid-close sleep for 30 seconds.
8. **Stage `/etc/resolver/` temp files outside `/etc/resolver/`:** `configd` parses every non-dotfile inside `/etc/resolver/` as a live domain. Always stage temp files in `/var/db/twintailed/` (same APFS volume) with `O_CREAT|O_EXCL|O_NOFOLLOW`, then atomically `rename()`.
9. **Health-gated `/etc/resolver/` lifecycle:** Remove the managed resolver file on logout (`State:/Users/ConsoleUser == nil`) or 3 consecutive failed SOA health probes so `*.ts.net` lookups never hang on a dead loopback port.
10. **RFC 6891 EDNS0 + `HTTPS`/`SVCB` NODATA + DDR `REFUSED`:** macOS `mDNSResponder` sends EDNS0 `OPT` (type 41), `HTTPS` (65), `SVCB` (64), and `_dns.resolver.arpa` (RFC 9462 DDR). Return `NOERROR` NODATA + synthetic SOA for in-zone `HTTPS`/`SVCB` and `REFUSED` for out-of-zone queries.

## Rejected Alternatives

- **Patching Tailscale GUI:** Closed-source macOS GUI & `IPNExtension` require $99/yr Developer ID + Apple NE entitlements.
- **Forking Homebrew `tailscaled`:** Loses macOS GUI app, still hits the `100.64/10` route collision on `100.64.0.2`, and imposes permanent fork/security rebase overhead.
- **Tailscale Admin Global Nameservers / Split DNS:** Tailnet-wide setting breaks non-VPN devices or leaks when VPN toggles.
- **PF `route-to` / `networksetup`:** Collides with commercial VPN PF anchors and does not solve MagicDNS under `CorpDNS = false`.

## Trust & Permission Boundaries

- **Root privileges:** Used strictly for `PF_ROUTE` `/32` host-route mutations, `/var/db/twintailed/` state/config writes, and `# managed-by: twintailed` files in `/etc/resolver/`.
- **Tailscale LocalAPI:** Prefers `/Library/Tailscale/sameuserproof-ro-<port>` (read-only token, `0644 root:wheel`, `O_NOFOLLOW`), falling back to `sameuserproof-<port>` only on `ENOENT` (pre-1.106 Standalone). Tokens are never logged. Mac App Store builds run user-context CLI only after `SecStaticCodeCheckValidity` against Apple Team ID `W5364U7YZB`.
- **Full Disk Access:** Never requested and never required.
