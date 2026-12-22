# Security Policy & Threat Model

## Privilege Boundaries

TwinTailed separates privileged OS routing from network packet parsing:

1. **Root `LaunchDaemon` (`dev.twintailed.route`):**
   - Installed strictly to `/Library/PrivilegedHelperTools/twintailed` (`0755 root:wheel`).
   - `twintailed install` verifies every ancestor directory up to `/` via `lstat`, refusing symlinks, non-root ownership, group/world-writable directories, `/opt/homebrew`, Cellar, and `/Users/*`.
   - Opens **zero** listening sockets and parses **zero** DNS packets.
   - Executes **zero** shell commands (`PATH` is never consulted). Kernel routes are mutated via BSD `PF_ROUTE` syscalls directly.
   - Writes `/var/db/twintailed/{state,config}.json` (`0644 root:wheel`, zero secrets) and `/etc/resolver/<tailnet>.ts.net` using fd-anchored `O_DIRECTORY | O_NOFOLLOW` + `O_CREAT | O_EXCL | O_NOFOLLOW` staging + atomic `renameat()`. Fails closed (refusing route mutations and preserving `state.json` untouched) if `state.json` is corrupt or oversized.

2. **Unprivileged `LaunchAgent` (`dev.twintailed.dns`):**
   - Runs as the logged-in console user (`LimitLoadToSessionType = Aqua`).
   - Binds strictly to `127.0.0.1:10535` (UDP + TCP, zero LAN exposure), fails closed if the port is occupied.
   - Bounds-checked RFC 1035 + RFC 6891 parser with compression-loop detection, max 4096 B TCP frames, 128 concurrent UDP worker cap, 64 concurrent TCP connection cap, RFC 7766 connection reuse cap, and 2s socket timeouts.
   - Subscribes to `/localapi/v0/watch-ipn-bus?mask=20480` (`NotifyInitialStatus | NotifyPeerChanges`) with an incremental overflow-safe HTTP chunked decoder plus a concurrent 60s refresh timer.
   - Refuses all out-of-zone queries (`REFUSED`) — never acts as a recursive resolver.

## LocalAPI Token & Privacy Hygiene

- Uses Tailscale's read-only token (`/Library/Tailscale/sameuserproof-ro-<port>`) on Tailscale `1.106+`, falling back to `sameuserproof-<port>` only on `ENOENT` for older Standalone builds, verified with `O_NOFOLLOW` + `uid == 0`.
- Never logs LocalAPI tokens, full peer JSON, DNS query payloads, or `CurrentTailnet.Name` (which may contain a personal email or private-relay address).
- Uses Apple Unified Logging (`OSLog.Logger`, subsystem `dev.twintailed`) rather than custom root-owned log files.
- Zero telemetry, zero external network requests, zero Full Disk Access.

## Multi-User Mac Consideration

On shared multi-user macOS machines, loopback port `10535` is unprivileged (`>1024`), so another local user could bind it if `dev.twintailed.dns` is not running. TwinTailed mitigates accidental collisions by checking for its synthetic SOA `MNAME` (`ns1.twintailed.internal.`) during health probes and immediately removing `/etc/resolver/<suffix>` when no console user is logged in, though single-user workstations remain the primary threat model.

## Reporting Vulnerabilities

Please open a private security advisory on GitHub (never post live Tailscale tokens or tailnet details in public issues).
