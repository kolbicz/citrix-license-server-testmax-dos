# Technical details

## Component

| Item | Value |
|---|---|
| Product | Citrix License Server for Windows |
| Process | `CITRIX.exe` (FlexNet vendor daemon) |
| Module | `vdxudlic.dll` |
| Port | TCP **7279** (vendor daemon); `lmgrd` normally **27000** |
| Authentication | None at the vendor-daemon handshake |

The vendor daemon is started and supervised by `lmgrd`, but listens on its own port.

## Trigger

After the handshake, the client sends a UD request containing:

```text
UD:?testmax <Count>
```

The PoC uses `Count = 100000`. The handler trusts the count and writes without a sufficient bound; the
out-of-bounds write crashes `CITRIX.exe`.

One request is a **transient** crash. `lmgrd` restarts the daemon.

## Why repeated requests cause a persistent outage

`lmgrd` has a finite vendor-daemon restart budget. Repeating the crash while it restarts exhausts that budget.
TCP/7279 then stays closed even though the Windows service may still be running; license checkout fails until
the `Citrix Licensing` service or host is restarted.

The PoC defaults to 15 attempts, 1.5 seconds apart, and stops early when it can no longer connect.

## Frames

| Frame | Size | Purpose |
|---|---:|---|
| 1 | 147 bytes | Vendor-daemon handshake (`CVAD` / `CITRIX` / `17360`) |
| 2 | 36 bytes | Follow-up handshake |
| 3 | 168 bytes | UD request: header + 4 zero bytes + `UD:?testmax <Count>` + padding |

Exact bytes are in [`poc/citrix_testmax_dos.ps1`](../poc/citrix_testmax_dos.ps1).

## Impact

- `CITRIX.exe` crashes (Windows Application log may name `vdxudlic.dll`).
- TCP/7279 stops accepting connections.
- **Legacy/file-based** license checkouts fail; existing sessions may continue for a grace period.
- **Pure LAS** does not use license check-in/check-out, so it may not depend on the vendor daemon for
  entitlement. Mixed LAS + legacy deployments still use it for the legacy clients.
- **DoS only** — no code execution, confidentiality, or integrity impact was demonstrated.

## Limitations

- Validated against a pre-fix Windows License Server in a lab.
- The exact minimum `Count` was not exhaustively tested; `100000` was sufficient.
- Recovery behavior depends on the `lmgrd`/service configuration.
- No other platforms were tested.
