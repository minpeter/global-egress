---
packages:
  global-egress:
    type: minor
---

### Sticky session dispersion, entry failover, and dataplane performance

- **Sticky session dispersion & pinned entry retry (#63)**: Disperse new sticky sessions (`sess=`) across candidate slots with the fewest live/pending sessions across both `slot_id` and measured public IP, and retry pinned `slot=` `relay-socks` requests across alternate healthy WireGuard entry tunnels on entry-side dial errors.
- **Netstack & proxy dataplane optimization (#64)**: Replace per-write oneshot RPCs in `WgTcpStream` with bounded `mpsc` + `VecDeque<Bytes>` and lock-free `into_split()`, eliminate unnecessary copies in `VirtualIpDevice <-> gotatun`, raise TCP/UDP socket buffers (512 KiB TCP / 4 MiB UDP), coalesce writer flushes, and reuse the root `TorClient` for non-sticky Tor requests.
- **Mullvad metadata ranking & observability (#64, #65)**: Prefer owned and higher-port-speed Mullvad relays during entry selection/replacement (excluding `weight == 0`), split `RequestResult` refusal labels (`busy`, `exhausted`, `batch_full`, `session_full`), promote terminal dial failures to redacted `WARN` logs, and drop the `country` label from the request duration histogram to bound Prometheus cardinality.
- **Dependencies & build (#50-#67)**: Remove transitional Go/v2 references, migrate to `rand 0.10`, and update Cargo/npm/GitHub Actions dependencies (`rust:1.100-bookworm` builder).
