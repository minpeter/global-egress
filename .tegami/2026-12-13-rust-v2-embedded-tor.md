---
packages:
  global-egress:
    type: minor
---

## Rust v2 rewrite (`gotatun` + `smoltcp` + embedded `arti-client` Tor)

Port `global-egress` from Go (`wireguard-go + gVisor netstack`) to a single pure-Rust binary combining:

- Userspace WireGuard via `gotatun 0.11` + `smoltcp 0.14` (no `/dev/net/tun`, no `NET_ADMIN`, no root).
- Embedded in-process Tor provider (`type = "tor"`) powered by `arti-client 0.49` (`rustls` + `static-sqlite` + bundled GeoIP) with per-stream exit country selection (`provider=tor;cc=de`), zero-credential rotation, sticky isolated circuits, and `global-egress tor` consensus inspection.
- Per-provider capability matrix exposed at `GET /v1/providers`.
