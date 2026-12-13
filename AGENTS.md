# PROJECT KNOWLEDGE BASE (Rust v2)

## OVERVIEW

Single Rust binary (`global-egress`, Edition 2024) combining userspace WireGuard
(`gotatun` + `smoltcp`), Mullvad (`relay-socks` / WireGuard), NordVPN / generic
WireGuard catalogs, external SOCKS5 proxies, and embedded pure-Rust Tor
(`arti-client`) behind one unified SOCKS5 + HTTP proxy and HTTP Control API.
No root, no `/dev/net/tun`, no `tor` sidecar, no host routing changes.

## STRUCTURE

```text
src/
  main.rs                 # Tracing setup + CLI entrypoint
  lib.rs                  # Public crate exports
  cli/
    mod.rs                # Subcommands (import, inspect, relays, nordvpn, tor, probe, serve, healthcheck, version)
    entries.rs            # Active Mullvad entry resolution + regional spread auto-selection
    nordvpn_catalog.rs    # Owned NordVPN catalog atomic snapshot writer (.global-egress-nordvpn)
  pool/
    mod.rs                # Core slot selection, sessions, uniq batches, cooldowns, preferred rings, reconciliation
    spec.rs               # Provider-neutral Spec, Kind, Dialer trait, ProviderCapabilities builders
    entry.rs              # Shared WireGuard entry tunnels (EWMA latency, 3-strike isolation)
    inventory.rs          # HTTP/HTTPS public-IP probing + inventory JSON v2 persistence
    metrics.rs            # Bounded-label Prometheus counters/histograms + text exposition
  proxy/
    mod.rs                # Shared ACL, auth, policy, netguard, dial retry, bidirectional idle relay
    socks5.rs             # Async RFC 1928 / RFC 1929 SOCKS5 listener
    http.rs               # Async HTTP CONNECT + plain HTTP/HTTPS forward proxy
  control.rs              # Management API (/healthz, /v1/info, /v1/stats, /v1/metrics, /v1/providers, ...)
  wgtunnel/
    mod.rs                # Userspace WireGuard Tunnel handle + loopback 2-peer echo test
    netstack.rs           # Event-driven gotatun + smoltcp TCP/IP + DNS reactor with graceful TCP linger
    keys.rs               # Base64 32-byte key decoding with secret-free errors
  tor/mod.rs              # Embedded arti-client 0.49 TorBackend (per-stream exit_country, isolated circuits, consensus)
  policy.rs               # Username directive parser + round-trip Display + redacted log_string
  netguard.rs             # 16-CIDR private/reserved destination denylist + port allowlist
  georoute.rs             # Regional hop-cost prior matrix
  socksdial.rs            # Async SOCKS5 client over arbitrary AsyncRead+AsyncWrite streams
  catalog.rs              # .conf / .zip / directory loader + private 0700/0600 extraction
  config.rs               # Strict TOML loader (deny_unknown_fields), secret files, ProviderCapabilities
  mullvad.rs              # Mullvad relay list fetch/cache/filter
  nordvpn.rs              # NordVPN server list fetch/cache/filter/slot synthesis
tests/
  e2e.rs                  # Full SOCKS5, HTTP CONNECT, HTTP forward, Control API, and config E2E tests
```

## INVARIANTS

- **Reserve before dialing**: `Pool::pick` reserves lease counts, pending sessions,
  unique-batch generation/IP slots, and open capacity under the mutex before
  releasing the lock; failed dials roll back checking batch generation identity.
- **Entry vs exit fault attribution**: `Pool::note_dial_failure` blames the entry
  tunnel unless `SocksDialError::DestinationRefused` proves the entry worked.
- **`X-Egress-*` header hygiene**: stripped from client requests AND origin
  responses in both directions; written ONLY on successful HTTP `CONNECT` replies
  after CR/LF/CTL validation (`valid_header_value`).
- **`Proxy-Authorization` only**: never falls back to `Authorization` (which
  belongs to the origin on plain HTTP forward).
- **Operational log redaction**: never log client IPs, destinations, excluded
  IPs (`pol.log_string()`), or secrets.
- **Control API auth**: loopback bypasses CIDR ACL (so `healthcheck` works),
  Bearer token applies on all routes when configured and on all mutation routes
  from non-loopback peers.
- **Per-provider capabilities**: declared via `ProviderCapabilities` and exposed
  at `GET /v1/providers`. Embedded `tor` supports `country_filter` dynamically
  per-stream via bundled `tor-geoip-db`, `sticky_session` via isolated `TorClient`
  instances, and `zero_credential = true`.

## ANTI-PATTERNS

- Do not bulk-probe a provider with one WireGuard key unpaced (`-interval` and low `-concurrency` are required; see `docs/capacity.md`).

## COMMANDS

```bash
make check        # cargo fmt --check + cargo clippy -D warnings + cargo test
make build        # debug binary at ./bin/global-egress
make build-release
make tor          # bootstrap embedded Arti and print live consensus stats
```
