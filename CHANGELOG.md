## global-egress@0.3.0

### Sticky session dispersion, entry failover, and dataplane performance

- **Sticky session dispersion & pinned entry retry (#63)**: Disperse new sticky sessions (`sess=`) across candidate slots with the fewest live/pending sessions across both `slot_id` and measured public IP, and retry pinned `slot=` `relay-socks` requests across alternate healthy WireGuard entry tunnels on entry-side dial errors.
- **Netstack & proxy dataplane optimization (#64)**: Replace per-write oneshot RPCs in `WgTcpStream` with bounded `mpsc` + `VecDeque<Bytes>` and lock-free `into_split()`, eliminate unnecessary copies in `VirtualIpDevice <-> gotatun`, raise TCP/UDP socket buffers (512 KiB TCP / 4 MiB UDP), coalesce writer flushes, and reuse the root `TorClient` for non-sticky Tor requests.
- **Mullvad metadata ranking & observability (#64, #65)**: Prefer owned and higher-port-speed Mullvad relays during entry selection/replacement (excluding `weight == 0`), split `RequestResult` refusal labels (`busy`, `exhausted`, `batch_full`, `session_full`), promote terminal dial failures to redacted `WARN` logs, and drop the `country` label from the request duration histogram to bound Prometheus cardinality.
- **Dependencies & build (#50-#67)**: Remove transitional Go/v2 references, migrate to `rand 0.10`, and update Cargo/npm/GitHub Actions dependencies (`rust:1.100-bookworm` builder).

## global-egress@0.2.1

### Proactive background exit-IP refresh

Fix missing proactive background IP refresh loop in `serve` so `uniq=` and `not=` policies never expire after `pool.ip_refresh_interval`:

- Wire `pool.ip_check_concurrency` into `PoolOptions` and run a cancellation-safe background IP refresh loop on startup (once entry/preopen tunnels are ready, without blocking on Tor bootstrap) and periodically every `clamp(ip_refresh_interval / 4, 1m..30m)`.
- Proactively re-probe only eligible static slots whose cached exit IP is missing or older than `ip_refresh_interval / 2` (oldest first), skipping rotating slots, Tor slots, unopened direct WireGuard tunnels, and disabled slots.
- Persist `inventory.json` atomically with unique temporary files (eliminating concurrent save races) both during long sweeps and on completion/cancellation.
- Make `mullvad` relay catalog refresh prompt-cancellable on shutdown and guard relay cache writes on successful reconciliation.

## global-egress@0.2.0

### Embedded Tor (`arti-client`) and `gotatun` + `smoltcp` userspace WireGuard

Rebuilt `global-egress` as a single binary combining:

- Userspace WireGuard via `gotatun 0.11` + `smoltcp 0.14` (no `/dev/net/tun`, no `NET_ADMIN`, no root).
- Embedded in-process Tor provider (`type = "tor"`) powered by `arti-client 0.49` (`rustls` + `static-sqlite` + bundled GeoIP) with per-stream exit country selection (`provider=tor;cc=de`), zero-credential rotation, sticky isolated circuits, and `global-egress tor` consensus inspection.
- Per-provider capability matrix exposed at `GET /v1/providers`.

## github.com/minpeter/global-egress@0.1.1

### Require Go 1.26.11

Raise the minimum Go version from 1.26.9 to 1.26.11. govulncheck reported two
reachable standard-library vulnerabilities in Go 1.26.9 (`GO-2026-6859` /
CVE-2026-97054 in `net/http` and `GO-2026-6809` / CVE-2026-111943 in
`crypto/x509`), fixed in Go 1.26.11 and 1.26.10 respectively. The container
image is now built with Go 1.26.11.

## github.com/minpeter/global-egress@0.1.0

### Distinguish proxy acquisition timeouts

Return HTTP 504 when proxy acquisition ends on a context deadline. Pool
exhaustion and unknown failures remain HTTP 502, so clients can rotate stalled
exits without broadening retries for ordinary upstream failures.

### Keep the textfile collector parseable and stoppable

The collector no longer redeclares a `/v1/stats` field that `/v1/metrics`
already exports. A second `# TYPE` line made node_exporter's textfile
collector reject the whole file, so every Global Egress Proxy panel showed
No data. The daemon now exits on SIGTERM and removes its temporary output,
so `rc-service global-egress-metrics restart` replaces the running process.

### Require Go 1.26.9

Raise the minimum Go version from 1.25.13 to 1.26.9 and update
`golang.org/x/net` to v0.60.0. govulncheck found nine reachable
standard-library vulnerabilities in the HTTP/2, CONNECT, TLS and MIME header
paths that the proxy uses, and Go 1.25 has no fixed release. Building with Go
1.25 is no longer supported. The container image is built with Go 1.26.9.

## github.com/minpeter/global-egress@0.0.6

### Keep Docker configuration private and readable

Include `config.toml` in the uid 65532 ownership and mode `0600` handoff so the nonroot container can read configuration created under the restrictive umask.

## github.com/minpeter/global-egress@0.0.5

### Create Docker secrets privately from the first write

Set a restrictive umask before creating Docker secrets and create the provider catalog at mode `0700` before placing key material in it, closing the exposure window before the final ownership and permission hardening commands run.

## github.com/minpeter/global-egress@0.0.4

### Stop recommending world-readable Docker secrets

Replace the `chmod 644` instruction in the Docker deploy guide with a least-privilege flow: uid 65532 ownership with mode `0600` on `proxy-password` and `control-token`, mode `0700` on the catalog directory, and `0600` on provider key files, plus an explanation of the host-ownership tradeoff.

### Clamp timeout-phase metrics to the closed set

`TimeoutPhase` is a string alias, so a caller can pass any value into
`ObserveRequest`. The scrape still has to emit only `acquire`, `upstream`, or
`unknown`: a free-form `phase` label would grow with whoever typed it.

The metrics boundary now switches on the closed set and records anything else
as `unknown`. Empty and omitted phases already landed there; out-of-set values
now do too. No new label was added.

## github.com/minpeter/global-egress@0.0.3

### Export the collector control token path

Pass `CONTROL_TOKEN_FILE` from the OpenRC confd into the metrics collector process so authenticated control scraping works after restart.

## github.com/minpeter/global-egress@0.0.2

### Fail closed for remote control mutations

Require bearer authentication for mutating control API requests received from
non-loopback clients, while preserving the existing read-only endpoint policy.

### Container health check without a shell

Add a `global-egress healthcheck` subcommand that probes the control API's
`/healthz` and reports the verdict as its exit status, plus a default Docker
`HEALTHCHECK` and a Compose `healthcheck` block that use it.

The image is distroless, so there is no `curl` or `wget` to probe from a shell
and the binary probes itself. The probe is bounded by `-timeout` (2s default) so
Docker never has to kill it, and reads a bearer token from `-token-file` when the
control API requires one, keeping the secret out of the image, the Compose file,
and `docker inspect`.

The image keeps a tokenless default probe. The Compose service passes
`-token-file` and mounts `./control-token` read-only, because the container config
example sets `access.control_token_file` and a configured token is checked on
every control request including `GET /healthz`; an unauthenticated probe would
report a healthy container as unhealthy. The Compose command and the config
example are pinned to each other by tests so they cannot drift.

The control API now always permits loopback clients through
`access.allowed_clients`: the example ACL names only remote CIDRs, and without
the exemption the in-container probe would be refused with `403` before token
auth runs. Bearer-token auth still applies to loopback requests.

### Require Go 1.25.13

Raise the minimum Go toolchain to 1.25.13, which includes fixes for the reachable
standard-library and `golang.org/x/net` vulnerabilities reported by govulncheck.

### Date every exit-IP measurement, and separate slot count from measured IPs

The README, `docs/operations.md` and `docs/capacity.md` each quoted a different
"definitive" unique-IP total (456, 524, 529) for the same 532-slot bundle, with no
date, mode or device attached. They now share one measurement log in
`docs/capacity.md`, where every row carries its date, mode, bundle and run
parameters, and the surviving claim is "one measured address per reachable exit,
zero duplicates" rather than any single total.

Documents also stop standing in for the running service: slot count is a catalogue
property, while `slots_with_known_ip` and `unique_public_ips` in `/v1/stats` (plus
`/v1/ips`) are the current measured state that `uniq=` batches draw on.

### Split request timeouts by phase, and expose entry rotation health

`global_egress_request_results_total{result="timeout"}` collapsed two unrelated
faults into one number. A timeout before the upstream was ready means pool
capacity or handshake latency; a timeout after it was established means the exit
or the destination. Both arrive as `context.DeadlineExceeded`, so the single
result label could not tell an operator which half to look at.

`/v1/metrics` now also carries `global_egress_request_timeouts_total`, labelled
with a closed `phase` enum (`acquire`, `upstream`, `unknown`) alongside the
existing bounded `country` and `entry` dimensions. The SOCKS5 and HTTP listeners
report the phase from the classifier that already decided the result, so no new
error handling was introduced.

Entries were the other blind spot: they are the scarce resource — each one costs
a key association — but nothing on the scrape said how many were up, spare, or
benched. `global_egress_entry_state{state="open"|"idle"|"disabled"}` reports the
rotation breakdown, always emitting all three series so a state never vanishes
from a scrape, and `global_egress_entry_failures_total{reason="open"|"dial"}`
separates an entry that will not come up from one whose tunnel is up but no
longer carrying traffic.

Every new label is a fixed enum or an existing bounded dimension. No target,
address, session or entry-identity label was added, and slot ranking is
unchanged.

### Authenticate the metrics collector

Allow the node-exporter collector to read a protected control token file and authenticate every read-only control API request without exposing the bearer in argv, logs, or Prometheus output.

## github.com/minpeter/global-egress@0.0.1

### Container packaging and Tegami-managed releases

Add a distroless Docker image and Compose layout for unprivileged deploys.
Drive versions with Tegami (`.tegami` entries → Version Packages PR → `vX.Y.Z`
tag and GitHub Release), then attach static binaries and push multi-arch images
to GHCR as CI side artifacts.

First public tag is `v0.0.1` (no prior tags → baseline `0.0.0`, patch bump).
