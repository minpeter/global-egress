---
packages:
  global-egress:
    type: patch
---

### Proactive background exit-IP refresh

Fix missing proactive background IP refresh loop in `serve` so `uniq=` and `not=` policies never expire after `pool.ip_refresh_interval`:

- Wire `pool.ip_check_concurrency` into `PoolOptions` and run a cancellation-safe background IP refresh loop on startup (once entry/preopen tunnels are ready, without blocking on Tor bootstrap) and periodically every `clamp(ip_refresh_interval / 4, 1m..30m)`.
- Proactively re-probe only eligible static slots whose cached exit IP is missing or older than `ip_refresh_interval / 2` (oldest first), skipping rotating slots, Tor slots, unopened direct WireGuard tunnels, and disabled slots.
- Persist `inventory.json` atomically with unique temporary files (eliminating concurrent save races) both during long sweeps and on completion/cancellation.
- Make `mullvad` relay catalog refresh prompt-cancellable on shutdown and guard relay cache writes on successful reconciliation.
