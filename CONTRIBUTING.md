# Contributing

`global-egress` is Mullvad-first and WireGuard-general: the default mode uses
Mullvad's relay proxies, while `wireguard`, `socks5`, and embedded `tor` providers
work independently or side-by-side behind the same pool. Keeping provider modules
isolated from the pool is a design goal, not an accident.

## Local development

```sh
make check          # rustfmt check, clippy (-D warnings), cargo test --locked
make fmt            # cargo fmt --all
make clippy         # cargo clippy --all-targets --locked -- -D warnings
make test           # cargo test --locked
make build          # ./bin/global-egress (debug)
make build-release  # ./dist/global-egress (optimized release)
make tor            # bootstrap embedded Arti and print live consensus stats
```

CI runs these jobs in parallel (`.github/workflows/ci.yaml`):

| job | what it checks |
|---|---|
| `lint` | `cargo fmt --all -- --check` and `cargo clippy --all-targets --locked -- -D warnings` |
| `test` | `cargo test --locked` and `cargo build --release --locked` |
| `audit` | `rustsec/audit-check@v2` (`cargo audit`) |

Release cross-targets (`linux-amd64` / `linux-arm64` static musl and `darwin-arm64`)
and multi-arch GHCR images are compiled natively on their respective runners in
`.github/workflows/release.yaml`.

## Releases

Versions are driven by [Tegami](https://tegami.fuma-nama.dev) (`scripts/tegami.mts`
and `scripts/tegami-cargo-root.mts`):

1. Every user-facing change should land with a `.tegami/*.md` entry targeting
   package `global-egress` (usually `type: patch` or `minor`) with a `###`
   section heading in the body.
2. On `main`, CI runs `node scripts/tegami.mts ci`. Pending entries open a
   **Version Packages** PR updating `Cargo.toml`, `Cargo.lock`, and `CHANGELOG.md`.
3. Merging that PR publishes: git tag `vX.Y.Z`, GitHub Release notes, static
   binaries (+ `.sha256`), and the multi-arch GHCR image.

```sh
npm ci
npm run tegami               # interactive changelog
node scripts/tegami.mts ci   # what release CI runs
```

Do not push version tags by hand, and do not attach provider bundles or keys to
a release. Merge the Version Packages PR only when you mean to ship.

## Supported toolchain

The minimum supported Rust version is **`rust-version = "1.95"`** (Edition 2024)
in `Cargo.toml`, and `rust-toolchain.toml` tracks `stable` with `rustfmt` and
`clippy`.

There are no external network services required by the unit or integration tests:
WireGuard, SOCKS5, HTTP proxy, and Control API behavior are exercised against
in-process loopback fixtures.

## Trying it against a real provider

Put any WireGuard configuration bundle outside the repository, or in `.secrets/`,
which is ignored by git:

```sh
./bin/global-egress inspect -catalog .secrets/bundle.zip
./bin/global-egress relays  -cache .local-state/relays.json
cp deploy/config.example.toml config.local.toml   # ignored by git
./bin/global-egress serve -config config.local.toml
python3 scripts/verify.py
```

`scripts/entry-bench.py` compares candidate entry tunnels from wherever you run
it, which is the only reliable way to choose entries: the best entry depends on
where the service is deployed, not on where the exits are.

## Where the provider coupling lives

Provider-specific logic lives in dedicated modules (`src/mullvad.rs`,
`src/nordvpn.rs`, `src/tor/mod.rs`). `src/cli/mod.rs` translates configured
providers into `pool::spec::ExitSpec` / `Spec` values, and `src/pool/` imports no
provider module.

Keep it that way. Adding another provider means writing a sibling module that
produces `ExitSpec` / `Spec` values and declares its `ProviderCapabilities`, not
threading provider conditionals through the pool.

## Things to be careful about

**Never commit a bundle, a `.conf`, a token, or a key.** `.gitignore` covers
`*.zip`, `*.conf`, `.secrets/`, and local secret files, but check `git status`
before committing anyway.

**Do not bulk-probe a provider with one key.** Opening tunnels to hundreds of
relays in a few minutes looks like key sharing and can get the key blocked for
hours. `probe` has `-interval` for pacing, and the pool has a new-tunnel rate
budget; leave both in place. Details in [docs/capacity.md](docs/capacity.md).

**Keep the two guarantees honest.** `sess=` must return the same exit for a
session, and `uniq=` must never repeat a public IP within a batch. Both are
enforced against *measured* exit addresses, not relay names, because different
relays can share an address.
