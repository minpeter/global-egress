//! CLI subcommands (`import`, `inspect`, `relays`, `nordvpn`, `tor`, `probe`,
//! `serve`, `healthcheck`, `version`) accepting both Go-style single-dash
//! (`-config`) and double-dash (`--config`) flags.

pub mod entries;
pub mod nordvpn_catalog;

use crate::catalog;
use crate::config::{Config, Mode, Provider, ProviderType, TorConfig};
use crate::control::{self, ControlOptions};
use crate::mullvad;
use crate::netguard::Guard;
use crate::nordvpn;
use crate::policy::parse_go_duration;
use crate::pool::inventory::fetch_public_ip;
use crate::pool::spec::{
    Dialer, ExitSpec, Spec, specs_from_bundle, specs_from_direct_socks, specs_from_exits,
    specs_from_tor,
};
use crate::pool::{Pool, PoolOptions};
use crate::proxy::{self, ProxyDeps};
use crate::tor::TorBackend;
use chrono::Utc;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

pub const VERSION: &str = match option_env!("GLOBAL_EGRESS_VERSION") {
    Some(v) => v,
    None => concat!(
        env!("CARGO_PKG_VERSION"),
        " (rust-v2: gotatun+smoltcp+arti-client)"
    ),
};

/// Entry point dispatched from `src/main.rs`.
pub async fn run(args: Vec<String>) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("missing command".into());
    };
    let rest = &args[1..];

    match cmd {
        "import" => cmd_import(rest),
        "inspect" => cmd_inspect(rest),
        "relays" => cmd_relays(rest).await,
        "nordvpn" => cmd_nordvpn(rest).await,
        "tor" => cmd_tor(rest).await,
        "probe" => cmd_probe(rest).await,
        "serve" => cmd_serve(rest).await,
        "healthcheck" => cmd_healthcheck(rest).await,
        "version" | "-v" | "--version" => {
            println!("global-egress {VERSION}");
            Ok(())
        }
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown command {other:?}"))
        }
    }
}

fn print_usage() {
    eprintln!(
        "global-egress {VERSION}

Usage: global-egress <command> [flags]

Commands:
  import       Extract a WireGuard .zip bundle into a private catalog directory
  inspect      Summarize a WireGuard catalog directory or .zip
  relays       Fetch and inspect Mullvad's WireGuard/SOCKS5 relay list
  nordvpn      Fetch NordVPN WireGuard servers and optionally write an owned catalog
  tor          Bootstrap embedded arti-client Tor, inspect live consensus, or probe exits
  probe        Discover public IPs across catalog/relay/Tor slots and write inventory JSON
  serve        Start SOCKS5, HTTP, and Control API listeners from a TOML config
  healthcheck  Probe the control server /healthz endpoint (for Docker/systemd)
  version      Print version and runtime stack info"
    );
}

// ---------------------------------------------------------------------------
// Minimal single-dash & double-dash flag parser (Go `flag` compatible)
// ---------------------------------------------------------------------------

struct Flags {
    values: BTreeMap<String, String>,
    bools: HashSet<String>,
}

impl Flags {
    fn parse(args: &[String], bool_flags: &[&str]) -> Result<Self, String> {
        let bool_set: HashSet<&str> = bool_flags.iter().copied().collect();
        let mut values = BTreeMap::new();
        let mut bools = HashSet::new();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if arg == "-h" || arg == "--help" {
                return Err("help requested".into());
            }
            if !arg.starts_with('-') || arg == "-" {
                return Err(format!("unexpected positional argument {arg:?}"));
            }
            let stripped = arg.trim_start_matches('-');
            if let Some((k, v)) = stripped.split_once('=') {
                if bool_set.contains(k) {
                    if matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes") {
                        bools.insert(k.to_string());
                    } else {
                        bools.remove(k);
                    }
                } else {
                    values.insert(k.to_string(), v.to_string());
                }
                i += 1;
                continue;
            }
            if bool_set.contains(stripped) {
                bools.insert(stripped.to_string());
                i += 1;
                continue;
            }
            if i + 1 >= args.len() {
                return Err(format!("flag -{stripped} requires a value"));
            }
            values.insert(stripped.to_string(), args[i + 1].clone());
            i += 2;
        }
        Ok(Self { values, bools })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    fn get_or<'a>(&'a self, name: &str, default: &'a str) -> &'a str {
        self.get(name).unwrap_or(default)
    }

    fn flag(&self, name: &str) -> bool {
        self.bools.contains(name)
    }
}

// ---------------------------------------------------------------------------
// import / inspect / relays / nordvpn
// ---------------------------------------------------------------------------

fn cmd_import(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &[])?;
    let zip_path = f.get("zip").ok_or("import requires -zip <path>")?;
    let dir_path = f.get("dir").ok_or("import requires -dir <path>")?;
    let count = catalog::extract_zip(Path::new(zip_path), Path::new(dir_path))
        .map_err(|e| e.to_string())?;
    let bundle = catalog::load(Path::new(dir_path)).map_err(|e| e.to_string())?;
    println!(
        "imported {count} files ({} slots, {} countries, {} cities) into {dir_path}",
        bundle.slots.len(),
        bundle.countries().len(),
        bundle.cities().len()
    );
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &["json"])?;
    let path = f
        .get("catalog")
        .ok_or("inspect requires -catalog <dir|zip>")?;
    let bundle = catalog::load(Path::new(path)).map_err(|e| e.to_string())?;
    let countries = bundle.countries();
    let cities = bundle.cities();
    let device = bundle
        .slots
        .first()
        .map(|s| s.device.as_str())
        .unwrap_or("");
    if f.flag("json") {
        let payload = json!({
            "catalog": path,
            "slots": bundle.slots.len(),
            "countries": countries,
            "cities": cities,
            "device": device,
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        println!("catalog:   {path}");
        println!("slots:     {}", bundle.slots.len());
        println!("countries: {} ({})", countries.len(), countries.join(", "));
        println!("cities:    {}", cities.len());
        if !device.is_empty() {
            println!("device:    {device}");
        }
    }
    Ok(())
}

async fn cmd_relays(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &["refresh", "list"])?;
    let url = f.get_or("url", mullvad::DEFAULT_URL);
    let cache = f.get("cache").unwrap_or("");
    let country = f.get("country").unwrap_or("").to_ascii_lowercase();
    let max_age = if f.flag("refresh") {
        Duration::ZERO
    } else {
        match f.get("max-age") {
            Some(s) => parse_go_duration(s).map_err(|e| e.to_string())?,
            None => Duration::from_secs(24 * 3600),
        }
    };

    let (list, fetched) = mullvad::load_or_fetch(url, cache, max_age)
        .await
        .map_err(|e| e.to_string())?;

    let usable: Vec<_> = list
        .usable()
        .into_iter()
        .filter(|r| country.is_empty() || r.country.eq_ignore_ascii_case(&country))
        .collect();
    println!(
        "mullvad relays: {} total, {} usable (filtered={}, source={})",
        list.relays.len(),
        list.usable().len(),
        usable.len(),
        if fetched { "network" } else { "cache" }
    );
    if f.flag("list") {
        for r in &usable {
            println!(
                "{}\t{}\t{}\t{}",
                r.slot_id(),
                r.country,
                r.city(),
                r.socks_addr()
            );
        }
    }
    Ok(())
}

async fn cmd_nordvpn(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &["refresh"])?;
    let url = f.get_or("url", nordvpn::DEFAULT_URL);
    let cache = f.get("cache").map(Path::new);
    let country = f.get("country").unwrap_or("").to_ascii_lowercase();
    let limit: usize = f
        .get("limit")
        .map(|s| s.parse::<usize>().map_err(|_| "invalid -limit"))
        .transpose()?
        .unwrap_or(0);

    let list = if !f.flag("refresh")
        && let Some(cpath) = cache
        && cpath.exists()
    {
        nordvpn::load_file(cpath).map_err(|e| e.to_string())?
    } else {
        let fetched = nordvpn::fetch(url).await.map_err(|e| e.to_string())?;
        if let Some(cpath) = cache {
            fetched.save(cpath).map_err(|e| e.to_string())?;
        }
        fetched
    };

    let mut usable: Vec<_> = list
        .usable()
        .into_iter()
        .filter(|s| country.is_empty() || s.country.eq_ignore_ascii_case(&country))
        .collect();
    if limit > 0 && usable.len() > limit {
        usable.truncate(limit);
    }

    if let Some(dir) = f.get("dir") {
        let key_file = f
            .get("key")
            .ok_or("nordvpn -dir requires -key <private-key-file>")?;
        let key = fs::read_to_string(key_file)
            .map_err(|e| format!("read nordvpn key file: {e}"))?
            .trim()
            .to_string();
        let filtered_list = nordvpn::ServerList {
            servers: usable,
            fetched_at: list.fetched_at,
        };
        let slots = filtered_list.slots(&key).map_err(|e| e.to_string())?;
        let written =
            nordvpn_catalog::write_catalog(Path::new(dir), &slots).map_err(|e| e.to_string())?;
        println!("wrote {written} NordVPN WireGuard slots into {dir}");
    } else {
        println!(
            "nordvpn servers: {} total, {} usable WireGuard (filtered={})",
            list.servers.len(),
            list.usable().len(),
            usable.len()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// tor — Embedded pure-Rust Arti Tor consensus inspection & live probe
// ---------------------------------------------------------------------------

async fn cmd_tor(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &["json"])?;
    let tmp_dir = if f.get("state-dir").is_none() || f.get("cache-dir").is_none() {
        Some(tempfile::tempdir().map_err(|e| format!("create temp dir: {e}"))?)
    } else {
        None
    };
    let state_dir = f.get("state-dir").map(str::to_string).unwrap_or_else(|| {
        tmp_dir
            .as_ref()
            .unwrap()
            .path()
            .join("state")
            .to_string_lossy()
            .into_owned()
    });
    let cache_dir = f.get("cache-dir").map(str::to_string).unwrap_or_else(|| {
        tmp_dir
            .as_ref()
            .unwrap()
            .path()
            .join("cache")
            .to_string_lossy()
            .into_owned()
    });
    let country = f.get("country").unwrap_or("").to_ascii_lowercase();
    let probe_url = f.get("probe-url");
    let count: usize = f
        .get("count")
        .map(|s| s.parse::<usize>().map_err(|_| "invalid -count"))
        .transpose()?
        .unwrap_or(1);

    let backend = Arc::new(TorBackend::new(
        "tor".into(),
        TorConfig {
            state_dir,
            cache_dir,
            sessions: 0,
            country: country.clone(),
            bootstrap_timeout: Duration::from_secs(90),
        },
    ));

    let started = Instant::now();
    let summary = backend
        .inspect_consensus()
        .await
        .map_err(|e| e.to_string())?;
    let bootstrap_ms = started.elapsed().as_millis() as u64;

    let mut probes = Vec::new();
    if let Some(url) = probe_url {
        struct DirectTorDialer {
            backend: Arc<TorBackend>,
            country: Option<String>,
        }
        impl Dialer for DirectTorDialer {
            fn dial<'a>(
                &'a self,
                host: &'a str,
                port: u16,
                timeout: Duration,
            ) -> crate::pool::spec::DialFuture<'a> {
                Box::pin(async move {
                    let stream = self
                        .backend
                        .dial(None, self.country.as_deref(), host, port, timeout)
                        .await?;
                    Ok(crate::pool::spec::DialedConn {
                        stream: Box::pin(stream),
                        peer_addr: None,
                        local_addr: None,
                    })
                })
            }
        }
        let dialer = DirectTorDialer {
            backend: Arc::clone(&backend),
            country: (!country.is_empty()).then_some(country.clone()),
        };
        for idx in 0..count.max(1) {
            let t0 = Instant::now();
            match fetch_public_ip(&dialer, url, Duration::from_secs(45)).await {
                Ok(ip) => probes.push(json!({
                    "attempt": idx + 1,
                    "country": country,
                    "public_ip": ip.to_string(),
                    "latency_ms": t0.elapsed().as_millis() as u64,
                })),
                Err(e) => probes.push(json!({
                    "attempt": idx + 1,
                    "country": country,
                    "error": e.to_string(),
                    "latency_ms": t0.elapsed().as_millis() as u64,
                })),
            }
        }
    }

    if f.flag("json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "bootstrap_ms": bootstrap_ms,
                "consensus": summary,
                "probes": probes,
            }))
            .unwrap()
        );
    } else {
        println!(
            "embedded arti-client Tor bootstrapped in {bootstrap_ms}ms: {} relays, {} exits ({} allow :443), {} unique exit IPv4s across {} countries",
            summary.running_relays,
            summary.exit_relays,
            summary.exit_port_443,
            summary.unique_exit_ipv4s,
            summary.countries.len()
        );
        for c in summary.countries.iter().take(15) {
            println!(
                "  {:<4} {:>4} unique exit IPs ({} relays)",
                c.country, c.unique_exit_ipv4s, c.exit_relays
            );
        }
        for p in &probes {
            println!("  probe: {p}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// probe
// ---------------------------------------------------------------------------

async fn cmd_probe(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &[])?;
    let mode = f.get_or("mode", "wireguard").to_ascii_lowercase();
    let url = f.get_or("url", "https://am.i.mullvad.net/ip").to_string();
    let state_path = f.get("state").map(PathBuf::from);
    let concurrency: usize = f
        .get("concurrency")
        .map(|s| s.parse::<usize>().map_err(|_| "invalid -concurrency"))
        .transpose()?
        .unwrap_or(4)
        .max(1);
    let limit: usize = f
        .get("limit")
        .map(|s| s.parse::<usize>().map_err(|_| "invalid -limit"))
        .transpose()?
        .unwrap_or(0);
    let country = f.get("country").unwrap_or("").to_ascii_lowercase();
    let city = f.get("city").unwrap_or("").to_ascii_lowercase();
    let handshake_timeout = match f.get("handshake-timeout") {
        Some(s) => parse_go_duration(s).map_err(|e| e.to_string())?,
        None => Duration::from_secs(8),
    };
    let interval = match f.get("interval") {
        Some(s) => parse_go_duration(s).map_err(|e| e.to_string())?,
        None => Duration::ZERO,
    };

    let mut _tmp_tor_dir: Option<tempfile::TempDir> = None;

    let (specs, entry_slots) = match mode.as_str() {
        "tor" => {
            if f.get("tor-state-dir").is_none() || f.get("tor-cache-dir").is_none() {
                _tmp_tor_dir = Some(tempfile::tempdir().map_err(|e| e.to_string())?);
            }
            let state_dir = f
                .get("tor-state-dir")
                .map(str::to_string)
                .unwrap_or_else(|| {
                    _tmp_tor_dir
                        .as_ref()
                        .unwrap()
                        .path()
                        .join("state")
                        .to_string_lossy()
                        .into_owned()
                });
            let cache_dir = f
                .get("tor-cache-dir")
                .map(str::to_string)
                .unwrap_or_else(|| {
                    _tmp_tor_dir
                        .as_ref()
                        .unwrap()
                        .path()
                        .join("cache")
                        .to_string_lossy()
                        .into_owned()
                });
            let sessions = limit.max(1);
            let backend = Arc::new(TorBackend::new(
                "tor".into(),
                TorConfig {
                    state_dir,
                    cache_dir,
                    sessions,
                    country: country.clone(),
                    bootstrap_timeout: Duration::from_secs(90),
                },
            ));
            (specs_from_tor("tor", backend), Vec::new())
        }
        "wireguard" => {
            let cat = f
                .get("catalog")
                .ok_or("probe requires -catalog <dir|zip>")?;
            let bundle = catalog::load(Path::new(cat)).map_err(|e| e.to_string())?;
            (specs_from_bundle(&bundle, "wireguard"), Vec::new())
        }
        "relay-socks" => {
            let cat = f
                .get("catalog")
                .ok_or("probe requires -catalog <dir|zip>")?;
            let bundle = catalog::load(Path::new(cat)).map_err(|e| e.to_string())?;
            let relay_url = f.get_or("relay-url", mullvad::DEFAULT_URL);
            let relay_cache = f.get("relay-cache").unwrap_or("");
            let (list, _fetched) =
                mullvad::load_or_fetch(relay_url, relay_cache, Duration::from_secs(24 * 3600))
                    .await
                    .map_err(|e| e.to_string())?;
            let entry_names: Vec<String> = f
                .get("entries")
                .map(|s| {
                    s.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let entry_slots =
                entries::resolve_active_entries(&bundle, &entry_names, 4, Some(&list))?;
            let exits: Vec<ExitSpec> = list
                .usable()
                .into_iter()
                .map(|r| ExitSpec {
                    id: r.slot_id(),
                    country: r.country.clone(),
                    city: r.city(),
                    provider: "mullvad".into(),
                    socks_addr: r.socks_addr(),
                })
                .collect();
            (specs_from_exits(exits), entry_slots)
        }
        other => return Err(format!("unsupported probe mode {other:?}")),
    };

    let mut targets: Vec<String> = specs
        .iter()
        .filter(|s| {
            (country.is_empty() || s.country.is_empty() || s.country.eq_ignore_ascii_case(&country))
                && (city.is_empty() || s.city.eq_ignore_ascii_case(&city))
        })
        .map(|s| s.id.clone())
        .collect();
    if limit > 0 && targets.len() > limit {
        targets.truncate(limit);
    }

    let pool = Pool::new_with_specs(
        specs,
        entry_slots,
        PoolOptions {
            ip_check_url: url,
            ip_check_timeout: Duration::from_secs(30),
            handshake_timeout,
            ..PoolOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;

    if let Some(ref sp) = state_path {
        let _ = pool.load_inventory(sp);
    }

    let sem = Arc::new(Semaphore::new(concurrency));
    let mut handles = Vec::with_capacity(targets.len());
    let mut next_start = Instant::now();
    for (idx, sid) in targets.into_iter().enumerate() {
        let permit = sem.clone().acquire_owned().await.unwrap();
        if idx > 0 && !interval.is_zero() {
            let now = Instant::now();
            if next_start > now {
                tokio::time::sleep(next_start - now).await;
            }
        }
        if !interval.is_zero() {
            next_start = Instant::now() + interval;
        }
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            pool.probe(&sid).await
        }));
    }

    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    for h in handles {
        let res = h.await.map_err(|e| e.to_string())?;
        if res.error.is_empty() {
            ok_count += 1;
            println!(
                "ok  {:<28} ip={:<16} ({}ms)",
                res.slot, res.public_ip, res.latency_ms
            );
        } else {
            err_count += 1;
            println!("err {:<28} ({}ms): {}", res.slot, res.latency_ms, res.error);
        }
    }

    if let Some(ref sp) = state_path {
        pool.save_inventory(sp).map_err(|e| e.to_string())?;
    }
    pool.close().await;
    println!("probe complete: {ok_count} ok, {err_count} errors");
    Ok(())
}

// ---------------------------------------------------------------------------
// healthcheck
// ---------------------------------------------------------------------------

async fn cmd_healthcheck(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &[])?;
    let url = f.get_or("url", "http://127.0.0.1:8080/healthz");
    let timeout = match f.get("timeout") {
        Some(s) => parse_go_duration(s).map_err(|e| e.to_string())?,
        None => Duration::from_secs(2),
    };
    let token = if let Some(tf) = f.get("token-file") {
        fs::read_to_string(tf)
            .map_err(|e| format!("read token file: {e}"))?
            .trim()
            .to_string()
    } else {
        env::var("GLOBAL_EGRESS_CONTROL_TOKEN").unwrap_or_default()
    };

    let client = reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client.get(url);
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("healthcheck failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("healthcheck returned HTTP {}", resp.status()));
    }
    println!("ok");
    Ok(())
}

// ---------------------------------------------------------------------------
// serve
// ---------------------------------------------------------------------------

async fn cmd_serve(args: &[String]) -> Result<(), String> {
    let f = Flags::parse(args, &[])?;
    let cfg_path = f.get("config").ok_or("serve requires -config <path>")?;
    let cfg = Config::load(Path::new(cfg_path)).map_err(|e| e.to_string())?;

    let (specs, entry_slots, mullvad_refresh) = build_provider_specs(&cfg).await?;

    let explore_rate = if cfg.pool.stable_entry_routing {
        0.0
    } else if cfg.pool.entry_explore_rate > 0.0 {
        cfg.pool.entry_explore_rate
    } else {
        0.05
    };

    let pool_opts = PoolOptions {
        max_active: cfg.pool.max_active,
        idle_ttl: cfg.pool.idle_timeout,
        handshake_timeout: cfg.pool.handshake_timeout,
        failure_threshold: 3,
        failure_cooldown: cfg.pool.failure_backoff,
        session_ttl: cfg.pool.session_ttl,
        max_session_ttl: cfg.pool.max_session_ttl,
        max_sessions: cfg.pool.max_sessions,
        batch_ttl: cfg.pool.batch_ttl,
        max_batch_ttl: cfg.pool.max_batch_ttl,
        max_batches: cfg.pool.max_unique_batches,
        default_report_cooldown: cfg.pool.cooldown,
        max_report_cooldown: cfg.pool.max_session_ttl.max(cfg.pool.cooldown),
        preferred_ttl: cfg.pool.preferred_ttl,
        max_preferred_per_target: cfg.pool.preferred_max,
        ip_check_url: cfg.pool.ip_check_url.clone(),
        ip_check_timeout: cfg.pool.ip_check_timeout,
        ip_refresh_interval: cfg.pool.ip_refresh_interval,
        ip_check_concurrency: cfg.pool.ip_check_concurrency,
        max_conns_per_exit: cfg.pool.max_conns_per_exit,
        max_concurrent_conns: cfg.pool.max_concurrent_conns,
        new_tunnel_budget: cfg.pool.new_tunnels_per_window,
        new_tunnel_window: cfg.pool.new_tunnel_window,
        entry_explore_rate: explore_rate,
        ..PoolOptions::default()
    };

    let pool = Pool::new_with_specs(specs, entry_slots, pool_opts).map_err(|e| e.to_string())?;
    let inv_path = cfg.inventory_path();

    if !inv_path.is_empty() {
        match pool.load_inventory(Path::new(&inv_path)) {
            Ok(n) if n > 0 => {
                tracing::info!(loaded = n, "restored slot IP inventory");
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "could not load inventory file");
            }
        }
    }

    let allowed_clients = cfg.allowed_client_prefixes().map_err(|e| e.to_string())?;
    let guard = Arc::new(
        Guard::new(
            cfg.destinations.denied_cidrs.as_deref(),
            &cfg.destinations.allowed_ports,
        )
        .map_err(|e| e.to_string())?,
    );
    let proxy_deps = Arc::new(ProxyDeps {
        pool: pool.clone(),
        guard,
        allowed_clients: allowed_clients.clone(),
        password: cfg.access.password.clone(),
        require_auth: cfg.access.require_auth,
        require_policy: cfg.access.require_policy,
        dial_timeout: cfg.pool.dial_timeout,
        dial_attempts: cfg.pool.dial_attempts,
        idle_timeout: cfg.pool.relay_idle_timeout,
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    if !cfg.listen.socks5.is_empty() {
        let listener = TcpListener::bind(&cfg.listen.socks5)
            .await
            .map_err(|e| format!("bind socks5 {}: {e}", cfg.listen.socks5))?;
        let bound = listener.local_addr().map_err(|e| e.to_string())?;
        tracing::info!(addr = %bound, "listening SOCKS5 proxy");
        let deps = Arc::clone(&proxy_deps);
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let _ = proxy::socks5::serve_listener(listener, deps, rx).await;
        }));
    }

    if !cfg.listen.http.is_empty() {
        let listener = TcpListener::bind(&cfg.listen.http)
            .await
            .map_err(|e| format!("bind http {}: {e}", cfg.listen.http))?;
        let bound = listener.local_addr().map_err(|e| e.to_string())?;
        tracing::info!(addr = %bound, "listening HTTP proxy");
        let deps = Arc::clone(&proxy_deps);
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let _ = proxy::http::serve_listener(listener, deps, rx).await;
        }));
    }

    if !cfg.listen.control.is_empty() {
        let listener = TcpListener::bind(&cfg.listen.control)
            .await
            .map_err(|e| format!("bind control {}: {e}", cfg.listen.control))?;
        let bound = listener.local_addr().map_err(|e| e.to_string())?;
        tracing::info!(addr = %bound, "listening control API");
        let ctrl_opts = ControlOptions {
            pool: pool.clone(),
            allowed_clients,
            token: cfg.access.control_token.clone(),
            version: VERSION.to_string(),
            started_at: Utc::now(),
        };
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let _ = control::serve_listener(listener, ctrl_opts, rx).await;
        }));
    }

    // Background warmup (entries & WG preopen first, then embedded Tor bootstrap).
    let (tunnels_ready_tx, tunnels_ready_rx) = watch::channel(false);
    {
        let warmup_pool = pool.clone();
        let preopen = cfg.pool.preopen;
        tokio::spawn(async move {
            let warmed_tunnels = warmup_pool.warmup_tunnels(preopen).await;
            let _ = tunnels_ready_tx.send(true);
            let warmed_tor = warmup_pool.warmup_tor().await;
            tracing::info!(
                warmed = warmed_tunnels + warmed_tor,
                tunnels = warmed_tunnels,
                tor = warmed_tor,
                "background warmup complete"
            );
        });
    }

    // Proactive background IP refresh loop (refreshes missing/stale IPs ahead of
    // ip_refresh_interval so uniq=/not= never hit a freshness cliff).
    if !cfg.pool.ip_refresh_interval.is_zero() && !cfg.pool.ip_check_url.trim().is_empty() {
        let ip_pool = pool.clone();
        let ip_inv_path = (!inv_path.is_empty()).then(|| PathBuf::from(&inv_path));
        let mut ip_rx = shutdown_rx.clone();
        let mut ready_rx = tunnels_ready_rx;
        tasks.push(tokio::spawn(async move {
            while !*ready_rx.borrow() {
                tokio::select! {
                    res = ip_rx.changed() => {
                        if res.is_err() || *ip_rx.borrow() {
                            return;
                        }
                    }
                    res = ready_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
            }
            ip_pool.run_ip_refresh_loop(ip_inv_path, ip_rx).await;
        }));
    }

    // Periodic maintenance & inventory persistence loop.
    let maint_pool = pool.clone();
    let maint_inv_path = inv_path.clone();
    let mut maint_rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await;
        loop {
            tokio::select! {
                res = maint_rx.changed() => {
                    if res.is_err() || *maint_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    maint_pool.maintain();
                    if !maint_inv_path.is_empty() {
                        let _ = maint_pool.save_inventory(Path::new(&maint_inv_path));
                    }
                }
            }
        }
    }));

    // Optional Mullvad relay background refresh loop.
    if let Some(refresh) = mullvad_refresh {
        let refresh_pool = pool.clone();
        let mut rrx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(refresh.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    res = rrx.changed() => {
                        if res.is_err() || *rrx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let fetched = tokio::select! {
                            res = rrx.changed() => {
                                if res.is_err() || *rrx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = mullvad::fetch(&refresh.relays_url) => res,
                        };
                        match fetched {
                            Ok(list) => {
                                let exits: Vec<ExitSpec> = list
                                    .usable()
                                    .into_iter()
                                    .map(|r| ExitSpec {
                                        id: r.slot_id(),
                                        country: r.country.clone(),
                                        city: r.city(),
                                        provider: refresh.provider_id.clone(),
                                        socks_addr: r.socks_addr(),
                                    })
                                    .collect();
                                match refresh_pool.reconcile_relay_slots(specs_from_exits(exits)) {
                                    Ok(res) => {
                                        if !refresh.relays_cache.is_empty() {
                                            let _ = list.save(&refresh.relays_cache);
                                        }
                                        tracing::info!(
                                            added = res.added,
                                            removed = res.removed,
                                            retained = res.retained,
                                            "reconciled Mullvad relay slots"
                                        );
                                        if let Ok(new_entries) = entries::resolve_active_entries(
                                            &refresh.bundle,
                                            &refresh.entry_names,
                                            refresh.entry_auto,
                                            Some(&list),
                                        ) {
                                            let _ = refresh_pool.reconcile_entries(new_entries);
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(error = %e, "mullvad relay reconcile skipped");
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "mullvad relay refresh failed");
                            }
                        }
                    }
                }
            }
        }));
    }

    tracing::info!(
        slots = pool.len(),
        providers = pool.providers().len(),
        "global-egress ready"
    );

    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received, draining...");
    let _ = shutdown_tx.send(true);
    for t in tasks {
        let _ = t.await;
    }
    if !inv_path.is_empty() {
        let _ = pool.save_inventory(Path::new(&inv_path));
    }
    pool.close().await;
    Ok(())
}

struct MullvadRefreshSpec {
    provider_id: String,
    bundle: catalog::Bundle,
    entry_names: Vec<String>,
    entry_auto: usize,
    relays_url: String,
    relays_cache: String,
    interval: Duration,
}

async fn build_provider_specs(
    cfg: &Config,
) -> Result<(Vec<Spec>, Vec<catalog::Slot>, Option<MullvadRefreshSpec>), String> {
    let mut specs = Vec::new();
    let mut entry_slots = Vec::new();
    let mut refresh = None;

    for prov in &cfg.providers {
        if !prov.enabled {
            continue;
        }
        match prov.provider_type {
            ProviderType::Mullvad => {
                let (pspecs, pentries, prefresh) = load_mullvad_provider(cfg, prov).await?;
                specs.extend(pspecs);
                entry_slots.extend(pentries);
                if prefresh.is_some() {
                    refresh = prefresh;
                }
            }
            ProviderType::Wireguard => {
                let cat = prov
                    .wireguard
                    .as_ref()
                    .ok_or_else(|| format!("provider {:?}: missing catalog config", prov.id))?;
                let bundle = catalog::load(Path::new(&cat.path)).map_err(|e| e.to_string())?;
                specs.extend(specs_from_bundle(&bundle, &prov.id));
            }
            ProviderType::Socks5 => {
                let s5 = prov
                    .socks5
                    .as_ref()
                    .ok_or_else(|| format!("provider {:?}: missing [providers.socks5]", prov.id))?;
                specs.extend(specs_from_direct_socks(&prov.id, s5));
            }
            ProviderType::Tor => {
                let tor_cfg = prov.tor.clone().unwrap_or_default();
                let backend = Arc::new(TorBackend::new(prov.id.clone(), tor_cfg));
                specs.extend(specs_from_tor(&prov.id, backend));
            }
        }
    }

    if specs.is_empty() {
        return Err("no enabled providers produced any egress slots".into());
    }
    Ok((specs, entry_slots, refresh))
}

async fn load_mullvad_provider(
    cfg: &Config,
    prov: &Provider,
) -> Result<(Vec<Spec>, Vec<catalog::Slot>, Option<MullvadRefreshSpec>), String> {
    let mcfg = prov
        .mullvad
        .as_ref()
        .ok_or_else(|| format!("provider {:?}: missing Mullvad config", prov.id))?;
    let bundle = catalog::load(Path::new(&mcfg.catalog.path)).map_err(|e| e.to_string())?;
    if cfg.mode == Mode::Wireguard {
        return Ok((specs_from_bundle(&bundle, &prov.id), Vec::new(), None));
    }

    let cache_path = cfg.relay_cache_path(&mcfg.relays);
    let (list, fetched) =
        mullvad::load_or_fetch(&mcfg.relays.url, &cache_path, mcfg.relays.refresh)
            .await
            .map_err(|e| e.to_string())?;
    tracing::info!(
        provider = %prov.id,
        relays = list.relays.len(),
        usable = list.usable().len(),
        fetched,
        "loaded Mullvad relay list"
    );

    let exits: Vec<ExitSpec> = list
        .usable()
        .into_iter()
        .map(|r| ExitSpec {
            id: r.slot_id(),
            country: r.country.clone(),
            city: r.city(),
            provider: prov.id.clone(),
            socks_addr: r.socks_addr(),
        })
        .collect();
    let entries = entries::resolve_active_entries(
        &bundle,
        &mcfg.entries.slots,
        mcfg.entries.auto.max(1),
        Some(&list),
    )?;
    let refresh = if !mcfg.relays.refresh.is_zero() {
        Some(MullvadRefreshSpec {
            provider_id: prov.id.clone(),
            bundle,
            entry_names: mcfg.entries.slots.clone(),
            entry_auto: mcfg.entries.auto.max(1),
            relays_url: mcfg.relays.url.clone(),
            relays_cache: cache_path,
            interval: mcfg.relays.refresh,
        })
    } else {
        None
    };

    Ok((specs_from_exits(exits), entries, refresh))
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
