//! `global-egress` Rust v2 — single-binary rotating egress proxy combining
//! userspace WireGuard (`gotatun` + `smoltcp`), Mullvad, NordVPN, external
//! SOCKS5, and embedded Tor (`arti-client`).

pub mod catalog;
pub mod cli;
pub mod config;
pub mod control;
pub mod georoute;
pub mod mullvad;
pub mod netguard;
pub mod nordvpn;
pub mod policy;
pub mod pool;
pub mod proxy;
pub mod socksdial;
pub mod tor;
pub mod wgtunnel;
