use std::path::PathBuf;

use gsfw_crypto::CryptoConfig;
use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct Config {
    pub firewall: FirewallConfig,
    pub socket: SocketConfig,
    pub rules: RuleConfig,
}

#[derive(Deserialize, Clone)]
pub(crate) struct SocketConfig {
    pub path: PathBuf,
    pub crypto: CryptoConfig,
    pub allowed_uid: Option<u32>,
    pub allowed_gid: Option<u32>,
    pub mask_errors: Option<bool>,
}

#[derive(Deserialize, Clone)]
pub(crate) struct FirewallConfig {
    pub table: String,
    pub jump_chain: String,
    pub filter_chain_prefix: String,
}

#[derive(Deserialize, Clone, Default)]
pub(crate) struct RuleConfig {
    pub service: Vec<ServiceConfig>,
    pub allow_ipv4: Option<bool>,
    pub allow_ipv6: Option<bool>,
    pub allow_loopback: Option<bool>,
    pub allow_fishy: Option<bool>,
}

#[derive(Deserialize, Clone)]
pub(crate) struct ServiceConfig {
    pub name: String,
    pub protocol: Protocol,
    pub ports: Vec<u16>,
}

#[derive(Deserialize, Clone, PartialEq)]
pub(crate) enum Protocol {
    Tcp,
    Udp,
    TcpUdp,
}
