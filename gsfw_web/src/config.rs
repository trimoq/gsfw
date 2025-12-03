use std::{collections::HashMap, path::PathBuf};

use clap::Parser;
use gsfw_crypto::CryptoConfig;
use serde::Deserialize;

#[derive(Clone, Deserialize, Parser, Debug)]
#[command(version, about, long_about = None)]
pub struct SomeOpts {
    #[arg(long, env)]
    pub app_url: Option<String>,
    #[arg(long, env)]
    pub oid_issuer: Option<String>,
    #[arg(long, env)]
    pub oid_client_id: Option<String>,
    #[arg(long, env)]
    pub oid_client_secret: Option<String>,
    #[arg(long, env)]
    pub role_prefix: Option<String>,
    #[arg(long, env)]
    pub mandatory_role: Option<String>,
    #[arg(long, env)]
    pub uds_path: Option<PathBuf>,
    #[arg(long, env)]
    pub secure_cookies: Option<bool>,
    #[arg(long, env)]
    pub any_cors: Option<bool>,
    #[arg(long, env)]
    pub web_trace: Option<bool>,
    #[arg(long, env)]
    pub listen_address: Option<String>,
    #[arg(long, env)]
    pub uds_identity: Option<String>,
    #[arg(long, env)]
    pub uds_secret_key: Option<String>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    pub core: CoreConfig,
    pub authentication: AuthNConfig,
    pub authorization: AuthZConfig,
    pub web: WebConfig,
    pub firewall: FirewallConfig,
}

impl Config {
    pub(crate) fn get_service_map(&self) -> HashMap<usize, ServiceConfig> {
        self.core
            .services
            .clone()
            .into_iter()
            .enumerate()
            .collect()
    }
    pub fn overwrite(&mut self, opts: SomeOpts) {
        if let Some(app_url) = opts.app_url {
            self.authentication.app_url = app_url;
        }
        if let Some(issuer) = opts.oid_issuer {
            self.authentication.issuer = issuer;
        }
        if let Some(client_id) = opts.oid_client_id {
            self.authentication.client_id = client_id;
        }
        if let Some(client_secret) = opts.oid_client_secret {
            self.authentication.client_secret = client_secret;
        }

        if let Some(role_prefix) = opts.role_prefix {
            self.authorization.role_prefix = role_prefix;
        }
        if let Some(mandatory_role) = opts.mandatory_role {
            self.authorization.mandatory_role = Some(mandatory_role);
        }

        if let Some(secure_cookies) = opts.secure_cookies {
            self.web.secure_cookies = secure_cookies;
        }
        if let Some(any_cors) = opts.any_cors {
            self.web.any_cors = any_cors;
        }
        if let Some(trace) = opts.web_trace {
            self.web.trace = trace;
        }
        if let Some(listen_address) = opts.listen_address {
            self.web.listen_address = listen_address;
        }
        if let FirewallConfig::Gsfwd(gsfwd) = &mut self.firewall {
            if let Some(uds_path) = opts.uds_path {
                gsfwd.path = uds_path;
            }
            if let Some(identity) = opts.uds_identity {
                gsfwd.crypto.identity = identity;
            }
            if let Some(secret_key) = opts.uds_secret_key {
                gsfwd.crypto.secret_key = secret_key;
            }
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct AuthNConfig {
    pub app_url: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct AuthZConfig {
    pub role_prefix: String,
    pub mandatory_role: Option<String>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct WebConfig {
    pub title: String,
    pub secure_cookies: bool,
    pub any_cors: bool,
    pub trace: bool,
    pub listen_address: String,
    pub source_addr_cookie: Option<String>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct CoreConfig {
    pub services: Vec<ServiceConfig>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ServiceConfig {
    pub name: String,
    pub icon: String,
    pub roles: Vec<String>,
}

#[derive(Deserialize, Clone, Debug)]
pub(crate) enum FirewallConfig {
    Gsfwd(GsfwdConfig),
    Unused,
}

#[derive(Deserialize, Clone, Debug)]
pub(crate) struct GsfwdConfig {
    pub path: PathBuf,
    pub crypto: CryptoConfig,
}
