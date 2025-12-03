use std::path::PathBuf;

use gsfw_crypto::CryptoConfig;
use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct Config {
    pub socket: SocketConfig,
}

#[derive(Deserialize, Clone)]
pub(crate) struct SocketConfig {
    pub path: PathBuf,
    pub crypto: CryptoConfig,
}
