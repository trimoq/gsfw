#![feature(trait_alias)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::ffi::CString;
use std::fmt;

use base64::DecodeError;
use openssl::ssl::SslVersion;
use serde::Deserialize;

mod crypto;

pub use crypto::ClientSession;
pub use crypto::ServerSession;

use base64::{Engine, prelude::BASE64_STANDARD};

#[derive(Deserialize, Clone, Debug)]
pub struct CryptoConfig {
    pub identity: String,
    pub secret_key: String,
}

#[derive(Clone, Debug)]
pub struct HardcodedCryptoConfig {
    pub cipher: &'static str,
    pub pinned_tls_version: SslVersion,
    pub cipher_key_len_bits: usize,
}

const DEFAULT_HARDCODED: HardcodedCryptoConfig = HardcodedCryptoConfig {
    cipher: "ECDHE-PSK-CHACHA20-POLY1305",
    pinned_tls_version: SslVersion::TLS1_2,
    cipher_key_len_bits: 256,
};

#[derive(Clone, Debug)]
pub struct Config {
    identity: CString,
    secret_key: Vec<u8>,
    hardcoded: HardcodedCryptoConfig,
}

impl Config {
    pub fn new_config(cfg: CryptoConfig) -> Result<Self, CryptoErr> {
        let secret_key = BASE64_STANDARD
            .decode(cfg.secret_key)
            .map_err(CryptoErr::KeyEncoding)?;

        let len: usize = secret_key.len();
        if len * 8 != DEFAULT_HARDCODED.cipher_key_len_bits {
            return Err(CryptoErr::KeyLen);
        }

        let identity = CString::new(cfg.identity).map_err(|_| CryptoErr::IdConfigErrror)?;

        Ok(Config {
            identity,
            secret_key,
            hardcoded: DEFAULT_HARDCODED,
        })
    }
}

#[derive(thiserror::Error, Debug)]
pub enum CryptoErr {
    #[error("Key encoding error, ensure it's properly base64 encoded")]
    KeyEncoding(#[from] DecodeError),
    #[error("Key length error.")]
    KeyLen,
    #[error("OpenSSL error stack error")]
    ContextErr(#[from] openssl::error::ErrorStack),
    #[error("Ssl error")]
    SslErr(#[from] openssl::ssl::Error),
    #[error("TLS handshake error")]
    HandshakeError(String),
    #[error("Identity configuration error")]
    IdConfigErrror,
}
impl<S: fmt::Debug> From<openssl::ssl::HandshakeError<S>> for CryptoErr {
    fn from(err: openssl::ssl::HandshakeError<S>) -> Self {
        Self::HandshakeError(format!("HandshakeError: {err}"))
    }
}
