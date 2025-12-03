#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod codec;

pub use codec::Codec;

#[derive(thiserror::Error, Debug)]
pub enum CodecError {
    #[error("Message cannot be encoded")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("Message cannot be decoded")]
    Decode(#[from] rmp_serde::decode::Error),
}
