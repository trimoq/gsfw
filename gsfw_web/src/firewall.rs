use std::net::IpAddr;
use std::pin::Pin;

use anyhow::Context;
use anyhow::Ok;
use gsfw_api::FirewallChangeRequest;
use gsfw_codec::Codec;
use gsfw_crypto::ClientSession;
use gsfw_crypto::Config as TlsConfig;
use gsfw_crypto::CryptoConfig;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixSocket;
use tokio_openssl::SslStream;
use tracing::debug;

use crate::config::GsfwdConfig;
use anyhow::Result;

#[derive(Clone, Debug)]
pub(crate) struct GsfwdFirewallUds {
    tls_cfg: TlsConfig,
    cfg: GsfwdConfig,
}

impl GsfwdFirewallUds {
    pub(crate) fn new(config: &GsfwdConfig) -> Result<Self> {
        let cfg = CryptoConfig {
            secret_key: config.crypto.secret_key.clone(),
            identity: config.crypto.identity.clone(),
        };
        let tls_cfg: TlsConfig =
            TlsConfig::new_config(cfg).context("Problem with crypto config")?;

        Ok(GsfwdFirewallUds {
            tls_cfg,
            cfg: config.clone(),
        })
    }

    pub async fn open(&self, ip: IpAddr, service: String) -> Result<()> {
        self.modify_fw(ip, service, gsfw_api::FirewallChangeAction::Open)
            .await
    }
    pub async fn close(&self, ip: IpAddr, service: String) -> Result<()> {
        self.modify_fw(ip, service, gsfw_api::FirewallChangeAction::Close)
            .await
    }
    pub async fn modify_fw(
        &self,
        ip: IpAddr,
        service: String,
        op: gsfw_api::FirewallChangeAction,
    ) -> Result<()> {
        let session =
            ClientSession::new(self.tls_cfg.clone()).context("Problem with crypto init")?;

        let socket = UnixSocket::new_stream().context("No more FD")?;
        let stream = socket
            .connect(&self.cfg.path)
            .await
            .context("Could not connect to socket")?;

        let mut stream =
            SslStream::new(session.ssl(), stream).context("Problem with crypto setup")?;

        Pin::new(&mut stream)
            .connect()
            .await
            .context("Problem with crypto connect")?;

        let codec = Codec::new();
        let request = FirewallChangeRequest {
            action: op,
            ip,
            name: service,
        };

        let msg = gsfw_api::Message::FirewallChangeRequest(request);
        let b = codec
            .encode(&msg)
            .context("Problem with encoding request")?;
        stream.write(&b).await.context("Write failed")?;

        stream.flush().await.context("Flush failed")?;

        let mut buf = vec![0; 128];
        let num = stream
            .read(&mut buf)
            .await
            .context("Reading fw response failed")?;
        debug!("Read {num} bytes");
        Ok(())
    }
}
