use std::{
    fmt::Display,
    fs::{self},
    os::unix::fs::PermissionsExt,
    path::Path,
    pin::Pin,
    sync::Arc,
};

use gsfw_api::{
    FirewallChangeRequest, FirewallChangeResponse, FirewallChangeStatus, FirewallStatusRequest,
    Message,
};
use gsfw_codec::{Codec, CodecError};
use gsfw_crypto::{Config, CryptoErr, ServerSession};
use log::{debug, error, info, trace, warn};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UnixListener,
    task::{self},
};
use tokio_openssl::SslStream;

use crate::{
    config::SocketConfig,
    fw::{Firewall, FwError, FwResult},
    rules::{EvalResult, Reason, Rules},
};

pub struct Ctx {
    pub fw: Arc<Firewall>,
    pub rules: Rules,
    pub sock_cfg: SocketConfig,
}

#[derive(thiserror::Error, Debug)]
pub enum UdsErr {
    #[error("UDS IO err")]
    Io(#[source] std::io::Error),
    #[error("Crypto error")]
    Crypto(#[source] CryptoErr),
    #[error("Codec error")]
    Codec(#[source] CodecError),
    #[error("Protocol error")]
    Protocol,
}

pub async fn start_uds(context: Ctx) {
    let ctx = Arc::new(context);
    let listener = create_socket(&ctx.sock_cfg);

    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                if !socket_creds_ok(&ctx.sock_cfg, &stream) {
                    warn!("Unauthorized");
                    return;
                }
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    match handle_connection(stream, ctx).await {
                        Ok(_) => debug!("Connection completed successfully"),
                        Err(e) => warn!("Connection completed with error: {e}"),
                    }
                });
            }
            Err(e) => {
                warn!("Error on accept listener: {e}")
            }
        }
    }
}

fn create_socket(cfg: &SocketConfig) -> UnixListener {
    let sock_path = &cfg.path;
    if Path::new(&sock_path).exists() {
        fs::remove_file(sock_path).expect("Could not remove previous socket file");
    }
    let original_umask = unsafe { libc::umask(0o077) };
    let listener = UnixListener::bind(sock_path).expect("Could not bind socket");
    std::os::unix::fs::chown(sock_path, Some(1000), Some(1000)).expect("Could not cown socket");
    let perm = PermissionsExt::from_mode(0o660);
    fs::set_permissions(sock_path, perm).expect("Could not set permissions");
    unsafe {
        libc::umask(original_umask);
    };
    listener
}

fn socket_creds_ok(cfg: &SocketConfig, stream: &tokio::net::UnixStream) -> bool {
    let cred = match stream.peer_cred() {
        Ok(c) => c,
        Err(_) => return false,
    };
    let uid = cred.uid();
    let gid = cred.gid();
    let pid = cred.pid();
    let uid_ok = cfg
        .allowed_uid
        .map(|allowed_uid| allowed_uid == uid)
        .unwrap_or(true);
    let gid_ok = cfg
        .allowed_gid
        .map(|allowed_gid| allowed_gid == gid)
        .unwrap_or(true);
    let res = uid_ok && gid_ok;
    debug!("Check creds: uid:{uid}, gid:{gid}, pid:{pid:?}, passed: {res}");
    res
}

async fn handle_connection(stream: tokio::net::UnixStream, ctx: Arc<Ctx>) -> Result<(), UdsErr> {
    let mut buffer = [0u8; 1024];
    let mut rb = ReadBuf::new(&mut buffer);
    let cfg = Config::new_config(ctx.sock_cfg.crypto.clone()).map_err(UdsErr::Crypto)?;
    let codec = Codec::new();
    let session = ServerSession::new(cfg).map_err(UdsErr::Crypto)?;

    let ssl = session.ssl();
    let mut stream = SslStream::new(ssl, stream)
        .map_err(CryptoErr::ContextErr)
        .map_err(UdsErr::Crypto)?;

    Pin::new(&mut stream)
        .accept()
        .await
        .map_err(CryptoErr::SslErr)
        .map_err(UdsErr::Crypto)?;

    let m = stream.read_buf(&mut rb).await.map_err(UdsErr::Io)?;
    debug!("Received message of {m} bytes");

    let msg = codec.decode(&buffer).map_err(UdsErr::Codec)?;
    trace!("msg:#?");
    match msg {
        gsfw_api::Message::FirewallChangeRequest(request) => {
            handle_firewall_change_request(stream, ctx, codec, request).await
        }
        gsfw_api::Message::FirewallStatusRequest(request) => {
            handle_firewall_status_request(stream, ctx, codec, request).await
        }
        _ => Err(UdsErr::Protocol),
    }
}

async fn handle_firewall_change_request<S>(
    mut stream: S,
    ctx: Arc<Ctx>,
    codec: Codec,
    request: FirewallChangeRequest,
) -> Result<(), UdsErr>
where
    S: AsyncWrite + Unpin,
{
    let response = handle_request(ctx, request).await;
    let msg = Message::FirewallChangeResponse(response);
    let response = codec.encode(&msg).map_err(UdsErr::Codec)?;
    stream.write_all(&response).await.map_err(UdsErr::Io)?;

    debug!("Done writing to socket");
    Ok(())
}

async fn handle_firewall_status_request<S>(
    _stream: S,
    _ctx: Arc<Ctx>,
    _codec: Codec,
    _request: FirewallStatusRequest,
) -> Result<(), UdsErr>
where
    S: AsyncWrite + Unpin,
{
    todo!("unimplemented")
}

async fn handle_request(ctx: Arc<Ctx>, request: FirewallChangeRequest) -> FirewallChangeResponse {
    debug!("Handling request {request:?}");
    let outcome = match ctx.rules.eval(&request) {
        EvalResult::Granted => {
            let request = request.clone();
            task::spawn_blocking(move || ctx.fw.apply(request))
                .await
                .unwrap_or(Err(FwError::Unknown))
                .into()
        }
        EvalResult::Denied(reason) => map_deny(ctx, reason),
    };
    info!("Done with request: {request:?} -> {outcome}");
    outcome.into()
}

fn map_deny(ctx: Arc<Ctx>, reason: Reason) -> Outcome {
    let output_reason = match ctx.sock_cfg.mask_errors {
        Some(true) => crate::rules::Reason::Redacted,
        _ => reason,
    };
    Outcome::Denied(DenyReason::Rules(EvalResult::Denied(output_reason)))
}

#[derive(Debug)]
enum Outcome {
    Ok,
    Err(FwError),
    Denied(DenyReason),
}
#[derive(Debug)]
enum DenyReason {
    Rules(EvalResult),
    _Unspecified,
}
impl From<FwResult> for Outcome {
    fn from(value: FwResult) -> Self {
        match value {
            Ok(_) => Outcome::Ok,
            Err(e) => Outcome::Err(e),
        }
    }
}
impl Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Ok => write!(f, "Ok"),
            Outcome::Err(e) => write!(f, "Error: {e:?}"),
            Outcome::Denied(deny_reason) => write!(f, "Denied: {}", deny_reason),
        }
    }
}
impl Display for DenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DenyReason::Rules(eval_result) => write!(f, "Rules: {:?}", eval_result),
            _ => write!(f, "Unspecified"),
        }
    }
}

impl From<Outcome> for FirewallChangeResponse {
    fn from(value: Outcome) -> Self {
        FirewallChangeResponse {
            status: match value {
                Outcome::Ok => FirewallChangeStatus::Ok,
                Outcome::Err(fw_error) => FirewallChangeStatus::Err(format!("Error: {fw_error:?}")),
                Outcome::Denied(deny_reason) => {
                    FirewallChangeStatus::Err(format!("Denied: {deny_reason:?}"))
                }
            },
        }
    }
}
