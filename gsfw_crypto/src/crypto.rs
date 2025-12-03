use std::{ffi::CString, io::Write};

use crate::{Config, CryptoErr};
use openssl::{
    error::ErrorStack,
    ssl::{Ssl, SslContext, SslMethod, SslRef},
};

trait SslServerCallback = Fn(&mut SslRef, Option<&[u8]>, &mut [u8]) -> Result<usize, ErrorStack>;
trait SslClientCallback =
    Fn(&mut SslRef, Option<&[u8]>, &mut [u8], &mut [u8]) -> Result<usize, ErrorStack>;

pub struct ServerSession {
    ssl: Ssl,
}

pub struct ClientSession {
    ssl: Ssl,
}

impl ServerSession {
    pub fn new(cfg: Config) -> Result<Self, CryptoErr> {
        let mut ctx =
            SslContext::builder(SslMethod::tls_server()).map_err(CryptoErr::ContextErr)?;
        setup_context(&cfg, &mut ctx)?;
        ctx.set_psk_server_callback(psk_server_callback(cfg.identity, cfg.secret_key));
        let ssl: Ssl = Ssl::new(&ctx.build()).map_err(CryptoErr::ContextErr)?;
        Ok(ServerSession { ssl })
    }

    pub fn ssl(self) -> Ssl {
        self.ssl
    }
}

impl ClientSession {
    pub fn new(cfg: Config) -> Result<Self, CryptoErr> {
        let mut ctx =
            SslContext::builder(SslMethod::tls_client()).map_err(CryptoErr::ContextErr)?;
        setup_context(&cfg, &mut ctx)?;
        ctx.set_psk_client_callback(psk_client_callback(cfg.identity, cfg.secret_key));
        let ssl: Ssl = Ssl::new(&ctx.build()).map_err(CryptoErr::ContextErr)?;
        Ok(ClientSession { ssl })
    }
    pub fn ssl(self) -> Ssl {
        self.ssl
    }
}

fn psk_server_callback(configured_identity: CString, key_bytes: Vec<u8>) -> impl SslServerCallback {
    move |_ssl, identity, psk_out| {
        let required_len = key_bytes.len();
        let available_len = psk_out.len();
        let client_identity = identity.ok_or_else(ErrorStack::get)?;

        if eq(configured_identity.as_bytes(), client_identity) && available_len >= required_len {
            psk_out[..required_len].copy_from_slice(&key_bytes);
            Ok(required_len)
        } else {
            Err(ErrorStack::get())
        }
    }
}

fn psk_client_callback(configured_identity: CString, key_bytes: Vec<u8>) -> impl SslClientCallback {
    move |_ssl, _hint, mut id_out: &mut [u8], psk_out: &mut [u8]| {
        let c_identity =
            CString::new(configured_identity.clone()).map_err(|_| ErrorStack::get())?;
        let id_bytes = c_identity.as_bytes();

        let required_key_len = key_bytes.len();
        let required_id_len = id_bytes.len();

        let available_key_len = psk_out.len();
        let available_id_len = id_out.len();

        if available_key_len < required_key_len || available_id_len < required_id_len {
            return Err(ErrorStack::get());
        }
        psk_out[..required_key_len].copy_from_slice(&key_bytes);
        match id_out.write_all(id_bytes) {
            Ok(_) => Ok(required_key_len),
            Err(_) => Err(ErrorStack::get()),
        }
    }
}

fn eq(configured_identity: &[u8], client_identity: &[u8]) -> bool {
    constant_time_eq::constant_time_eq(configured_identity, client_identity)
}

fn setup_context(
    cfg: &Config,
    ctx: &mut openssl::ssl::SslContextBuilder,
) -> Result<(), ErrorStack> {
    ctx.set_min_proto_version(Some(cfg.hardcoded.pinned_tls_version))?;
    ctx.set_max_proto_version(Some(cfg.hardcoded.pinned_tls_version))?;
    ctx.set_cipher_list(cfg.hardcoded.cipher)?;
    Ok(())
}

#[cfg(test)]
mod test {
    use crate::{ClientSession, Config, CryptoConfig, ServerSession};
    use bytes::{BufMut, Bytes, BytesMut};
    use std::{
        cell::RefCell,
        io::{Read, Write},
        sync::mpsc::{self, Receiver, Sender},
        thread::{self},
    };

    #[test]
    fn test_with_byte_transport() {
        let cfg = CryptoConfig {
            identity: "test123".into(),
            secret_key: "2af6XuTp1QAM5c9Gh1iHfLKmVfOLzMXpmgIARPvBnD4=".into(),
        };
        let cfg = Config::new_config(cfg).unwrap();
        let server = ServerSession::new(cfg.clone()).unwrap();
        let client = ClientSession::new(cfg.clone()).unwrap();

        let (client_channel, server_channel) = BufferTransport::new(4096);

        thread::spawn(move || {
            let mut ch = client.ssl().connect(client_channel).unwrap();
            ch.write_all(b"test123").unwrap();
            ch.flush().unwrap();
            ch.shutdown().unwrap();
        });

        let mut ch = server.ssl().accept(server_channel).unwrap();
        let mut b = vec![0u8; 200];
        ch.read_to_end(&mut b).unwrap();

        let s = String::from_utf8(b).unwrap();
        println!(" -> {s}");
    }
    struct BufferTransport {}

    impl BufferTransport {
        pub fn new(size: usize) -> (BufferChannel, BufferChannel) {
            let (tx_up, rx_up) = mpsc::channel();
            let (tx_down, rx_down) = mpsc::channel();
            let up = BufferChannel {
                inner: BytesMut::with_capacity(size),
                tx: tx_up,
                rx: rx_down,
                cached_buf: RefCell::new(None),
            };
            let down: BufferChannel = BufferChannel {
                inner: BytesMut::with_capacity(size),
                tx: tx_down,
                rx: rx_up,
                cached_buf: RefCell::new(None),
            };
            (up, down)
        }
    }
    pub struct BufferChannel {
        inner: BytesMut,
        tx: Sender<Bytes>,
        rx: Receiver<Bytes>,
        cached_buf: RefCell<Option<Bytes>>,
    }

    impl Read for BufferChannel {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let cached = self.cached_buf.get_mut();
            let this_buf = match cached {
                Some(c) => {
                    let res = c.split_to(buf.len());
                    if c.len() == 0 {
                        *cached = None;
                    }
                    res
                }
                None => {
                    let mut rcv_buf = self.rx.recv().unwrap();
                    let res = rcv_buf.split_to(buf.len());
                    if rcv_buf.len() > 0 {
                        cached.replace(rcv_buf);
                    }
                    res
                }
            };
            let bytes_read = this_buf.len();
            buf.copy_from_slice(&this_buf);
            Ok(bytes_read)
        }
    }

    impl Write for BufferChannel {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.inner.put(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            let other = self.inner.split().freeze();
            let _ = other.len();
            self.tx.send(other).unwrap();
            Ok(())
        }
    }
    impl core::fmt::Debug for BufferChannel {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("BufferChannel").finish()
        }
    }
}
