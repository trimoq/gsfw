#![feature(unix_socket_ancillary_data)]
use std::fs;
use std::os::unix::net::UnixStream;
use std::{net::IpAddr, process::exit};

use anyhow::Context;
use anyhow::Result;
use clap::Parser;
use gsfw_api::{FirewallChangeAction, FirewallChangeRequest, FirewallChangeStatus};
use gsfw_codec::Codec;
use gsfw_crypto::{ClientSession, Config, CryptoConfig};
use std::io::prelude::*;

mod config;

#[derive(Parser)]
#[command(name = "firewall-client")]
#[command(about = "Client for firewall change requests")]
struct Args {
    #[arg(short, long)]
    ip: IpAddr,
    #[arg(short, long)]
    service: String,
    #[arg(short, long, default_value = "config_daemon.toml")]
    config_file: String,
    #[arg(value_enum, short, long)]
    action: LocalFirewallChangeAction,
}

#[derive(clap::ValueEnum, Clone, Default, Debug)]
enum LocalFirewallChangeAction {
    #[default]
    Open,
    Close,
}

impl From<LocalFirewallChangeAction> for FirewallChangeAction {
     fn from(val: LocalFirewallChangeAction) -> Self {
         match val {
            LocalFirewallChangeAction::Open => FirewallChangeAction::Open,
            LocalFirewallChangeAction::Close => FirewallChangeAction::Close,
        }
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    let config_content = fs::read_to_string(args.config_file)
        .context("Can't read config file")?;
    let config: config::Config =
        toml::from_str(&config_content).context("Can't parse config file")?;

    let stream = UnixStream::connect(config.socket.path)
        .context("Could not connect to socket")?;

    let request = FirewallChangeRequest {
        action: args.action.into(),
        ip: args.ip,
        name: args.service,
    };

    let cfg = CryptoConfig {
        secret_key: config.socket.crypto.secret_key,
        identity: config.socket.crypto.identity,
    };
    let cfg = Config::new_config(cfg)
        .context("Problem with crypto config")?;
    let session = ClientSession::new(cfg)
        .context("Problem with crypto init")?;

    let mut stream = session
        .ssl()
        .connect(stream)
        .context("Problem with handshake")?;

    let mut buffer = [0; 1024];
    let codec = Codec::new();

    let msg = gsfw_api::Message::FirewallChangeRequest(request);
    let b = codec
        .encode(&msg)
        .context("Problem with encoding request")?;
    stream.write_all(&b)?;

    let n = stream.read(&mut buffer)?;
    let rcv_msg = codec
        .decode(&buffer[..n])
        .context("Problem with decoding response")?;
    
    match rcv_msg {
        gsfw_api::Message::FirewallChangeResponse(response)
            if response.status == FirewallChangeStatus::Ok =>
        {
            println!("Ok")
        }
        gsfw_api::Message::FirewallChangeResponse(response) => {
            println!("Nack: {:?}", response.status);
            exit(-1)
        }
        _ => println!("nah"),
    }
    Ok(())
}
