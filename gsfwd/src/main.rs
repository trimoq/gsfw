use anyhow::{Context, Result};
use config::{Config, SocketConfig};
use fw::Firewall;
use log::{debug, info};
use rules::Rules;
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
use tokio::{runtime::Builder, select};
use uds::{Ctx, start_uds};

mod config;
mod fw;
mod rules;
mod uds;

fn main() -> Result<()> {
    env_logger::init();

    let rt = Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("context")?;

    let config_content =
        fs::read_to_string("config_daemon.toml").context("Can't read config file")?;
    let config: Config = toml::from_str(&config_content).context("Can't parse config file")?;

    let fw = Firewall::new(&config.firewall, &config.rules);

    let rules = Rules::new(&config.rules);

    let res = rt.block_on(do_the_thing(fw, rules, config.socket));
    debug!("Shutdown runtime");
    rt.shutdown_timeout(Duration::from_secs(1));
    debug!("gsfwd done");
    res
}

async fn do_the_thing(fw: Firewall, rules: Rules, sock_cfg: SocketConfig) -> Result<()> {
    info!("Installing signal handler");
    let mut sig = signal(SignalKind::interrupt())?;

    fw.prepare().await?;

    let fw: Arc<Firewall> = Arc::new(fw);
    let ctx = Ctx {
        fw: fw.clone(),
        rules,
        sock_cfg,
    };

    select! {
        _ = start_uds(ctx) => {
            info!("uds returned?");
        }
        _ = sig.recv() => {
            info!("sigint received");
        }
    }
    fw.close().await?;
    Ok(())
}
