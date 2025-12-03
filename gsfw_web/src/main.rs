use std::{fs, net::SocketAddr, sync::Arc};

use anyhow::Context;
use axum::{
    Router,
    routing::{delete, get, post},
};
use clap::Parser;
use firewall::GsfwdFirewallUds;
use tokio::net::TcpListener;

mod auth;
mod config;
mod firewall;
mod handlers;
mod models;

use anyhow::Result;
use config::{Config, SomeOpts};
use models::AppState;
use tower_http::services::ServeDir;
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let config_content = fs::read_to_string("config_web.toml").context("Can't read config file")?;
    let mut config: Config = toml::from_str(&config_content).context("Can't parse config file")?;

    let opts = SomeOpts::parse();
    config.overwrite(opts);

    let firewall = match &config.firewall {
        config::FirewallConfig::Gsfwd(gsfwd_config) => GsfwdFirewallUds::new(gsfwd_config)?,
        config::FirewallConfig::Unused => todo!(),
    };

    let var_name = AppState {
        config: config.clone(),
        services: config.get_service_map(),
        firewall: Arc::new(firewall),
    };

    let mut router = Router::new();
    router = add_routes(router);

    if config.web.any_cors {
        warn!("CORS - Adding `Any` cors");
        router = add_cors(router);
    }

    info!("Setting up oidc");
    router = auth::add_oidc_layer(router, &config.authentication, &config.authorization).await;
    router = auth::add_session_layer(router, &config.web);

    if config.web.trace {
        info!("Enabled http trace output");
        router = router.layer(TraceLayer::new_for_http());
    }

    let svc = router
        .with_state(var_name)
        .into_make_service_with_connect_info::<SocketAddr>();

    let listener = TcpListener::bind(&config.web.listen_address).await?;
    info!("Listening on {}", config.web.listen_address);
    axum::serve(listener, svc).await?;
    Ok(())
}

fn add_routes(router: Router<AppState>) -> Router<AppState> {
    router
        .route("/logout", get(handlers::logout))
        .route("/claims_debug", get(handlers::claims_debug))
        .route("/summary", get(handlers::dashboard))
        .route("/service/{id}/", post(handlers::post_service))
        .route("/service/{id}/", delete(handlers::delete_service))
        .route_service("/", ServeDir::new("./templates"))
}
fn add_cors(router: Router<AppState>) -> Router<AppState> {
    let cors = CorsLayer::new()
        .allow_methods(Any)
        .allow_headers(Any)
        .allow_origin(Any);

    router.layer(cors)
}
