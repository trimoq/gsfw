use crate::models::{AppState, DashboardDto, FwService};
use anyhow::Context;
use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{Response, StatusCode, Uri},
    response::{ErrorResponse, IntoResponse},
};
use axum_oidc::OidcRpInitiatedLogout;
use extractors::{SourceAddr, UserInfo};
use std::str::FromStr;
use tracing::info;

mod extractors;

pub async fn claims_debug(user: UserInfo, addr: SourceAddr) -> impl IntoResponse {
    format!("b: {:?} {}", user, addr.0)
}

pub async fn dashboard(
    State(state): State<AppState>,
    user: UserInfo,
    addr: SourceAddr,
) -> Json<DashboardDto> {
    let roles = user.roles;
    let dto = DashboardDto {
        title: state.config.web.title,
        username: user.username,
        name: user.name,
        ip: addr.0.to_string(),
        services: state
            .config
            .core
            .services
            .iter()
            .enumerate()
            .filter(|(_i, s)| {
                check_access(&state.config.authorization.role_prefix, &roles, &s.roles).is_ok()
            })
            .map(|(i, s)| FwService::of(&i, s))
            .collect(),
    };
    Json(dto)
}

pub async fn logout(
    State(state): State<AppState>,
    logout: OidcRpInitiatedLogout,
) -> axum::response::Result<OidcRpInitiatedLogout> {
    let uri = Uri::from_str(&state.config.authentication.app_url).map_err(|e| {
        (StatusCode::INTERNAL_SERVER_ERROR, format!("error: {}", e)).into_response()
    })?;
    Ok(logout.with_post_logout_redirect(uri))
}

pub async fn post_service(
    State(state): State<AppState>,
    Path(service_id): Path<usize>,
    user: UserInfo,
    addr: SourceAddr,
) -> axum::response::Result<Response<Body>> {
    info!("Open service {} for {}", service_id, user.username);
    let svc = precondition(&state, service_id, user.roles)?;
    state
        .firewall
        .open(addr.0, svc.name.clone())
        .await
        .map_err(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, format!("error: {}", e)).into_response()
        })?;
    Ok((StatusCode::OK, "yes").into_response())
}

pub async fn delete_service(
    State(state): State<AppState>,
    Path(service_id): Path<usize>,
    user: UserInfo,
    addr: SourceAddr,
) -> axum::response::Result<Response<Body>> {
    info!("Close service {} for {}", service_id, user.username);
    let svc = precondition(&state, service_id, user.roles)?;
    state
        .firewall
        .close(addr.0, svc.name.clone())
        .await
        .map_err(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, format!("error: {}", e)).into_response()
        })?;
    Ok((StatusCode::OK, "yes").into_response())
}

fn precondition(
    state: &AppState,
    service_id: usize,
    roles: Vec<String>,
) -> Result<&crate::config::ServiceConfig, ErrorResponse> {
    let svc = state
        .services
        .get(&service_id)
        .context("unknown")
        .map_err(|e| (StatusCode::NOT_FOUND, format!("error: {}", e)).into_response())?;

    check_access(&state.config.authorization.role_prefix, &roles, &svc.roles)?;
    Ok(svc)
}

fn check_access(
    prefix: &String,
    claim_roles: &[String],
    required_roles: &[String],
) -> Result<(), AuthZError> {
    let allowed = required_roles
        .iter()
        .any(|r| claim_roles.contains(&format!("{}{}", prefix, r)));
    if !allowed {
        return Err(AuthZError {});
    }
    Ok(())
}

struct AuthZError {}
impl IntoResponse for AuthZError {
    fn into_response(self) -> Response<Body> {
        (
            StatusCode::UNAUTHORIZED,
            "Unauthorized to modify this service",
        )
            .into_response()
    }
}
