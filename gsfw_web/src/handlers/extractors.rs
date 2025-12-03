use std::net::{IpAddr, SocketAddr};

use axum::{
    Extension, RequestPartsExt,
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, StatusCode, request::Parts},
    response::IntoResponse,
};
use axum_oidc::OidcClaims;
use tracing::{debug, warn};

use crate::{AppState, auth::RealmAccessAdditionalClaims};

#[derive(Clone, Debug)]
pub struct UserInfo {
    pub roles: Vec<String>,
    pub name: String,
    pub username: String,
}

impl FromRequestParts<AppState> for UserInfo {
    type Rejection = axum::response::Response;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // for later
        // let headers = HeaderMap::from_request_parts(parts, state)
        //     .await
        //     .map_err(|err| match err {})?;
        let Extension(claims) = parts
            .extract::<Extension<OidcClaims<RealmAccessAdditionalClaims>>>()
            .await
            .map_err(|err| err.into_response())?;

        let name = &claims
            .name()
            .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "user without name").into_response())?
            .get(None)
            .ok_or(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "user without localized name",
                )
                    .into_response(),
            )?;

        let username = claims
            .preferred_username()
            .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "user without name").into_response())?
            .to_string();

        let roles = &claims.additional_claims().realm_access.roles;

        Ok(UserInfo {
            username,
            name: name.to_string(),
            roles: roles.clone(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct SourceAddr(pub IpAddr);

impl FromRequestParts<AppState> for SourceAddr {
    // type Rejection = <Extension<Self> as FromRequestParts<S>>::Rejection;
    type Rejection = axum::response::Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let ip = match &state.config.web.source_addr_cookie {
            Some(name) => {
                let headers = HeaderMap::from_request_parts(parts, state)
                    .await
                    .map_err(|err| match err {})?;
                match headers.get(name) {
                    Some(hdr_value) => {
                        let hdr = hdr_value
                            .to_str()
                            .map_err(|_| {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "sneaky bad request, huh?",
                                )
                                    .into_response()
                            })?
                            .parse()
                            .map_err(|_| {
                                (StatusCode::INTERNAL_SERVER_ERROR, "sneaky bad ip, huh?")
                                    .into_response()
                            })?;
                        debug!("Extracted ip from header: {}", hdr);
                        Ok(hdr)
                    }
                    None => {
                        warn!("Source addr header specified but not set");
                        Err((StatusCode::INTERNAL_SERVER_ERROR, "no ip extracted").into_response())
                    }
                }
            }
            None => {
                let Extension(addr) = parts
                    .extract::<Extension<ConnectInfo<SocketAddr>>>()
                    .await
                    .map_err(|err| err.into_response())?;
                debug!("Extracted ip from request: {}", addr.ip());
                Ok(addr.ip())
            }
        };

        Ok(SourceAddr(ip?))
    }
}
