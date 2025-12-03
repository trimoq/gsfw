use axum::{
    Router,
    error_handling::HandleErrorLayer,
    extract::{Request, State},
    http::{StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use axum_oidc::{
    AdditionalClaims, OidcAuthLayer, OidcClaims, OidcLoginLayer,
    error::MiddlewareError,
};
use serde::{Deserialize, Serialize};
use tower::ServiceBuilder;
use tower_sessions::{
    Expiry, MemoryStore, SessionManagerLayer,
    cookie::{self, SameSite},
};
use tracing::debug;

use crate::config::{AuthNConfig, AuthZConfig, WebConfig};

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct RealmAccessAdditionalClaims {
    pub realm_access: Roles,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct Roles {
    pub roles: Vec<String>,
}

impl AdditionalClaims for RealmAccessAdditionalClaims {}
impl openidconnect::AdditionalClaims for RealmAccessAdditionalClaims {}

pub(crate) fn add_session_layer<S>(app: Router<S>, _cfg: &WebConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let session_store = MemoryStore::default();
    let session_layer = SessionManagerLayer::new(session_store)
        .with_secure(false)
        .with_same_site(SameSite::Lax)
        .with_expiry(Expiry::OnInactivity(cookie::time::Duration::seconds(120)));
    app.layer(session_layer)
}

async fn require_mandatory_role(
    State(state): State<AuthZConfig>,
    request: Request,
    next: Next,
) -> Response {
    let tkn = request
        .extensions()
        .get::<OidcClaims<RealmAccessAdditionalClaims>>();
    match tkn {
        Some(tkn) => {
            let ok = match state.mandatory_role {
                Some(role) => tkn.additional_claims().realm_access.roles.contains(&role),
                None => true,
            };
            debug!("roles ok: {ok}");
            if ok {
                next.run(request).await
            } else {
                (StatusCode::FORBIDDEN, "Forbidden").into_response()
            }
        }
        None => (StatusCode::UNAUTHORIZED, "Unauthorized").into_response(),
    }
}

pub(crate) async fn add_oidc_layer<S>(
    router: Router<S>,
    auth_n_cfg: &AuthNConfig,
    auth_z_cfg: &AuthZConfig,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let oidc_login_service = ServiceBuilder::new()
        .concurrency_limit(32)
        .layer(HandleErrorLayer::new(|e: MiddlewareError| async {
            dbg!(&e);
            e.into_response()
        }))
        .layer(OidcLoginLayer::<RealmAccessAdditionalClaims>::new())
        .layer(middleware::from_fn_with_state(
            auth_z_cfg.clone(),
            require_mandatory_role,
        ));

    let auth_layer = OidcAuthLayer::<RealmAccessAdditionalClaims>::discover_client(
        Uri::from_maybe_shared(auth_n_cfg.app_url.clone()).expect("valid APP_URL"),
        auth_n_cfg.issuer.clone(),
        auth_n_cfg.client_id.clone(),
        Some(auth_n_cfg.client_secret.clone()),
        vec![],
    )
    .await
    .unwrap();

    let oidc_auth_service = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(|e: MiddlewareError| async {
            e.into_response()
        }))
        .layer(auth_layer);

    router.layer(oidc_login_service).layer(oidc_auth_service)
}
