mod assets;
mod auth;
mod dashboard;

use std::sync::Arc;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
    routing::get,
};

use crate::{auth::Auth, config::Config, issuer::Issuer};

#[derive(Clone)]
struct App {
    auth: Auth,
    origin: String,
    secure_cookies: bool,
    issuer: Arc<Issuer>,
}

/// Builds the HTTP routes, with authentication required for the dashboard.
pub(crate) fn router(config: Config) -> anyhow::Result<Router> {
    let redis = redis::Client::open(config.redis_url)
        .map_err(|_| anyhow::anyhow!("invalid Redis connection configuration"))?;

    let app = App {
        auth: Auth::new(config.accounts, redis),
        origin: config.origin,
        secure_cookies: config.secure_cookies,
        issuer: Arc::new(Issuer::new(
            config.issuer_did,
            config.anchor,
            config.issuer_assertion_key.as_deref(),
        )),
    };

    Ok(auth::routes()
        .route("/", get(dashboard::show))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn(private_response))
        .merge(assets::routes())
        .with_state(app))
}

async fn private_response(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;

    let headers = response.headers_mut();

    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    );

    response
}
