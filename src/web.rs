mod assets;
mod auth;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
};

use crate::{auth::Auth, config::Config};

#[derive(Clone)]
struct App {
    auth: Auth,
    origin: String,
    secure_cookies: bool,
}

/// Builds the HTTP routes, with authentication required for the dashboard.
pub(crate) fn router(config: Config) -> anyhow::Result<Router> {
    let redis = redis::Client::open(config.redis_url)
        .map_err(|_| anyhow::anyhow!("invalid Redis connection configuration"))?;

    let app = App {
        auth: Auth::new(config.accounts, redis),
        origin: config.origin,
        secure_cookies: config.secure_cookies,
    };

    Ok(auth::routes()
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
