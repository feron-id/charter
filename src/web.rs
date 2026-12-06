mod assets;
mod auth;
mod credentials;
mod dashboard;

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
    routing::get,
};

use tower_sessions::{SessionManagerLayer, cookie::SameSite};
use tower_sessions_redis_store::{
    RedisStore,
    fred::prelude::{
        Client, ClientLike, Config as RedisConfig, ConnectionConfig, PerformanceConfig,
        ReconnectPolicy,
    },
};

use crate::{auth::Auth, config::Config, db::Store, issuer::Issuer};

const SECURE_SESSION_COOKIE: &str = "__Host-charter_session";

#[derive(Clone)]
struct App {
    auth: Auth,
    origin: String,
    secure_cookies: bool,
    issuer: Arc<Issuer>,
    store: Store,
}

/// Builds the HTTP routes, with authentication required for the dashboard.
pub(crate) async fn router(config: Config) -> anyhow::Result<Router> {
    let sessions = session_layer(&config.redis_url, config.secure_cookies)?;

    let app = App {
        auth: Auth::new(config.accounts),
        origin: config.origin,
        secure_cookies: config.secure_cookies,
        issuer: Arc::new(Issuer::new(
            config.issuer_did,
            config.issuer_name,
            config.anchor,
            config.issuer_assertion_key.as_deref(),
        )),
        store: Store::connect(&config.database_url).await?,
    };

    Ok(auth::routes()
        .route("/", get(dashboard::show))
        .merge(credentials::routes(&app))
        .layer(DefaultBodyLimit::max(8192))
        .layer(sessions)
        .layer(middleware::from_fn(private_response))
        .merge(assets::routes())
        .with_state(app))
}

fn session_layer(
    url: &str,
    secure: bool,
) -> anyhow::Result<SessionManagerLayer<RedisStore<Client>>> {
    let mut config = RedisConfig::from_url(url)
        .map_err(|_| anyhow::anyhow!("invalid Redis connection configuration"))?;
    config.fail_fast = false;

    let timeout = Duration::from_secs(2);
    let performance = PerformanceConfig {
        default_command_timeout: timeout,
        ..PerformanceConfig::default()
    };
    let connection = ConnectionConfig {
        connection_timeout: timeout,
        ..ConnectionConfig::default()
    };
    let reconnect = ReconnectPolicy::new_constant(0, 1000);
    let redis = Client::new(config, Some(performance), Some(connection), Some(reconnect));
    let _connection = redis.connect();

    let store = RedisStore::with_prefix(redis, "charter:session:".into());
    let cookie_name = if secure {
        SECURE_SESSION_COOKIE
    } else {
        "charter_session"
    };

    Ok(SessionManagerLayer::new(store)
        .with_name(cookie_name)
        .with_secure(secure)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        .with_path("/"))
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
