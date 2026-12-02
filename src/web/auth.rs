use axum::{
    Form, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use cookie::{Cookie, SameSite, time::Duration};
use serde::Deserialize;

use crate::{
    auth::{PasswordError, SESSION_SECONDS},
    views,
};

use super::App;

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

/// Registers the sign-in, sign-out, and protected dashboard routes.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
}

async fn dashboard(State(app): State<App>, headers: HeaderMap) -> Response {
    match signed_in_user(&app, &headers).await {
        Ok(Some(_)) => views::dashboard().into_response(),
        Ok(None) => Redirect::to("/login").into_response(),
        Err(error) => redis_unavailable(error),
    }
}

async fn login_page(State(app): State<App>, headers: HeaderMap) -> Response {
    match signed_in_user(&app, &headers).await {
        Ok(Some(_)) => Redirect::to("/").into_response(),
        Ok(None) => views::login(None).into_response(),
        Err(error) => redis_unavailable(error),
    }
}

async fn login(
    State(app): State<App>,
    headers: HeaderMap,
    Form(Credentials { username, password }): Form<Credentials>,
) -> Response {
    if !same_origin(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }

    match app.auth.verify(username.clone(), password).await {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::UNAUTHORIZED,
                views::login(Some("Invalid username or password.")),
            )
                .into_response();
        }
        Err(PasswordError::Busy) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                views::login(Some("Please try again in a moment.")),
            )
                .into_response();
        }
        Err(PasswordError::Worker(error)) => {
            tracing::error!(%error, "password verification worker failed");

            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    if let Some(id) = session_id(&app, &headers)
        && let Err(error) = app.auth.delete_session(&id).await
    {
        return redis_unavailable(error);
    }

    match app.auth.create_session(&username).await {
        Ok(id) => redirect_with_cookie("/", session_cookie(&app, id, SESSION_SECONDS as i64)),
        Err(error) => redis_unavailable(error),
    }
}

async fn logout(State(app): State<App>, headers: HeaderMap) -> Response {
    if !same_origin(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }

    if let Some(id) = session_id(&app, &headers)
        && let Err(error) = app.auth.delete_session(&id).await
    {
        return redis_unavailable(error);
    }

    redirect_with_cookie("/login", session_cookie(&app, String::new(), 0))
}

async fn signed_in_user(app: &App, headers: &HeaderMap) -> redis::RedisResult<Option<String>> {
    match session_id(app, headers) {
        Some(id) => app.auth.session_user(&id).await,
        None => Ok(None),
    }
}

fn session_id(app: &App, headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|cookie| cookie.name() == cookie_name(app))
        .map(|cookie| cookie.value().to_owned())
        .filter(|id| id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn same_origin(app: &App, headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        == Some(app.origin.as_str())
}

fn cookie_name(app: &App) -> &'static str {
    if app.secure_cookies {
        "__Host-charter_session"
    } else {
        "charter_session"
    }
}

fn session_cookie(app: &App, id: String, seconds: i64) -> Cookie<'static> {
    Cookie::build((cookie_name(app), id))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(app.secure_cookies)
        .max_age(Duration::seconds(seconds))
        .build()
}

fn redirect_with_cookie(path: &str, cookie: Cookie<'static>) -> Response {
    (
        [(header::SET_COOKIE, cookie.to_string())],
        Redirect::to(path),
    )
        .into_response()
}

fn redis_unavailable(error: redis::RedisError) -> Response {
    tracing::warn!(kind = ?error.kind(), "Redis session operation failed");

    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Sign-in services are temporarily unavailable.",
    )
        .into_response()
}
