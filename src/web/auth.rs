use axum::{
    Form, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use tower_sessions::{Expiry, Session, cookie::Cookie, session::Error};

use crate::{
    auth::{OperatorSession, PasswordError},
    views,
};

use super::{App, SECURE_SESSION_COOKIE};

const OPERATOR: &str = "operator";

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

/// Registers the sign-in and sign-out routes.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
}

async fn login_page(State(app): State<App>, session: Session) -> Response {
    match signed_in(&app, &session).await {
        Ok(true) => Redirect::to("/").into_response(),
        Ok(false) => views::login(None).into_response(),
        Err(error) => session_unavailable(error),
    }
}

async fn login(
    State(app): State<App>,
    session: Session,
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

    match start_session(&app, &session, username).await {
        Ok(()) => Redirect::to("/").into_response(),
        Err(error) => session_unavailable(error),
    }
}

async fn start_session(app: &App, session: &Session, username: String) -> Result<(), Error> {
    if session.id().is_some() {
        session.cycle_id().await?;
    }

    session
        .insert(OPERATOR, app.auth.operator_session(username))
        .await?;
    session.set_expiry(Some(Expiry::AtDateTime(
        OffsetDateTime::now_utc() + Duration::hours(8),
    )));

    Ok(())
}

async fn logout(State(app): State<App>, session: Session, headers: HeaderMap) -> Response {
    if !same_origin(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }

    if let Err(error) = session.flush().await {
        return session_unavailable(error);
    }

    let redirect = Redirect::to("/login");

    if app.secure_cookies {
        // The session layer's removal cookie omits Secure, which __Host- cookies require.
        let cookie = Cookie::build((SECURE_SESSION_COOKIE, ""))
            .path("/")
            .secure(true)
            .removal()
            .build();

        return ([(header::SET_COOKIE, cookie.to_string())], redirect).into_response();
    }

    redirect.into_response()
}

/// Checks whether the session belongs to a current operator account.
pub(super) async fn signed_in(app: &App, session: &Session) -> Result<bool, Error> {
    let operator = session.get::<OperatorSession>(OPERATOR).await?;

    Ok(operator.is_some_and(|operator| app.auth.is_current(&operator)))
}

/// Checks an exact match with the configured browser-facing origin.
pub(super) fn same_origin(app: &App, headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        == Some(app.origin.as_str())
}

/// Logs a session-store failure and returns a generic service error.
pub(super) fn session_unavailable(error: Error) -> Response {
    tracing::warn!(kind = ?std::mem::discriminant(&error), "Redis session operation failed");

    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Sign-in services are temporarily unavailable.",
    )
        .into_response()
}
