mod claim;
mod issuance;
mod openid;
mod templates;

use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};

use tower_sessions::{Session, session::Error as SessionError};

use super::{App, auth};

type Route = Result<Response, Rejection>;

enum Rejection {
    SignIn,
    Session(SessionError),
    Status(StatusCode),
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        match self {
            Self::SignIn => Redirect::to("/login").into_response(),
            Self::Session(error) => auth::session_unavailable(error),
            Self::Status(status) => status.into_response(),
        }
    }
}

/// Combines the operator workflows and temporary public claim routes.
pub(super) fn routes(app: &App) -> Router<App> {
    templates::routes()
        .merge(issuance::routes())
        .merge(claim::routes())
        .merge(openid::routes(app))
}

async fn operator(app: &App, session: &Session) -> Result<(), Rejection> {
    match auth::signed_in(app, session).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(Rejection::SignIn),
        Err(error) => Err(Rejection::Session(error)),
    }
}

async fn operator_write(
    app: &App,
    session: &Session,
    headers: &HeaderMap,
) -> Result<(), Rejection> {
    operator(app, session).await?;

    if !auth::same_origin(app, headers) {
        return Err(Rejection::Status(StatusCode::FORBIDDEN));
    }

    Ok(())
}

fn not_found() -> Rejection {
    Rejection::Status(StatusCode::NOT_FOUND)
}

fn database_error(error: sqlx::Error) -> Rejection {
    let code = error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code);
    tracing::warn!(?code, "credential database operation failed");

    Rejection::Status(StatusCode::SERVICE_UNAVAILABLE)
}
