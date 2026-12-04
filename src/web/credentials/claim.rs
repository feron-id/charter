use anchor_client::CredentialStatus;
use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use uuid::Uuid;

use crate::views::credentials as views;

use super::{App, Rejection, Route, database_error, not_found};

/// Registers public claim routes with referrer protection for bearer URLs.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/claim/{token}", get(claim))
        .route("/claim/{token}/credential.jwt", get(download))
        .layer(middleware::map_response(claim_headers))
}

async fn claim_headers(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    response
}

async fn claim(State(app): State<App>, Path(token): Path<Uuid>) -> Route {
    claimable_jwt(&app, token).await?;

    Ok(views::claim(token, &app.origin).into_response())
}

async fn download(State(app): State<App>, Path(token): Path<Uuid>) -> Route {
    let jwt = claimable_jwt(&app, token).await?;

    Ok((
        [
            (header::CONTENT_TYPE, "application/vc+jwt"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"credential.jwt\"",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        jwt,
    )
        .into_response())
}

async fn claimable_jwt(app: &App, token: Uuid) -> Result<String, Rejection> {
    let jwt = app
        .store
        .download(token)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

    match app.issuer.credential_status(&jwt).await {
        Ok(CredentialStatus::Active) => Ok(jwt),
        Ok(CredentialStatus::Revoked) => Err(not_found()),
        Ok(CredentialStatus::Unknown) => Err(Rejection::Status(StatusCode::SERVICE_UNAVAILABLE)),
        Err(error) => {
            tracing::warn!(%error, "could not verify claim status");
            Err(Rejection::Status(StatusCode::SERVICE_UNAVAILABLE))
        }
    }
}
