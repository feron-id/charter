use anchor_client::CredentialStatus;
use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{credential, views::credentials as views};

use super::{App, Rejection, Route, database_error, not_found, openid};

/// Registers public claim routes with referrer protection for bearer URLs.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/claim/{token}", get(claim))
        .route("/claim/{token}/credential.jwt", get(download))
        .layer(middleware::map_response(claim_headers))
}

pub(super) async fn claim_headers(mut response: Response) -> Response {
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

    let offer = openid::offer_uri(&app.origin, token);
    Ok(views::claim(token, &offer).into_response())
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

pub(super) async fn claimable_jwt(app: &App, token: Uuid) -> Result<String, Rejection> {
    let jwt = app
        .store
        .download(token)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

    check_delivery(app, &jwt).await?;
    Ok(jwt)
}

pub(super) async fn check_delivery(app: &App, jwt: &str) -> Result<(), Rejection> {
    match app.issuer.credential_status(jwt).await {
        Ok(CredentialStatus::Active) => {
            let parsed = credential::parse(jwt)
                .map_err(|_| Rejection::Status(StatusCode::SERVICE_UNAVAILABLE))?;
            let now = OffsetDateTime::now_utc();
            if now < parsed.issued_at || parsed.expires_at.is_some_and(|expiry| now >= expiry) {
                return Err(not_found());
            }
            Ok(())
        }
        Ok(CredentialStatus::Revoked) => Err(not_found()),
        Ok(CredentialStatus::Unknown) => Err(Rejection::Status(StatusCode::SERVICE_UNAVAILABLE)),
        Err(error) => {
            tracing::warn!(%error, "could not verify claim status");
            Err(Rejection::Status(StatusCode::SERVICE_UNAVAILABLE))
        }
    }
}
