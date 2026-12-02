use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderValue, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use uuid::Uuid;

use crate::views::credentials as views;

use super::{App, Route, database_error, not_found};

/// Registers public claim routes with referrer protection for bearer URLs.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/claim/{token}", get(claim))
        .route("/claim/{token}/credential.jwt", get(download))
        .layer(middleware::map_response(claim_referrer_policy))
}

async fn claim_referrer_policy(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );

    response
}

async fn claim(State(app): State<App>, Path(token): Path<Uuid>) -> Route {
    app.store
        .download(token)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

    Ok(views::claim(token).into_response())
}

async fn download(State(app): State<App>, Path(token): Path<Uuid>) -> Route {
    let jwt = app
        .store
        .download(token)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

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
