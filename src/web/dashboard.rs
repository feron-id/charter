use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};

use crate::views;

use super::{App, auth};

/// Renders issuer readiness after verifying the operator's session.
pub(super) async fn show(State(app): State<App>, headers: HeaderMap) -> Response {
    match auth::signed_in_user(&app, &headers).await {
        Ok(Some(_)) => {
            let readiness = app.issuer.check().await;

            views::dashboard(app.issuer.did(), &readiness).into_response()
        }
        Ok(None) => Redirect::to("/login").into_response(),
        Err(error) => auth::redis_unavailable(error),
    }
}
