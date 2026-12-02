use axum::{
    extract::State,
    response::{IntoResponse, Redirect, Response},
};

use tower_sessions::Session;

use crate::views;

use super::{App, auth};

/// Renders issuer readiness after verifying the operator's session.
pub(super) async fn show(State(app): State<App>, session: Session) -> Response {
    match auth::signed_in(&app, &session).await {
        Ok(true) => {
            let readiness = app.issuer.check().await;

            views::dashboard(app.issuer.did(), &readiness).into_response()
        }
        Ok(false) => Redirect::to("/login").into_response(),
        Err(error) => auth::session_unavailable(error),
    }
}
