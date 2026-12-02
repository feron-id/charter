use axum::{Router, http::header, response::IntoResponse, routing::get};

use super::App;

/// Registers the embedded frontend assets.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route(
            "/assets/index.css",
            get(|| async { asset("text/css", include_str!("../../assets/index.css")) }),
        )
        .route(
            "/assets/open-props.css",
            get(|| async { asset("text/css", include_str!("../../assets/open-props.css")) }),
        )
        .route(
            "/assets/htmx.js",
            get(|| async { asset("text/javascript", include_str!("../../assets/htmx.js")) }),
        )
        .route(
            "/assets/charter.svg",
            get(|| async { asset("image/svg+xml", include_str!("../../assets/charter.svg")) }),
        )
        .route(
            "/assets/fonts/instrument-serif-regular.woff2",
            get(|| async {
                asset(
                    "font/woff2",
                    include_bytes!("../../assets/fonts/instrument-serif-regular.woff2").as_slice(),
                )
            }),
        )
        .route(
            "/assets/fonts/instrument-serif-italic.woff2",
            get(|| async {
                asset(
                    "font/woff2",
                    include_bytes!("../../assets/fonts/instrument-serif-italic.woff2").as_slice(),
                )
            }),
        )
        .route(
            "/assets/fonts/source-sans-3.woff2",
            get(|| async {
                asset(
                    "font/woff2",
                    include_bytes!("../../assets/fonts/source-sans-3.woff2").as_slice(),
                )
            }),
        )
}

fn asset(content_type: &'static str, content: impl IntoResponse) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        content,
    )
}
