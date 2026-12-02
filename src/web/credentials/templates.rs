use axum::{
    Form, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
    routing::get,
};
use serde::Deserialize;
use tower_sessions::Session;
use uuid::Uuid;

use crate::views::credentials as views;

use super::{App, Route, database_error, not_found, operator, operator_write};

#[derive(Deserialize)]
struct TemplateForm {
    title: String,
    validity_days: String,
}

/// Registers routes for listing and editing reusable credential templates.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/templates", get(templates).post(create_template))
        .route("/templates/new", get(new_template))
        .route(
            "/templates/{id}/edit",
            get(edit_template).post(update_template),
        )
}

async fn templates(State(app): State<App>, session: Session) -> Route {
    operator(&app, &session).await?;

    let templates = app.store.list_templates().await.map_err(database_error)?;

    Ok(views::templates(&templates).into_response())
}

async fn new_template(State(app): State<App>, session: Session) -> Route {
    operator(&app, &session).await?;

    Ok(views::template_form(None, "", "", None).into_response())
}

async fn edit_template(State(app): State<App>, session: Session, Path(id): Path<Uuid>) -> Route {
    operator(&app, &session).await?;

    let template = app
        .store
        .find_template(id)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;
    let days = template
        .validity_days
        .map_or_else(String::new, |days| days.to_string());

    Ok(views::template_form(Some(id), &template.title, &days, None).into_response())
}

async fn create_template(
    State(app): State<App>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<TemplateForm>,
) -> Route {
    save_template(&app, &session, &headers, None, form).await
}

async fn update_template(
    State(app): State<App>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<TemplateForm>,
) -> Route {
    save_template(&app, &session, &headers, Some(id), form).await
}

async fn save_template(
    app: &App,
    session: &Session,
    headers: &HeaderMap,
    id: Option<Uuid>,
    form: TemplateForm,
) -> Route {
    operator_write(app, session, headers).await?;

    let (title, days) = match form.validate() {
        Ok(fields) => fields,
        Err(message) => {
            return Ok((
                StatusCode::UNPROCESSABLE_ENTITY,
                views::template_form(id, &form.title, &form.validity_days, Some(message)),
            )
                .into_response());
        }
    };

    if let Some(id) = id {
        let updated = app
            .store
            .update_template(id, title, days)
            .await
            .map_err(database_error)?;

        if !updated {
            return Err(not_found());
        }
    } else {
        app.store
            .insert_template(Uuid::new_v4(), title, days)
            .await
            .map_err(database_error)?;
    }

    Ok(Redirect::to("/templates").into_response())
}

impl TemplateForm {
    fn validate(&self) -> Result<(&str, Option<i32>), &'static str> {
        let title = self.title.trim();

        if title.is_empty() || title.chars().count() > 120 || title.chars().any(char::is_control) {
            return Err("Enter a title of 1 to 120 characters.");
        }

        let days = self.validity_days.trim();

        if days.is_empty() {
            return Ok((title, None));
        }

        let days = days
            .parse::<i32>()
            .ok()
            .filter(|days| (1..=36500).contains(days))
            .ok_or("Enter a validity period from 1 to 36500 days.")?;

        Ok((title, Some(days)))
    }
}
