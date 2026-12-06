use anchor_client::CredentialStatus;
use axum::{
    Form, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
    routing::{get, post},
};
use serde::Deserialize;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, macros::format_description};
use tower_sessions::Session;
use uuid::Uuid;

use crate::{credential, db::Credential, views::credentials as views};

use super::{App, Rejection, Route, claim, database_error, not_found, operator, operator_write};

const UTC_MINUTE: &[time::format_description::BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]");

#[derive(Deserialize)]
struct IssueForm {
    attempt: Uuid,
    subject: String,
    expiration: String,
}

#[derive(Deserialize)]
struct ReplaceClaimForm {
    previous: Uuid,
}

/// Registers operator routes for issuance, credential records, and revocation.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/templates/{id}/issue", get(issue_form).post(issue))
        .route("/credentials", get(issued))
        .route("/credentials/{id}", get(detail))
        .route("/credentials/{id}/retry", post(retry))
        .route("/credentials/{id}/claim", post(replace_claim))
        .route("/credentials/{id}/revoke", post(revoke))
}

async fn issue_form(State(app): State<App>, session: Session, Path(id): Path<Uuid>) -> Route {
    operator(&app, &session).await?;

    let template = app
        .store
        .find_template(id)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;
    let expiration = template
        .validity_days
        .and_then(|days| {
            (OffsetDateTime::now_utc() + Duration::days(i64::from(days)))
                .format(UTC_MINUTE)
                .ok()
        })
        .unwrap_or_default();

    Ok(views::issue_form(&template, Uuid::new_v4(), "", &expiration, None).into_response())
}

async fn issue(
    State(app): State<App>,
    session: Session,
    headers: HeaderMap,
    Path(template_id): Path<Uuid>,
    Form(form): Form<IssueForm>,
) -> Route {
    operator_write(&app, &session, &headers).await?;

    // A repeated form submission reuses the snapshot stored for that issuance attempt.
    if let Some(existing) = app
        .store
        .find_credential(form.attempt)
        .await
        .map_err(database_error)?
    {
        return finish_issue(&app, template_id, existing).await;
    }

    let template = app
        .store
        .find_template(template_id)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;
    let now = OffsetDateTime::now_utc();
    let issued_at = OffsetDateTime::from_unix_timestamp(now.unix_timestamp())
        .expect("current UTC time is representable in whole seconds");
    let subject = form.subject.trim();
    let expiration = form.expiration.trim();
    let form_error = |message: &str| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            views::issue_form(
                &template,
                form.attempt,
                &form.subject,
                &form.expiration,
                Some(message),
            ),
        )
            .into_response()
    };

    if subject.len() > 1024 || credential::validate_subject(subject).is_err() {
        return Ok(form_error("Enter a valid recipient DID."));
    }

    let expires_at = if expiration.is_empty() {
        None
    } else {
        let value = PrimitiveDateTime::parse(expiration, UTC_MINUTE)
            .ok()
            .map(PrimitiveDateTime::assume_utc);

        match value.filter(|value| *value > now) {
            Some(value) => Some(value),
            None => return Ok(form_error("Choose an expiration in the future (UTC).")),
        }
    };
    let jwt = match app
        .issuer
        .sign_credential(
            form.attempt,
            &template.title,
            subject,
            issued_at,
            expires_at,
        )
        .await
    {
        Ok(jwt) => jwt,
        Err(error) => return Ok(form_error(&error.to_string())),
    };
    let issuer_did = app.issuer.did().ok_or_else(not_found)?;
    let hash = credential::hash(&jwt).as_bytes().to_vec();

    app.store
        .insert_pending(&Credential {
            id: form.attempt,
            template_id,
            title: template.title,
            issuer_did: issuer_did.to_owned(),
            subject_did: subject.to_owned(),
            issued_at,
            expires_at,
            jwt,
            hash,
            committed_at: None,
            download_token: Uuid::new_v4(),
            download_expires_at: None,
        })
        .await
        .map_err(database_error)?;

    let persisted = app
        .store
        .find_credential(form.attempt)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

    finish_issue(&app, template_id, persisted).await
}

async fn finish_issue(app: &App, template: Uuid, credential: Credential) -> Route {
    if credential.template_id != template {
        return Err(Rejection::Status(StatusCode::CONFLICT));
    }

    let id = credential.id;

    if credential.committed_at.is_none() {
        match app.issuer.commit(credential.jwt, credential.hash).await {
            Ok(()) => app.store.mark_committed(id).await.map_err(database_error)?,
            Err(error) => tracing::warn!(%id, %error, "credential commitment is pending"),
        }
    }

    Ok(Redirect::to(&format!("/credentials/{id}")).into_response())
}

async fn issued(State(app): State<App>, session: Session) -> Route {
    operator(&app, &session).await?;

    let credentials = app.store.list_issued().await.map_err(database_error)?;

    Ok(views::issued(&credentials).into_response())
}

async fn detail(State(app): State<App>, session: Session, Path(id): Path<Uuid>) -> Route {
    operator(&app, &session).await?;

    let credential = app
        .store
        .find_credential(id)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

    let revoked = match app.issuer.credential_status(&credential.jwt).await {
        Ok(CredentialStatus::Active) => Some(false),
        Ok(CredentialStatus::Revoked) => Some(true),
        Ok(CredentialStatus::Unknown) => None,
        Err(error) => {
            tracing::warn!(%id, %error, "credential status unavailable");
            None
        }
    };

    Ok(views::detail(&credential, &app.origin, revoked, None).into_response())
}

async fn revoke(
    State(app): State<App>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Route {
    operator_write(&app, &session, &headers).await?;
    let credential = app
        .store
        .find_credential(id)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;
    if let Err(error) = app
        .issuer
        .revoke(credential.jwt.clone(), credential.hash.clone())
        .await
    {
        tracing::warn!(%id, %error, "credential revocation unconfirmed");
        return Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            views::detail(
                &credential,
                &app.origin,
                None,
                Some("Charter could not confirm revocation. You can retry."),
            ),
        )
            .into_response());
    }

    Ok(Redirect::to(&format!("/credentials/{id}")).into_response())
}

async fn replace_claim(
    State(app): State<App>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<ReplaceClaimForm>,
) -> Route {
    operator_write(&app, &session, &headers).await?;
    let credential = app
        .store
        .find_credential(id)
        .await
        .map_err(database_error)?
        .filter(|credential| credential.committed_at.is_some())
        .ok_or_else(not_found)?;
    claim::check_delivery(&app, &credential.jwt).await?;
    app.store
        .replace_claim(id, form.previous)
        .await
        .map_err(database_error)?;

    Ok(Redirect::to(&format!("/credentials/{id}")).into_response())
}

async fn retry(
    State(app): State<App>,
    session: Session,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Route {
    operator_write(&app, &session, &headers).await?;

    let credential = app
        .store
        .find_credential(id)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

    finish_issue(&app, credential.template_id, credential).await
}
