use maud::{Markup, PreEscaped, html};
use qrcode::{QrCode, render::svg};
use time::{OffsetDateTime, UtcOffset, macros::format_description};
use uuid::Uuid;

use crate::db::{Credential, IssuedCredential, Template};

use super::{operator_header, page};

pub(crate) fn templates(templates: &[Template]) -> Markup {
    operator_page(
        "Templates",
        html! {
            div.page-heading {
                h1 { "Templates" }
                a.action href="/templates/new" { "New template" }
            }

            @if templates.is_empty() {
                p { "Create a template to start issuing credentials." }
            } @else {
                ul.records {
                    @for template in templates {
                        li {
                            div {
                                strong { (&template.title) }

                                small {
                                    @if let Some(days) = template.validity_days {
                                        (days) " days of validity"
                                    } @else {
                                        "No default expiration"
                                    }
                                }
                            }

                            div.record-actions {
                                a href=(format!("/templates/{}/edit", template.id)) { "Edit" }
                                a.action href=(format!("/templates/{}/issue", template.id)) { "Issue" }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub(crate) fn template_form(
    id: Option<Uuid>,
    title: &str,
    days: &str,
    error: Option<&str>,
) -> Markup {
    let heading = if id.is_some() {
        "Edit template"
    } else {
        "New template"
    };
    let action = id.map_or_else(|| "/templates".into(), |id| format!("/templates/{id}/edit"));

    operator_page(
        heading,
        html! {
            h1 { (heading) }

            form.editor.workspace-panel method="post" action=(action) {
                (notice(error))

                label for="title" { "Title" }
                input id="title" name="title" value=(title) maxlength="120" required;

                label for="validity_days" { "Default validity in days (optional)" }
                input id="validity_days" type="number" name="validity_days" min="1" max="36500" value=(days);

                div.record-actions {
                    button.action type="submit" { "Save template" }
                    a href="/templates" { "Cancel" }
                }
            }
        },
    )
}

pub(crate) fn issue_form(
    template: &Template,
    attempt: Uuid,
    subject: &str,
    expiration: &str,
    error: Option<&str>,
) -> Markup {
    operator_page(
        "Issue credential",
        html! {
            h1 { "Issue credential" }
            p.issue-template { (&template.title) }

            form.editor.workspace-panel method="post" action=(format!("/templates/{}/issue", template.id)) {
                (notice(error))

                input type="hidden" name="attempt" value=(attempt);
                label for="subject" { "Recipient DID" }
                input id="subject" name="subject" value=(subject) maxlength="1024" required;

                label for="expiration" { "Expiration (UTC, optional)" }
                input id="expiration" type="datetime-local" name="expiration" value=(expiration);

                div.record-actions {
                    button.action type="submit" { "Issue credential" }
                    a href="/templates" { "Cancel" }
                }
            }
        },
    )
}

pub(crate) fn issued(credentials: &[IssuedCredential]) -> Markup {
    operator_page(
        "Issued credentials",
        html! {
            div.page-heading {
                h1 { "Issued credentials" }
                a.action href="/templates" { "Choose a template" }
            }

            @if credentials.is_empty() {
                p { "No credentials have been issued yet." }
            } @else {
                ul.records {
                    @for credential in credentials {
                        li {
                            div {
                                a href=(format!("/credentials/{}", credential.id)) { (&credential.title) }
                                small.breakable { (&credential.subject_did) }
                                small { "Created " (timestamp(credential.issued_at)) }

                                @if let Some(expiration) = credential.expires_at {
                                    small { "Expires " (timestamp(expiration)) }
                                }
                            }

                            (commitment_status(credential.committed_at.is_some()))
                        }
                    }
                }
            }
        },
    )
}

pub(crate) fn detail(
    credential: &Credential,
    origin: &str,
    revoked: Option<bool>,
    revocation_error: Option<&str>,
) -> Markup {
    operator_page(
        &credential.title,
        html! {
            a.back-link href="/credentials" { "← Issued credentials" }

            div.page-heading.credential-heading {
                h1.breakable { (&credential.title) }
                @if revoked == Some(true) {
                    span.commitment-status { "Revoked" }
                } @else {
                    (commitment_status(credential.committed_at.is_some()))
                }
            }

            section.workspace-panel.delivery-panel aria-labelledby="delivery-heading" {
                h2 id="delivery-heading" { "Delivery" }

                @if credential.committed_at.is_none() {
                    p { "The download link becomes available once Anchor confirms the commitment." }
                    form method="post" action=(format!("/credentials/{}/retry", credential.id)) {
                        button.action type="submit" { "Retry commitment" }
                    }
                } @else if revoked == Some(true) {
                    p { "This credential has been revoked." }
                } @else if revoked.is_none() {
                    p { "Credential status is temporarily unavailable." }
                } @else if let Some(expiration) = credential.download_expires_at.filter(|time| *time > OffsetDateTime::now_utc()) {
                    @let link = format!("{origin}/claim/{}", credential.download_token);
                    label for="download-link" { "Shareable download link" }
                    input id="download-link" type="text" value=(&link) readonly;
                    small { "Link expires " (timestamp(expiration)) }
                    div { a.action href=(&link) { "Open download page" } }
                } @else {
                    p { "The download link has expired." }
                }
            }

            @if credential.committed_at.is_some() && revoked != Some(true) {
                @if let Some(error) = revocation_error {
                    p role="alert" { (error) }
                }
                p {
                    button.action.danger type="button" commandfor="revoke-dialog" command="show-modal" {
                        "Revoke credential"
                    }
                }
                dialog.revoke-dialog id="revoke-dialog" aria-labelledby="revoke-title" aria-describedby="revoke-description" {
                    h2 id="revoke-title" { "Revoke credential?" }
                    p id="revoke-description" { "Revocation is permanent and disables the download link." }
                    div.revoke-actions {
                        form method="dialog" {
                            button.action type="submit" autofocus { "Cancel" }
                        }
                        form method="post" action=(format!("/credentials/{}/revoke", credential.id)) {
                            button.action.danger type="submit" { "Confirm revocation" }
                        }
                    }
                }
            }

            section.workspace-panel aria-labelledby="details-heading" {
                h2 id="details-heading" { "Credential details" }

                dl.credential-detail {
                    div {
                        dt { "Recipient DID" }
                        dd.breakable { (&credential.subject_did) }
                    }
                    div {
                        dt { "Issuer DID" }
                        dd.breakable { (&credential.issuer_did) }
                    }
                    div {
                        dt { "Created" }
                        dd { (timestamp(credential.issued_at)) }
                    }
                    div {
                        dt { "Expiration" }
                        dd { (credential.expires_at.map_or_else(|| "No expiration".into(), timestamp)) }
                    }
                    @if let Some(committed) = credential.committed_at {
                        div {
                            dt { "Committed on Anchor" }
                            dd { (timestamp(committed)) }
                        }
                    }
                    div {
                        dt { "Template" }
                        dd { a href=(format!("/templates/{}/edit", credential.template_id)) { "View template" } }
                    }
                }
            }
        },
    )
}

fn commitment_status(committed: bool) -> Markup {
    html! {
        span.commitment-status data-committed[committed] {
            (if committed { "Committed" } else { "Pending" })
        }
    }
}

pub(crate) fn claim(token: Uuid, origin: &str) -> Markup {
    let claim_url = format!("{origin}/claim/{token}");
    let qr_image = match QrCode::new(claim_url.as_bytes()) {
        Ok(code) => Some(code.render::<svg::Color>().build()),
        Err(error) => {
            tracing::warn!(%error, "could not encode claim URL as a QR code");
            None
        }
    };

    page(
        "Claim your credential",
        html! {
            main.claim-page {
                h1 { "Claim your credential" }
                @if let Some(image) = &qr_image {
                    figure.claim-card {
                        figcaption { "Scan with the Feron ID wallet" }
                        div.claim-qr role="img" aria-label="Credential claim QR code" {
                            // The renderer emits geometry from the QR matrix. Strip its XML declaration for HTML.
                            (PreEscaped(image.split_once("?>").map_or(image.as_str(), |(_, svg)| svg)))
                        }
                    }
                }
                a.action.claim-download href=(format!("/claim/{token}/credential.jwt")) { "Download JWT" }
            }
        },
    )
}

fn operator_page(title: &str, body: Markup) -> Markup {
    page(
        title,
        html! {
            (operator_header())

            main.workspace { (body) }
        },
    )
}

fn notice(error: Option<&str>) -> Markup {
    html! {
        @if let Some(message) = error {
            p.notice role="alert" { (message) }
        }
    }
}

fn timestamp(value: OffsetDateTime) -> String {
    value
        .checked_to_offset(UtcOffset::UTC)
        .and_then(|utc| {
            utc.format(format_description!(
                "[month repr:short] [day padding:none], [year] · [hour]:[minute] UTC"
            ))
            .ok()
        })
        .unwrap_or_else(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_page_offers_wallet_scan_and_jwt_download() {
        let token = Uuid::from_u128(1);
        let page = claim(token, "https://public.example:8443").into_string();
        let expected =
            QrCode::new(b"https://public.example:8443/claim/00000000-0000-0000-0000-000000000001")
                .unwrap()
                .render::<svg::Color>()
                .build();

        let (_, expected_svg) = expected.split_once("?>").unwrap();
        assert!(
            page.contains(expected_svg),
            "claim page is missing an inline QR code for the configured public URL"
        );
        assert!(!page.contains("data:image/"));
        assert!(
            page.contains("href=\"/claim/00000000-0000-0000-0000-000000000001/credential.jwt\"")
        );
    }
}
