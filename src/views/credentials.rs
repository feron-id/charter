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

                @if revoked == Some(true) {
                    p { "This credential has been revoked." }
                } @else if credential.committed_at.is_none() {
                    p { "The claim link becomes available once Anchor confirms the commitment." }
                    form method="post" action=(format!("/credentials/{}/retry", credential.id)) {
                        button.action type="submit" { "Retry commitment" }
                    }
                } @else if revoked.is_none() {
                    p { "Credential status is temporarily unavailable." }
                } @else {
                    @let now = OffsetDateTime::now_utc();
                    @let link = format!("{origin}/claim/{}", credential.download_token);
                    @let expiration = credential.download_expires_at.filter(|time| *time > now);
                    @let can_replace = credential.expires_at.is_none_or(|expiry| expiry > now);
                    @if let Some(expiration) = expiration {
                        label for="claim-link" { "Shareable claim link" }
                        input id="claim-link" type="text" value=(&link) readonly;
                        small { "Link expires " (timestamp(expiration)) }
                    } @else {
                        p { "The claim link has expired." }
                    }
                    @if expiration.is_some() || can_replace {
                        div.delivery-actions {
                            @if expiration.is_some() {
                                a.action href=(&link) { "Open claim page" }
                            }
                            @if can_replace {
                                form method="post" action=(format!("/credentials/{}/claim", credential.id)) {
                                    input type="hidden" name="previous" value=(credential.download_token);
                                    button.action.secondary[expiration.is_some()] type="submit" aria-describedby="replace-claim-hint" {
                                        "Replace claim link"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            @if revoked != Some(true) {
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
                    p id="revoke-description" { "Revocation is permanent and disables the claim link." }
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

pub(crate) fn claim(token: Uuid, offer: &str) -> Markup {
    page(
        "Claim your credential",
        html! {
            main.claim-page {
                h1 { "Claim your credential" }
                @if let Ok(code) = QrCode::new(offer.as_bytes()) {
                    @let image = code.render::<svg::Color>().build();
                    figure.claim-card {
                        figcaption { "Scan with an OpenID4VCI wallet" }
                        div.claim-qr role="img" aria-label="OpenID4VCI credential offer QR code" {
                            (PreEscaped(image.split_once("?>").map_or(image.as_str(), |(_, svg)| svg)))
                        }
                        a.action href=(offer) { "Open in wallet" }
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
    fn claim_page_has_one_openid4vci_qr_and_debug_download() {
        let token = Uuid::from_u128(1);
        let offer = "openid-credential-offer://?credential_offer_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fclaim%2F00000000-0000-0000-0000-000000000001%2Foffer";
        let page = claim(token, offer).into_string();
        assert!(page.contains("OpenID4VCI credential offer QR code"));
        assert_eq!(page.matches("<svg").count(), 1);
        let expected = QrCode::new(offer.as_bytes())
            .unwrap()
            .render::<svg::Color>()
            .build();

        let (_, expected_svg) = expected.split_once("?>").unwrap();
        assert!(
            page.contains(expected_svg),
            "claim page is missing the inline OpenID4VCI offer QR code"
        );
        assert!(!page.contains("data:image/"));
        assert!(
            page.contains("href=\"/claim/00000000-0000-0000-0000-000000000001/credential.jwt\"")
        );
    }
}
