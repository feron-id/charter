mod issuer;

use maud::{DOCTYPE, Markup, html};

use crate::issuer::Readiness;

/// Renders the operator sign-in form and any credential error.
pub(crate) fn login(error: Option<&str>) -> Markup {
    page(
        "Sign in",
        html! {
            main.login {
                (brand())
                h1 { "Sign in" }

                @if let Some(message) = error {
                    p.notice role="alert" { (message) }
                }

                form method="post" action="/login" {
                    label for="username" { "Username" }
                    input id="username" name="username" autocomplete="username" required;

                    label for="password" { "Password" }
                    input id="password" name="password" type="password" autocomplete="current-password" required;

                    button.primary type="submit" { "Sign in" }
                }
            }
        },
    )
}

/// Renders the authenticated dashboard with the current issuer readiness.
pub(crate) fn dashboard(issuer_did: Option<&str>, readiness: &Readiness) -> Markup {
    page(
        "Dashboard",
        html! {
            header.topbar {
                (brand())

                div.operator {
                    form method="post" action="/logout" {
                        button type="submit" { "Sign out" }
                    }
                }
            }

            main.dashboard {
                h1 { "Dashboard" }

                (issuer::panel(issuer_did, readiness))
            }
        },
    )
}

fn page(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="htmx-config" content=r#"{"includeIndicatorCSS":false,"history":false}"#;

                title { (title) " · Charter" }

                link rel="icon" href="/assets/charter.svg" type="image/svg+xml";
                link rel="stylesheet" href="/assets/open-props.css";
                link rel="stylesheet" href="/assets/index.css";
                script src="/assets/htmx.js" defer {}
            }

            body { (body) }
        }
    }
}

fn brand() -> Markup {
    html! {
        div.brand {
            span.mark aria-hidden="true" {}
            span.wordmark { "Charter" }
        }
    }
}
