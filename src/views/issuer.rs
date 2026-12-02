use maud::{Markup, html};

use crate::issuer::{Readiness, SigningReadiness};

/// Renders the verified identity and the remaining setup needed to issue credentials.
pub(super) fn panel(did: Option<&str>, readiness: &Readiness) -> Markup {
    let (identity_status, height) = match readiness {
        Readiness::NoDid => ("DID not configured", None),
        Readiness::InvalidDid => ("Invalid did:feron identifier", None),
        Readiness::AnchorNotConfigured => ("Anchor verification not configured", None),
        Readiness::Unverified => ("Couldn’t verify on Anchor", None),
        Readiness::Absent { height } => ("Identity not found on Anchor", Some(height)),
        Readiness::Deactivated { height } => ("Deactivated on Anchor", Some(height)),
        Readiness::Active { height, .. } => ("Active on Anchor", Some(height)),
    };

    let signing = match readiness {
        Readiness::Active { signing, .. } => Some(signing),
        _ => None,
    };
    let signing_status = match signing {
        None => "Requires an active issuer",
        Some(SigningReadiness::NoAuthorizedKey) => "No authorized assertion keys",
        Some(SigningReadiness::NotConfigured) => "Charter signer not configured",
        Some(SigningReadiness::Unavailable) => "Couldn’t load the configured key",
        Some(SigningReadiness::ControlKey) => "Configure a separate assertion key",
        Some(SigningReadiness::Unauthorized) => "Configured key is not authorized",
        Some(SigningReadiness::Ready) => "Ready",
    };
    let commitment_status = match signing {
        None => "Requires an active issuer",
        Some(SigningReadiness::Ready) => "Ready",
        Some(_) => "Requires an authorized signer",
    };
    let can_sign = matches!(signing, Some(SigningReadiness::Ready));

    html! {
        aside.issuer aria-labelledby="issuer-heading" {
            h2 id="issuer-heading" { "Your issuer" }

            @if let Some(did) = did {
                p.issuer-did { code { (did) } }
            }

            dl.issuer-checks {
                dt { "Issuer identity" }
                dd data-ready[matches!(readiness, Readiness::Active { .. })] {
                    (identity_status)
                }

                dt { "Credential signing" }
                dd data-ready[can_sign] { (signing_status) }

                dt { "Commitment signing" }
                dd data-ready[can_sign] { (commitment_status) }
            }

            @if let Some(height) = height {
                p.issuer-height { "Verified at Anchor block " (height) }
            }
        }
    }
}
