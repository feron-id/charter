use std::{path::Path, sync::Arc, time::Duration};

use anchor_identity::{IdentityState, PublicKey};
use anyhow::Context;
use ed25519_dalek::SigningKey;
use tokio::{runtime::Handle, sync::Semaphore, task, time::timeout};

use crate::{anchor::Connection, config::AnchorSettings, keys::load_signing_key};

pub(crate) struct Issuer {
    did: Option<String>,
    name: String,
    anchor: Result<Option<Arc<Connection>>, ()>,
    signer: Result<Option<SigningKey>, ()>,
    checks: Arc<Semaphore>,
    issuance: Arc<Semaphore>,
}

pub(crate) enum Readiness {
    NoDid,
    InvalidDid,
    AnchorNotConfigured,
    Unverified,
    Absent {
        height: u64,
    },
    Deactivated {
        height: u64,
    },
    Active {
        height: u64,
        signing: SigningReadiness,
    },
}

pub(crate) enum SigningReadiness {
    NoAuthorizedKey,
    NotConfigured,
    Unavailable,
    ControlKey,
    Unauthorized,
    Ready,
}

impl Issuer {
    /// Keeps issuer setup errors available to the dashboard while the server runs.
    pub(crate) fn new(
        did: Option<String>,
        name: String,
        settings: Option<AnchorSettings>,
        assertion_key: Option<&Path>,
    ) -> Self {
        let anchor = settings
            .map(|settings| Connection::new(&settings.rpc_url, &settings.genesis).map(Arc::new))
            .transpose()
            .map_err(|error| tracing::warn!(%error, "could not configure Anchor verification"));

        let signer = assertion_key
            .map(load_signing_key)
            .transpose()
            .map_err(|error| tracing::warn!(%error, "could not load issuer assertion key"));

        Self {
            did,
            name,
            anchor,
            signer,
            checks: Arc::new(Semaphore::new(4)),
            issuance: Arc::new(Semaphore::new(1)),
        }
    }

    /// Returns the configured issuer identifier, including an invalid value an operator can fix.
    pub(crate) fn did(&self) -> Option<&str> {
        self.did.as_deref()
    }

    /// Checks the DID and the configured signer against verified Anchor state.
    pub(crate) async fn check(&self) -> Readiness {
        let Some(did) = self.did() else {
            return Readiness::NoDid;
        };

        let Ok(id) = anchor_did::parse_did(did) else {
            return Readiness::InvalidDid;
        };

        let anchor = match &self.anchor {
            Ok(Some(anchor)) => anchor,
            Ok(None) => return Readiness::AnchorNotConfigured,
            Err(()) => return Readiness::Unverified,
        };

        let Ok(permit) = self.checks.clone().try_acquire_owned() else {
            return Readiness::Unverified;
        };

        // Anchor's query future cannot satisfy Axum's Send bound. Poll it on a bounded worker.
        let anchor = Arc::clone(anchor);
        let query = task::spawn_blocking(move || {
            let _permit = permit;

            Handle::current().block_on(async {
                timeout(Duration::from_secs(3), anchor.query(id))
                    .await
                    .context("Anchor issuer check timed out")?
                    .context("querying verified Anchor identity state")
            })
        })
        .await;

        let result = match query
            .context("issuer check worker failed")
            .and_then(|result| result)
        {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "could not verify issuer on Anchor");

                return Readiness::Unverified;
            }
        };

        match result.state {
            None => Readiness::Absent {
                height: result.height,
            },
            Some(state) if state.is_deactivated() => Readiness::Deactivated {
                height: result.height,
            },
            Some(state) => Readiness::Active {
                height: result.height,
                signing: self.check_signer(&state),
            },
        }
    }

    fn check_signer(&self, state: &IdentityState) -> SigningReadiness {
        let signer = match &self.signer {
            Ok(Some(signer)) => signer,
            Ok(None) if state.assertion_keys().is_empty() => {
                return SigningReadiness::NoAuthorizedKey;
            }
            Ok(None) => return SigningReadiness::NotConfigured,
            Err(()) => return SigningReadiness::Unavailable,
        };

        let key = PublicKey::from_ed25519_bytes(signer.verifying_key().to_bytes());

        if state.control().keys().contains(&key) {
            return SigningReadiness::ControlKey;
        }

        if state
            .assertion_keys()
            .values()
            .any(|authorized| *authorized == key)
        {
            SigningReadiness::Ready
        } else {
            SigningReadiness::Unauthorized
        }
    }
}
mod credentials;
