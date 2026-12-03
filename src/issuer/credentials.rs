use std::{sync::Arc, time::Duration};

use anchor_client::HistoryResult;
use anchor_identity::CredentialHash;
use anyhow::{Context, bail, ensure};
use time::OffsetDateTime;
use tokio::{
    runtime::Handle,
    task,
    time::{sleep, timeout},
};
use uuid::Uuid;

use crate::{
    anchor::{extends_verified_head, has_commitment, has_revocation},
    credential,
};

use super::{Issuer, Readiness, SigningReadiness};

#[derive(Clone, Copy)]
enum CredentialEvent {
    Commit,
    Revoke,
}

impl CredentialEvent {
    fn confirmed(self, history: &HistoryResult, hash: &CredentialHash) -> bool {
        match self {
            Self::Commit => has_commitment(history, hash),
            Self::Revoke => has_revocation(history, hash),
        }
    }
}

impl Issuer {
    /// Verifies the assertion signer's authority on Anchor before signing the credential.
    pub(crate) async fn sign_credential(
        &self,
        id: Uuid,
        title: &str,
        subject: &str,
        issued_at: OffsetDateTime,
        expires_at: Option<OffsetDateTime>,
    ) -> anyhow::Result<String> {
        let did = self
            .did()
            .context("Configure an issuer DID before issuing credentials.")?;
        let signer = self
            .signer
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .context("Configure a readable assertion key before issuing credentials.")?;

        ensure!(
            matches!(self.anchor, Ok(Some(_))),
            "Configure trusted Anchor access before issuing credentials."
        );

        match self.check().await {
            Readiness::Active {
                signing: SigningReadiness::Ready,
                ..
            } => {}
            Readiness::Active {
                signing: SigningReadiness::ControlKey,
                ..
            } => bail!("The configured key is a control key. Use a separate assertion key."),
            Readiness::Active { .. } => {
                bail!("The configured assertion key is not authorized on Anchor.")
            }
            Readiness::InvalidDid => bail!("The configured issuer DID is invalid."),
            Readiness::Absent { .. } => bail!("The configured issuer was not found on Anchor."),
            Readiness::Deactivated { .. } => {
                bail!("The configured issuer is deactivated on Anchor.")
            }
            _ => bail!("Could not verify the issuer on Anchor. Try again."),
        }

        credential::issue(
            id,
            title,
            (did, &self.name),
            subject,
            issued_at,
            expires_at,
            signer,
        )
    }

    /// Publishes the persisted JWT's hash and confirms it using verified Anchor history.
    pub(crate) async fn commit(
        self: &Arc<Self>,
        jwt: String,
        expected_hash: Vec<u8>,
    ) -> anyhow::Result<()> {
        self.submit_credential_event(jwt, expected_hash, CredentialEvent::Commit)
            .await
    }

    /// Revokes a committed hash and confirms the revocation using verified Anchor history.
    pub(crate) async fn revoke(
        self: &Arc<Self>,
        jwt: String,
        expected_hash: Vec<u8>,
    ) -> anyhow::Result<()> {
        self.submit_credential_event(jwt, expected_hash, CredentialEvent::Revoke)
            .await
    }

    async fn submit_credential_event(
        self: &Arc<Self>,
        jwt: String,
        expected_hash: Vec<u8>,
        event: CredentialEvent,
    ) -> anyhow::Result<()> {
        let permit = Arc::clone(&self.issuance)
            .try_acquire_owned()
            .context("another credential event is in progress")?;
        let issuer = Arc::clone(self);

        // Anchor's query future cannot satisfy Axum's Send bound.
        task::spawn_blocking(move || {
            let _permit = permit;

            Handle::current().block_on(issuer.submit_credential_event_inner(
                &jwt,
                &expected_hash,
                event,
            ))
        })
        .await
        .context("credential event worker failed")?
    }

    async fn submit_credential_event_inner(
        &self,
        jwt: &str,
        expected_hash: &[u8],
        event: CredentialEvent,
    ) -> anyhow::Result<()> {
        let parsed = credential::parse(jwt)?;
        let hash = credential::hash(jwt);

        ensure!(
            hash.as_bytes() == expected_hash,
            "stored credential hash does not match its JWT"
        );
        ensure!(
            self.did() == Some(parsed.issuer.as_str()),
            "credential belongs to a different issuer"
        );

        let id = anchor_did::parse_did(&parsed.issuer)?;
        let anchor = self
            .anchor
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .context("Anchor is not configured")?;
        let prepared = timeout(Duration::from_secs(12), async {
            loop {
                let history = anchor.history(id).await?;

                if event.confirmed(&history, &hash) {
                    return Ok::<_, anyhow::Error>(None);
                }

                ensure!(
                    matches!(self.check_signer(&history.state), SigningReadiness::Ready),
                    "issuer assertion key is not authorized"
                );
                let request = match event {
                    CredentialEvent::Commit => {
                        parsed.verify(&history.state, OffsetDateTime::now_utc())?;
                        anchor.prepare_credential_commitment(id, hash).await?
                    }
                    CredentialEvent::Revoke => {
                        ensure!(
                            has_commitment(&history, &hash),
                            "credential is not committed on Anchor"
                        );
                        anchor.prepare_credential_revocation(id, hash).await?
                    }
                };

                // An unproven newer head may already contain this event.
                if extends_verified_head(&request, &history.state) {
                    return Ok(Some((request, history.state.sequence())));
                }

                sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .context("timed out preparing a credential event against verified Anchor state")??;

        let Some((request, mut sequence)) = prepared else {
            return Ok(());
        };

        let signer = self
            .signer
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .context("assertion signer is not configured")?;
        let authorization = request.sign_with_assertion(signer)?;
        let submission = timeout(
            Duration::from_secs(15),
            anchor.finish_event(request, authorization),
        )
        .await;

        // The commit RPC can fail after the transaction landed. Check the ledger before retrying.
        let confirmation = timeout(Duration::from_secs(12), async {
            loop {
                let result = anchor.query(id).await?;
                let state = result.state.context("issuer identity is absent")?;

                if state.sequence() != sequence {
                    let history = anchor.history(id).await?;

                    if event.confirmed(&history, &hash) {
                        return Ok(());
                    }

                    sequence = history.state.sequence();
                }

                sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .context("timed out waiting for the credential event")
        .and_then(|result| result);

        if confirmation.is_err() {
            submission
                .context("timed out submitting the credential event")?
                .context("submitting the credential event")?;
        }

        confirmation
    }

    /// Reads revocation status from verified Anchor history.
    pub(crate) async fn is_revoked(self: &Arc<Self>, jwt: &str) -> anyhow::Result<bool> {
        let parsed = credential::parse(jwt)?;
        let id = anchor_did::parse_did(&parsed.issuer)?;
        let hash = credential::hash(jwt);
        let issuer = Arc::clone(self);

        task::spawn_blocking(move || {
            Handle::current().block_on(async {
                let anchor = issuer
                    .anchor
                    .as_ref()
                    .ok()
                    .and_then(Option::as_ref)
                    .context("Anchor is not configured")?;
                let history = timeout(Duration::from_secs(12), anchor.history(id))
                    .await
                    .context("timed out checking credential history")??;
                ensure!(
                    has_commitment(&history, &hash),
                    "credential is not committed on Anchor"
                );

                Ok(has_revocation(&history, &hash))
            })
        })
        .await
        .context("credential status worker failed")?
    }
}
