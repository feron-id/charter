use std::{sync::Arc, time::Duration};

use anchor_client::CredentialStatus;
use anyhow::{Context, bail, ensure};
use time::OffsetDateTime;
use tokio::{
    runtime::Handle,
    task,
    time::{sleep, timeout},
};
use uuid::Uuid;

use crate::{anchor::extends_verified_head, credential};

use super::{Issuer, Readiness, SigningReadiness};

#[derive(Clone, Copy)]
enum CredentialEvent {
    Commit,
    Revoke,
}

impl CredentialEvent {
    fn desired_status(self) -> CredentialStatus {
        match self {
            Self::Commit => CredentialStatus::Active,
            Self::Revoke => CredentialStatus::Revoked,
        }
    }

    fn confirmed(self, status: CredentialStatus) -> anyhow::Result<bool> {
        let confirmed = status == self.desired_status();
        ensure!(
            confirmed || status != CredentialStatus::Revoked,
            "credential is revoked on Anchor"
        );
        Ok(confirmed)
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

    /// Publishes the persisted JWT’s hash and verifies its status.
    pub(crate) async fn commit(
        self: &Arc<Self>,
        jwt: String,
        expected_hash: Vec<u8>,
    ) -> anyhow::Result<()> {
        self.submit_credential_event(jwt, expected_hash, CredentialEvent::Commit)
            .await
    }

    /// Revokes a credential hash and verifies its status.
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
                let status = anchor.credential_status(id, hash).await?;
                if event.confirmed(status.status)? {
                    return Ok::<_, anyhow::Error>(None);
                }

                let head = anchor.query(id).await?;
                if head.height != status.height {
                    sleep(Duration::from_millis(250)).await;
                    continue;
                }
                let state = head.state.context("issuer identity is absent")?;
                ensure!(
                    matches!(self.check_signer(&state), SigningReadiness::Ready),
                    "issuer assertion key is not authorized"
                );
                let request = match event {
                    CredentialEvent::Commit => {
                        parsed.verify(&state, OffsetDateTime::now_utc())?;
                        anchor.prepare_credential_commitment(id, hash).await?
                    }
                    CredentialEvent::Revoke => {
                        anchor.prepare_credential_revocation(id, hash).await?
                    }
                };

                // An unproven newer head may already contain this event.
                if extends_verified_head(&request, &state) {
                    return Ok(Some(request));
                }

                sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .context("timed out preparing a credential event against verified Anchor state")??;

        let Some(request) = prepared else {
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
                let status = anchor.credential_status(id, hash).await?.status;
                if status == event.desired_status() || status == CredentialStatus::Revoked {
                    return Ok(status);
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

        event.confirmed(confirmation?)?;
        Ok(())
    }

    pub(crate) async fn credential_status(
        self: &Arc<Self>,
        jwt: &str,
    ) -> anyhow::Result<CredentialStatus> {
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
                timeout(Duration::from_secs(12), anchor.credential_status(id, hash))
                    .await
                    .context("timed out checking credential status")?
                    .context("verifying credential status")
                    .map(|result| result.status)
            })
        })
        .await
        .context("credential status worker failed")?
    }
}

#[cfg(test)]
mod tests {
    use super::{CredentialEvent, CredentialStatus};

    #[test]
    fn credential_events_use_the_proven_status() -> anyhow::Result<()> {
        use CredentialStatus::{Active, Revoked, Unknown};

        assert!(!CredentialEvent::Commit.confirmed(Unknown)?);
        assert!(CredentialEvent::Commit.confirmed(Active)?);
        assert!(CredentialEvent::Commit.confirmed(Revoked).is_err());

        assert!(!CredentialEvent::Revoke.confirmed(Unknown)?);
        assert!(!CredentialEvent::Revoke.confirmed(Active)?);
        assert!(CredentialEvent::Revoke.confirmed(Revoked)?);
        Ok(())
    }
}
