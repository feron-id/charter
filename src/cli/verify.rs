use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use anchor_client::HistoryResult;
use anyhow::{Context, ensure};
use time::OffsetDateTime;
use url::Url;

use crate::{
    anchor::{Connection, has_revocation, state_before_commitment},
    config::AnchorSettings,
    credential,
};

/// Verifies the issuer signature, validity window, commitment, and revocation status using only Anchor.
pub(super) async fn run(
    jwt: &Path,
    node: Option<Url>,
    genesis: Option<PathBuf>,
    replay_history: bool,
) -> anyhow::Result<()> {
    let settings = AnchorSettings::for_verification(node.map(|url| url.to_string()), genesis)?;

    let mut contents = String::new();
    File::open(jwt)
        .with_context(|| format!("opening credential {}", jwt.display()))?
        .take(credential::MAX_JWT_BYTES as u64 + 1)
        .read_to_string(&mut contents)
        .context("reading credential JWT")?;
    ensure!(
        contents.len() <= credential::MAX_JWT_BYTES,
        "credential file is too large"
    );

    let jwt = contents.trim();
    let parsed = credential::parse(jwt)?;
    let issuer = anchor_did::parse_did(&parsed.issuer)?;
    let anchor = Connection::new(&settings.rpc_url, &settings.genesis)?;
    let height = if replay_history {
        let history = anchor
            .history(issuer)
            .await
            .context("verifying issuer history on Anchor")?;
        verify_committed(&parsed, jwt, &history, OffsetDateTime::now_utc())?;
        history.height
    } else {
        let result = anchor
            .credential_verification(issuer, credential::hash(jwt))
            .await
            .context("verifying credential on Anchor")?;
        parsed.verify(&result.signing_state, OffsetDateTime::now_utc())?;
        result.height
    };

    println!("Verified at Anchor block {height}");
    println!("Credential: {}", parsed.id);
    println!("Title: {}", parsed.title.escape_debug());
    println!("Issuer: {}", parsed.issuer);
    println!(
        "Issuer-provided name: {}",
        parsed.issuer_name.escape_debug()
    );
    println!("Subject: {}", parsed.subject);

    Ok(())
}

fn verify_committed(
    parsed: &credential::Parsed<'_>,
    jwt: &str,
    history: &HistoryResult,
    now: OffsetDateTime,
) -> anyhow::Result<()> {
    let hash = credential::hash(jwt);
    let signing_state = state_before_commitment(history, &hash)?;
    parsed.verify(&signing_state, now)?;
    ensure!(
        !has_revocation(history, &hash),
        "credential is revoked on Anchor"
    );
    ensure!(
        !history.state.is_deactivated(),
        "credential issuer is deactivated"
    );

    Ok(())
}
#[cfg(test)]
mod tests {
    use anchor_identity::{
        AuthorizeAssertionKey, CommitCredential, CredentialHash, EventAuthorization,
        IdentityAction, IdentityEvent, Inception, KeySet, KeySignature, PublicKey,
        RevokeCredential, RotateControl, Signature, SignedIdentityEvent, SignedInception,
        SignedOrdinaryEvent, apply_inception, apply_ordinary_event, derive_assertion_key_id,
        derive_event_signature_target, derive_inception_signature_target,
        derive_next_key_commitment,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use time::macros::datetime;
    use uuid::Uuid;

    use super::*;

    fn has_commitment(history: &HistoryResult, hash: &CredentialHash) -> bool {
        state_before_commitment(history, hash).is_ok()
    }

    fn public_key(key: &SigningKey) -> PublicKey {
        PublicKey::from_ed25519_bytes(key.verifying_key().to_bytes())
    }

    fn sign(key: &SigningKey, target: &[u8]) -> Signature {
        Signature::from_ed25519_bytes(key.sign(target).to_bytes())
    }

    fn append(
        history: &mut HistoryResult,
        action: IdentityAction,
        signer: &SigningKey,
        assertion: bool,
    ) -> anyhow::Result<()> {
        let state = &history.state;
        let event = IdentityEvent::new(
            *state.id(),
            state.sequence().checked_next().unwrap(),
            *state.latest_event(),
            action,
        );
        let signature = sign(signer, derive_event_signature_target(&event)?.as_bytes());
        let authorization = if assertion {
            EventAuthorization::Assertion {
                key_id: derive_assertion_key_id(&public_key(signer))?,
                signature,
            }
        } else {
            EventAuthorization::Control {
                signatures: vec![KeySignature::new(0, signature)],
            }
        };
        let event = SignedIdentityEvent::ordinary(SignedOrdinaryEvent::new(event, authorization)?);

        history.state = apply_ordinary_event(state, &event)?;
        history.events.push(event);
        Ok(())
    }

    #[test]
    fn credential_survives_control_rotation_and_revocation_survives_recommitment()
    -> anyhow::Result<()> {
        let control = SigningKey::from_bytes(&[1; 32]);
        let next_control = SigningKey::from_bytes(&[2; 32]);
        let first_assertion = SigningKey::from_bytes(&[3; 32]);
        let second_assertion = SigningKey::from_bytes(&[4; 32]);
        let next_set = KeySet::new(1, vec![public_key(&next_control)])?;
        let later_set = KeySet::new(1, vec![public_key(&SigningKey::from_bytes(&[5; 32]))])?;
        let inception = Inception::new(
            KeySet::new(1, vec![public_key(&control)])?,
            derive_next_key_commitment(&next_set)?,
        );
        let signature = sign(
            &control,
            derive_inception_signature_target(&inception)?.as_bytes(),
        );
        let inception = SignedIdentityEvent::inception(SignedInception::new(
            inception,
            vec![KeySignature::new(0, signature)],
        )?);
        let mut history = HistoryResult {
            height: 1,
            state: apply_inception(&inception)?,
            events: vec![inception],
        };

        append(
            &mut history,
            IdentityAction::authorize_assertion_key(AuthorizeAssertionKey::new(public_key(
                &first_assertion,
            ))),
            &control,
            false,
        )?;
        let now = datetime!(2026-01-01 0:00 UTC);
        let did = anchor_did::to_did(history.state.id());
        let jwt = credential::issue(
            Uuid::nil(),
            "Membership",
            (did.as_str(), "Example Organization"),
            "did:example:holder",
            now,
            None,
            &first_assertion,
        )?;
        let parsed = credential::parse(&jwt)?;
        let hash = credential::hash(&jwt);
        let unrelated = credential::hash("unrelated");

        assert!(verify_committed(&parsed, &jwt, &history, now).is_err());
        append(
            &mut history,
            IdentityAction::commit_credential(CommitCredential::new(hash)),
            &first_assertion,
            true,
        )?;
        append(
            &mut history,
            IdentityAction::rotate_control(RotateControl::new(
                next_set,
                derive_next_key_commitment(&later_set)?,
            )),
            &next_control,
            false,
        )?;

        assert!(parsed.verify(&history.state, now).is_err());
        verify_committed(&parsed, &jwt, &history, now)?;
        assert!(!has_revocation(&history, &hash));

        append(
            &mut history,
            IdentityAction::authorize_assertion_key(AuthorizeAssertionKey::new(public_key(
                &second_assertion,
            ))),
            &next_control,
            false,
        )?;
        append(
            &mut history,
            IdentityAction::revoke_credential(RevokeCredential::new(hash)),
            &second_assertion,
            true,
        )?;
        append(
            &mut history,
            IdentityAction::commit_credential(CommitCredential::new(hash)),
            &second_assertion,
            true,
        )?;

        let error = verify_committed(&parsed, &jwt, &history, now).unwrap_err();
        assert_eq!(error.to_string(), "credential is revoked on Anchor");
        assert!(has_revocation(&history, &hash));
        assert!(!has_commitment(&history, &unrelated));
        assert!(!has_revocation(&history, &unrelated));
        Ok(())
    }
}
