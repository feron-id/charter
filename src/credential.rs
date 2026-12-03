use anchor_identity::{CredentialHash, IdentityState, PublicKey, derive_assertion_key_id};
use anyhow::{Context, ensure};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use ssi_dids_core::{DID, DIDURL};
use ssi_jwk::{Algorithm, Base64urlUInt, JWK, OctetParams, Params};
use ssi_jws::{DecodedJws, Header, Jws};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use uuid::Uuid;

pub(crate) const MAX_JWT_BYTES: usize = 16 * 1024;

const VC_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
const VC_TYPE: &str = "VerifiableCredential";
const JWT_TYPE: &str = "vc+jwt";
const JWS_ALGORITHM: Algorithm = Algorithm::EdDSA;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claims {
    #[serde(rename = "@context")]
    context: [String; 1],
    #[serde(rename = "type")]
    types: [String; 1],
    id: String,
    name: String,
    issuer: IssuerIdentity,
    valid_from: String,
    #[serde(
        default,
        deserialize_with = "deserialize_valid_until",
        skip_serializing_if = "Option::is_none"
    )]
    valid_until: Option<String>,
    credential_subject: Subject,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerIdentity {
    id: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    id: String,
    #[serde(rename = "https://feron.id/ns/attestation")]
    attestation: String,
}

pub(crate) struct Parsed<'a> {
    pub(crate) issuer: String,
    pub(crate) issuer_name: String,
    pub(crate) kid: String,
    pub(crate) id: Uuid,
    pub(crate) title: String,
    pub(crate) subject: String,
    pub(crate) issued_at: OffsetDateTime,
    pub(crate) expires_at: Option<OffsetDateTime>,
    proof: DecodedJws<'a, ()>,
}

pub(crate) fn validate_issuer_name(name: &str) -> anyhow::Result<&str> {
    let name = name.trim();
    ensure!(
        !name.is_empty() && name.chars().count() <= 120,
        "issuer name must contain 1 to 120 characters"
    );
    ensure!(
        !name.chars().any(char::is_control),
        "issuer name must not contain control characters"
    );
    Ok(name)
}

pub(crate) fn validate_subject(subject: &str) -> anyhow::Result<()> {
    ensure!(
        DID::new(subject).is_ok(),
        "credential subject must be a valid DID"
    );
    Ok(())
}

pub(crate) fn issue(
    id: Uuid,
    title: &str,
    issuer: (&str, &str),
    subject: &str,
    issued_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    signer: &SigningKey,
) -> anyhow::Result<String> {
    let (issuer, issuer_name) = issuer;
    anchor_did::parse_did(issuer).context("invalid issuer DID")?;
    let issuer_name = validate_issuer_name(issuer_name)?;
    validate_subject(subject)?;
    validate_claims(title, issued_at, expires_at)?;

    let key = PublicKey::from_ed25519_bytes(signer.verifying_key().to_bytes());
    let kid = anchor_did::assertion_key_id(issuer, &derive_assertion_key_id(&key)?);
    let header = credential_header(kid);
    let claims = Claims {
        context: [VC_CONTEXT.into()],
        types: [VC_TYPE.into()],
        id: id.urn().to_string(),
        name: title.into(),
        issuer: IssuerIdentity {
            id: issuer.into(),
            name: issuer_name.into(),
        },
        valid_from: format_time(issued_at)?,
        valid_until: expires_at.map(format_time).transpose()?,
        credential_subject: Subject {
            id: subject.into(),
            attestation: title.into(),
        },
    };

    let jwk = ed25519_jwk(signer.verifying_key().as_bytes(), Some(signer));
    let payload = serde_json::to_string(&claims)?;
    let jwt = ssi_jws::encode_sign_custom_header(&payload, &jwk, &header)
        .context("signing credential JWT")?;
    ensure!(
        jwt.len() <= MAX_JWT_BYTES,
        "credential JWT exceeds size limit"
    );
    Ok(jwt)
}

pub(crate) fn parse(jwt: &str) -> anyhow::Result<Parsed<'_>> {
    ensure!(
        jwt.len() <= MAX_JWT_BYTES,
        "credential JWT exceeds size limit"
    );
    let jws = Jws::new(jwt).map_err(|_| anyhow::anyhow!("expected a compact credential JWT"))?;
    let decoded = jws.decode().context("decoding credential JWS")?;
    let header = decoded.header();
    let kid = header
        .key_id
        .clone()
        .context("credential JWT must identify its assertion key")?;
    ensure!(
        *header == credential_header(kid.clone()),
        "expected a vc+jwt header with EdDSA and an assertion key ID"
    );

    let claims: Claims = serde_json::from_slice(decoded.signing_bytes.payload.as_ref())
        .context("invalid credential JWT payload")?;
    ensure!(
        claims.context == [VC_CONTEXT] && claims.types == [VC_TYPE],
        "invalid credential context or type"
    );
    let id = Uuid::parse_str(&claims.id).context("invalid credential UUID URN")?;
    ensure!(
        id.urn().to_string() == claims.id,
        "invalid credential UUID URN"
    );

    let IssuerIdentity {
        id: issuer,
        name: issuer_name,
    } = claims.issuer;
    validate_issuer_name(&issuer_name)?;
    anchor_did::parse_did(&issuer).context("invalid issuer DID")?;
    let (controller, fragment) = kid
        .split_once('#')
        .context("expected an absolute issuer assertion method ID")?;
    ensure!(
        controller == issuer && fragment.starts_with("assertion-") && DIDURL::new(&kid).is_ok(),
        "expected an absolute issuer assertion method ID"
    );
    validate_subject(&claims.credential_subject.id)?;
    ensure!(
        claims.credential_subject.attestation == claims.name,
        "credential attestation must match its name"
    );

    let issued_at = OffsetDateTime::parse(&claims.valid_from, &Rfc3339)
        .context("invalid credential validFrom")?;
    let expires_at = claims
        .valid_until
        .as_deref()
        .map(|value| OffsetDateTime::parse(value, &Rfc3339))
        .transpose()
        .context("invalid credential validUntil")?;
    validate_claims(&claims.name, issued_at, expires_at)?;

    Ok(Parsed {
        issuer,
        issuer_name,
        kid,
        id,
        title: claims.name,
        subject: claims.credential_subject.id,
        issued_at,
        expires_at,
        proof: decoded.map(|_| ()),
    })
}

impl Parsed<'_> {
    /// Verifies the credential against the supplied verified issuer state.
    pub(crate) fn verify(&self, state: &IdentityState, now: OffsetDateTime) -> anyhow::Result<()> {
        ensure!(!state.is_deactivated(), "credential issuer is deactivated");
        ensure!(
            anchor_did::to_did(state.id()).as_str() == self.issuer,
            "Anchor identity does not match the credential issuer"
        );

        let key = state
            .assertion_keys()
            .iter()
            .find_map(|(id, key)| {
                (anchor_did::assertion_key_id(&self.issuer, id) == self.kid).then_some(key)
            })
            .context("credential assertion method is not authorized by the issuer")?;
        ensure!(
            !state.control().keys().contains(key),
            "credential assertion method is an issuer control key"
        );
        let PublicKey::Ed25519(bytes) = key else {
            anyhow::bail!("credential assertion method is not an Ed25519 key");
        };
        ensure!(
            !VerifyingKey::from_bytes(bytes)?.is_weak(),
            "credential assertion method has a weak Ed25519 public key"
        );
        let jwk = ed25519_jwk(bytes, None);

        ssi_jws::verify_bytes(
            JWS_ALGORITHM,
            self.proof.signing_bytes.bytes.as_ref(),
            &jwk,
            self.proof.signature.as_bytes(),
        )
        .context("invalid credential JWT signature")?;

        ensure!(now >= self.issued_at, "credential is not yet valid");
        ensure!(
            self.expires_at.is_none_or(|expires_at| now < expires_at),
            "credential has expired"
        );
        Ok(())
    }
}

fn credential_header(kid: String) -> Header {
    Header {
        type_: Some(JWT_TYPE.into()),
        algorithm: JWS_ALGORITHM,
        key_id: Some(kid),
        ..Default::default()
    }
}

fn ed25519_jwk(public: &[u8; 32], signer: Option<&SigningKey>) -> JWK {
    let mut jwk = JWK::from(Params::OKP(OctetParams {
        curve: "Ed25519".into(),
        public_key: Base64urlUInt(public.to_vec()),
        private_key: signer.map(|signer| Base64urlUInt(signer.to_bytes().to_vec())),
    }));
    jwk.algorithm = Some(JWS_ALGORITHM);

    jwk
}

pub(crate) fn hash(jwt: &str) -> CredentialHash {
    CredentialHash::from_bytes(Sha256::digest(jwt.as_bytes()).into())
}

fn validate_claims(
    title: &str,
    issued_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
) -> anyhow::Result<()> {
    ensure!(!title.trim().is_empty(), "credential title is required");
    ensure!(
        expires_at.is_none_or(|expires_at| expires_at > issued_at),
        "credential expiration must be later than issuance"
    );
    Ok(())
}

fn format_time(timestamp: OffsetDateTime) -> anyhow::Result<String> {
    timestamp
        .checked_to_offset(UtcOffset::UTC)
        .context("credential date is outside the supported UTC range")?
        .format(&Rfc3339)
        .context("formatting credential date as RFC 3339")
}

fn deserialize_valid_until<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use anchor_identity::{
        AuthorizeAssertionKey, IdentityAction, IdentityEvent, Inception, KeySet, KeySignature,
        Signature as AnchorSignature, SignedIdentityEvent, SignedInception, SignedOrdinaryEvent,
        apply_inception, apply_ordinary_event, derive_event_signature_target,
        derive_inception_signature_target, derive_next_key_commitment,
    };
    use ed25519_dalek::Signer;
    use ssi_jws::JwsBuf;

    use super::*;

    fn change_claims(
        jwt: &str,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> anyhow::Result<String> {
        let decoded = Jws::new(jwt).unwrap().decode()?;
        let mut claims = serde_json::from_slice(decoded.signing_bytes.payload.as_ref())?;
        edit(&mut claims);

        let payload = serde_json::to_vec(&claims)?;
        let signing_bytes = decoded.header().encode_signing_bytes(&payload);

        Ok(JwsBuf::encode_from_signing_bytes_and_signature(
            signing_bytes,
            decoded.signature.as_bytes(),
        )
        .unwrap()
        .into_string())
    }

    #[test]
    fn rejects_a_null_valid_until_claim() -> anyhow::Result<()> {
        let signer = SigningKey::from_bytes(&[2; 32]);
        let issuer = anchor_did::to_did(&anchor_identity::IdentityId::from_bytes([1; 32]));
        let jwt = issue(
            Uuid::nil(),
            "Charter membership",
            (issuer.as_str(), "Example Organization"),
            "did:example:recipient",
            OffsetDateTime::from_unix_timestamp(1_700_000_000)?,
            None,
            &signer,
        )?;
        let null_expiration = change_claims(&jwt, |claims| {
            claims["validUntil"] = serde_json::Value::Null;
        })?;
        assert!(parse(&null_expiration).is_err());
        Ok(())
    }

    #[test]
    fn verifies_credential_against_the_issuer_and_rejects_tampered_claims() -> anyhow::Result<()> {
        let control = SigningKey::from_bytes(&[1; 32]);
        let signer = SigningKey::from_bytes(&[2; 32]);
        let control_key = PublicKey::from_ed25519_bytes(control.verifying_key().to_bytes());
        let assertion_key = PublicKey::from_ed25519_bytes(signer.verifying_key().to_bytes());
        let control_set = KeySet::new(1, vec![control_key])?;
        let next = SigningKey::from_bytes(&[3; 32]);
        let next_key = PublicKey::from_ed25519_bytes(next.verifying_key().to_bytes());
        let next_set = KeySet::new(1, vec![next_key])?;
        let inception = Inception::new(control_set, derive_next_key_commitment(&next_set)?);
        let sign_with_control = |bytes: &[u8]| {
            KeySignature::new(
                0,
                AnchorSignature::from_ed25519_bytes(control.sign(bytes).to_bytes()),
            )
        };
        let signature =
            sign_with_control(derive_inception_signature_target(&inception)?.as_bytes());
        let signed = SignedInception::new(inception, vec![signature])?;
        let state = apply_inception(&SignedIdentityEvent::inception(signed))?;
        let event = IdentityEvent::new(
            *state.id(),
            state.sequence().checked_next().unwrap(),
            *state.latest_event(),
            IdentityAction::authorize_assertion_key(AuthorizeAssertionKey::new(assertion_key)),
        );
        let signature = sign_with_control(derive_event_signature_target(&event)?.as_bytes());
        let signed = SignedOrdinaryEvent::new_control(event, vec![signature])?;
        let state = apply_ordinary_event(&state, &SignedIdentityEvent::ordinary(signed))?;

        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000)?;
        let expiration = now + time::Duration::days(1);
        let jwt = issue(
            Uuid::nil(),
            "Charter membership",
            (
                anchor_did::to_did(state.id()).as_str(),
                "Example Organization",
            ),
            "did:example:recipient",
            now,
            Some(expiration),
            &signer,
        )?;
        parse(&jwt)?.verify(&state, now)?;
        let decoded = Jws::new(&jwt).unwrap().decode()?;
        assert_eq!(decoded.header().algorithm, Algorithm::EdDSA);
        let claims: serde_json::Value =
            serde_json::from_slice(decoded.signing_bytes.payload.as_ref())?;
        assert_eq!(
            claims["issuer"]["id"],
            anchor_did::to_did(state.id()).as_str()
        );
        assert_eq!(claims["issuer"]["name"], "Example Organization");

        let renamed = change_claims(&jwt, |claims| {
            claims["issuer"]["name"] = "Different Organization".into();
        })?;
        assert!(parse(&renamed)?.verify(&state, now).is_err());

        assert!(parse(&jwt)?.verify(&state, expiration).is_err());
        assert!(
            parse(&jwt)?
                .verify(&state, now - time::Duration::seconds(1))
                .is_err()
        );

        let tampered = change_claims(&jwt, |claims| {
            claims["credentialSubject"]["id"] = "did:example:someone-else".into();
        })?;
        assert!(parse(&tampered)?.verify(&state, now).is_err());
        assert_ne!(hash(&jwt), hash(&tampered));

        Ok(())
    }
}
