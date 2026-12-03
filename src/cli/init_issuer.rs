use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anchor_client::QueryResult;
use anchor_identity::{
    EventAuthorization, IdentityId, IdentityState, KeySignature, PublicKey, Signature,
    derive_assertion_key_id, derive_identity_id,
};
use anyhow::{Context, ensure};
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use tokio::time::{sleep, timeout};
use url::Url;

use crate::{anchor::Connection, credential::validate_issuer_name};

const CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Serialize)]
struct IssuerConfig<'a> {
    issuer_did: &'a str,
    issuer_name: &'a str,
    issuer_assertion_key: &'a Path,
    anchor_genesis: &'a Path,
    anchor_rpc_url: &'a str,
}

/// Creates an issuer and prints TOML after Anchor verifies its assertion key.
pub(super) async fn run(
    issuer_name: &str,
    node: Url,
    genesis: &Path,
    keys_dir: &Path,
) -> anyhow::Result<()> {
    let issuer_name = validate_issuer_name(issuer_name)?;
    let genesis = genesis
        .canonicalize()
        .with_context(|| format!("opening trusted genesis {}", genesis.display()))?;
    let anchor = Connection::new(node.as_str(), &genesis)?;
    let keys = IssuerKeys::generate(keys_dir)?;

    let control = public_key(&keys.control);
    let next = public_key(&keys.next);
    let assertion = public_key(&keys.assertion);
    let assertion_id = derive_assertion_key_id(&assertion)?;

    let request = anchor_client::prepare_inception(&[control], Some(1), &[next], Some(1))?;
    let id = derive_identity_id(request.configuration())?;
    let did = anchor_did::to_did(&id);

    let config = toml::to_string(&IssuerConfig {
        issuer_did: did.as_str(),
        issuer_name,
        issuer_assertion_key: &keys.assertion_path,
        anchor_genesis: &genesis,
        anchor_rpc_url: node.as_str().trim_end_matches('/'),
    })
    .context("encoding issuer configuration")?;

    anchor
        .query(id)
        .await
        .context("verifying the Anchor network before submission")?;

    let signature = sign(&keys.control, request.signing_target());

    anchor
        .finish_inception(request, vec![signature])
        .await
        .context("submitting issuer inception")?;

    let inception = wait_for_proof(&anchor, id, |_| true)
        .await
        .context("verifying issuer inception")?;
    let state = inception
        .state
        .as_ref()
        .context("issuer identity is absent")?;

    let request = anchor
        .prepare_assertion_authorization(state, assertion)
        .await?;
    let signature = sign(&keys.control, request.signing_target());
    let authorization = EventAuthorization::Control {
        signatures: vec![signature],
    };

    anchor
        .finish_event(request, authorization)
        .await
        .context("submitting assertion key authorization")?;

    let verified = wait_for_proof(&anchor, id, |state| {
        state.assertion_keys().contains_key(&assertion_id)
    })
    .await
    .context("verifying assertion key authorization")?;

    eprintln!(
        "Issuer and assertion key verified at Anchor block {}",
        verified.height
    );
    io::stdout()
        .lock()
        .write_all(config.as_bytes())
        .context("writing issuer configuration")
}

fn public_key(signer: &SigningKey) -> PublicKey {
    PublicKey::from_ed25519_bytes(signer.verifying_key().to_bytes())
}

fn sign(signer: &SigningKey, target: &[u8]) -> KeySignature {
    let signature = signer.sign(target);

    KeySignature::new(0, Signature::from_ed25519_bytes(signature.to_bytes()))
}

async fn wait_for_proof(
    anchor: &Connection,
    id: IdentityId,
    accepted: impl Fn(&IdentityState) -> bool,
) -> anyhow::Result<QueryResult> {
    // Anchor needs a subsequent block to prove the newly committed state.
    timeout(CONFIRMATION_TIMEOUT, async {
        loop {
            let result = anchor.query(id).await.context("verifying Anchor state")?;

            if let Some(state) = &result.state {
                ensure!(
                    !state.is_deactivated(),
                    "the Anchor identity is deactivated"
                );

                if accepted(state) {
                    return Ok(result);
                }
            }

            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .context("timed out waiting for a verified Anchor state proof")?
}

const CONTROL_KEY: &str = "control.key";
const NEXT_KEY: &str = "next.key";
const ASSERTION_KEY: &str = "assertion.key";

struct IssuerKeys {
    control: SigningKey,
    next: SigningKey,
    assertion: SigningKey,
    assertion_path: PathBuf,
}

impl IssuerKeys {
    /// Generates issuer keys in a new private directory.
    fn generate(path: &Path) -> anyhow::Result<Self> {
        let mut builder = DirBuilder::new();

        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;

            builder.mode(0o700);
        }

        builder
            .create(path)
            .with_context(|| format!("creating new issuer key directory {}", path.display()))?;

        let path = path.canonicalize()?;
        let assertion_path = path.join(ASSERTION_KEY);
        let mut rng = rand::rng();

        let control = SigningKey::generate(&mut rng);
        let next = SigningKey::generate(&mut rng);
        let assertion = SigningKey::generate(&mut rng);

        write_signing_key(&path.join(CONTROL_KEY), &control).context("writing control key")?;
        write_signing_key(&path.join(NEXT_KEY), &next).context("writing next control key")?;
        write_signing_key(&assertion_path, &assertion).context("writing assertion key")?;

        #[cfg(unix)]
        {
            fs::File::open(&path)?.sync_all()?;

            let parent = path
                .parent()
                .context("issuer key directory must have a parent")?;

            fs::File::open(parent)?.sync_all()?;
        }

        Ok(Self {
            control,
            next,
            assertion,
            assertion_path,
        })
    }
}

fn write_signing_key(path: &Path, key: &SigningKey) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }

    let mut file = options.open(path)?;
    file.write_all(hex::encode(key.to_bytes()).as_bytes())?;
    file.sync_all()
}
