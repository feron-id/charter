use std::{fs, path::Path};

use anyhow::Context;
use ed25519_dalek::SigningKey;

/// Reads an Anchor-compatible Ed25519 signing seed from a hex key file.
pub(crate) fn load_signing_key(path: &Path) -> anyhow::Result<SigningKey> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("reading signing key {}", path.display()))?;

    let mut seed = [0; 32];
    hex::decode_to_slice(contents.trim(), &mut seed).map_err(|_| {
        anyhow::anyhow!(
            "signing key {} must contain a 32-byte hex seed",
            path.display()
        )
    })?;

    Ok(SigningKey::from_bytes(&seed))
}
