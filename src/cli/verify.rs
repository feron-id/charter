use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, ensure};
use time::OffsetDateTime;
use url::Url;

use crate::{
    anchor::{Connection, has_commitment},
    config::AnchorSettings,
    credential,
};

/// Verifies the issuer signature, validity window, and commitment using only Anchor.
pub(super) async fn run(
    jwt: &Path,
    node: Option<Url>,
    genesis: Option<PathBuf>,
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
    let history = anchor
        .history(issuer)
        .await
        .context("verifying issuer history on Anchor")?;

    parsed.verify(&history.state, OffsetDateTime::now_utc())?;
    ensure!(
        has_commitment(&history, &credential::hash(jwt)),
        "credential is not committed on Anchor"
    );

    println!("Verified at Anchor block {}", history.height);
    println!("Credential: {}", parsed.id);
    println!("Title: {}", parsed.title.escape_debug());
    println!("Issuer: {}", parsed.issuer);
    println!("Subject: {}", parsed.subject);

    Ok(())
}
