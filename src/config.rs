use std::{collections::HashMap, env, net::SocketAddr, path::PathBuf};

use anyhow::{Context, ensure};
use argon2::{Params, PasswordHash};
use figment::{
    Figment,
    providers::{Format, Toml},
};
use serde::Deserialize;
use url::Url;

use crate::{anchor::DEFAULT_RPC_URL, credential::validate_issuer_name};

pub(crate) struct AnchorSettings {
    pub rpc_url: String,
    pub genesis: PathBuf,
}

#[derive(Deserialize)]
struct AnchorConfig {
    anchor_rpc_url: Option<String>,
    anchor_genesis: Option<PathBuf>,
}

impl AnchorSettings {
    /// Reads Anchor settings without loading operator credentials or connecting to Postgres.
    pub(crate) fn for_verification(
        node: Option<String>,
        genesis: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        if let (Some(rpc_url), Some(genesis)) = (&node, &genesis) {
            return Ok(Self {
                rpc_url: rpc_url.clone(),
                genesis: genesis.clone(),
            });
        }

        let mut settings: AnchorConfig =
            config_file().extract().context("reading Anchor settings")?;
        settings.anchor_rpc_url = node.or(settings.anchor_rpc_url);
        settings.anchor_genesis = genesis.or(settings.anchor_genesis);

        settings
            .into_settings()
            .context("configure anchor_genesis or pass --genesis")
    }
}

impl AnchorConfig {
    fn into_settings(self) -> Option<AnchorSettings> {
        self.anchor_genesis.map(|genesis| AnchorSettings {
            rpc_url: self
                .anchor_rpc_url
                .unwrap_or_else(|| DEFAULT_RPC_URL.to_owned()),
            genesis,
        })
    }
}

pub(crate) struct Config {
    pub listen: SocketAddr,
    pub origin: String,
    pub secure_cookies: bool,
    pub redis_url: String,
    pub database_url: String,
    pub issuer_did: Option<String>,
    pub issuer_name: String,
    pub issuer_assertion_key: Option<PathBuf>,
    pub anchor: Option<AnchorSettings>,
    pub accounts: HashMap<String, String>,
}

#[derive(Deserialize)]
struct Settings {
    listen: SocketAddr,
    origin: Url,
    redis_url: String,
    database_url: String,
    issuer_did: Option<String>,
    issuer_name: String,
    issuer_assertion_key: Option<PathBuf>,
    #[serde(flatten)]
    anchor: AnchorConfig,
    accounts: HashMap<String, Account>,
}

#[derive(Deserialize)]
struct Account {
    password_hash_env: String,
}

impl Config {
    /// Loads the account roster and validates every referenced Argon2id hash before startup.
    pub(crate) fn load() -> anyhow::Result<Self> {
        let settings: Settings = config_file().extract().map_err(|error| {
            anyhow::anyhow!(
                "invalid Charter configuration field: {}",
                error.path.join(".")
            )
        })?;

        ensure!(
            settings.origin.host().is_some()
                && settings.origin.path() == "/"
                && settings.origin.username().is_empty()
                && settings.origin.password().is_none()
                && settings.origin.query().is_none()
                && settings.origin.fragment().is_none(),
            "origin must be the browser-facing HTTP origin"
        );

        let secure_cookies = settings.origin.scheme() == "https";
        ensure!(
            secure_cookies
                || (settings.origin.scheme() == "http"
                    && matches!(
                        settings.origin.host_str(),
                        Some("localhost" | "127.0.0.1" | "[::1]")
                    )
                    && settings.listen.ip().is_loopback()),
            "HTTPS is required outside loopback development"
        );

        let mut accounts = HashMap::new();

        for (username, account) in settings.accounts {
            ensure!(
                !username.trim().is_empty(),
                "account name must not be blank"
            );

            let hash = env::var(&account.password_hash_env).with_context(|| {
                format!(
                    "missing password hash for account {username} in {}",
                    account.password_hash_env
                )
            })?;

            let parsed = PasswordHash::new(&hash).ok();
            ensure!(
                parsed.is_some_and(|hash| hash.algorithm.as_str() == "argon2id"
                    && hash.version == Some(19)
                    && hash.salt.is_some()
                    && hash.hash.is_some()
                    && Params::try_from(&hash).is_ok()),
                "invalid Argon2id password hash for account {username}"
            );

            accounts.insert(username, hash);
        }

        let issuer_name = validate_issuer_name(&settings.issuer_name)?.to_owned();

        Ok(Self {
            listen: settings.listen,
            origin: settings.origin.origin().ascii_serialization(),
            secure_cookies,
            redis_url: settings.redis_url,
            database_url: settings.database_url,
            issuer_did: settings.issuer_did,
            issuer_name,
            issuer_assertion_key: settings.issuer_assertion_key,
            anchor: settings.anchor.into_settings(),
            accounts,
        })
    }
}

fn config_file() -> Figment {
    let path = env::var_os("CHARTER_CONFIG").unwrap_or_else(|| "charter.toml".into());

    Figment::new().merge(Toml::file_exact(path))
}
