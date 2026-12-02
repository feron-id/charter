use std::{collections::HashMap, env, net::SocketAddr};

use anyhow::{Context, ensure};
use argon2::{Params, PasswordHash};
use figment::{
    Figment,
    providers::{Env, Format, Toml},
};
use serde::Deserialize;
use url::Url;

pub(crate) struct Config {
    pub listen: SocketAddr,
    pub origin: String,
    pub secure_cookies: bool,
    pub redis_url: String,
    pub accounts: HashMap<String, String>,
}

#[derive(Deserialize)]
struct Settings {
    listen: SocketAddr,
    origin: Url,
    redis_url: String,
    accounts: HashMap<String, Account>,
}

#[derive(Deserialize)]
struct Account {
    password_hash_env: String,
}

impl Config {
    /// Loads the account roster and validates every referenced Argon2id hash before startup.
    pub(crate) fn load() -> anyhow::Result<Self> {
        let path = env::var_os("CHARTER_CONFIG").unwrap_or_else(|| "charter.toml".into());

        let settings: Settings = Figment::new()
            .merge(Toml::file_exact(path))
            .merge(Env::prefixed("CHARTER_").only(&["listen", "origin", "redis_url"]))
            .extract()
            .map_err(|error| {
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

        Ok(Self {
            listen: settings.listen,
            origin: settings.origin.origin().ascii_serialization(),
            secure_cookies,
            redis_url: settings.redis_url,
            accounts,
        })
    }
}
