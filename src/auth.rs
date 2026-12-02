use std::{collections::HashMap, sync::Arc, time::Duration};

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use rand::{TryRng, rngs::SysRng};
use redis::{AsyncCommands, AsyncConnectionConfig, aio::MultiplexedConnection};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

pub(crate) const SESSION_SECONDS: u64 = 8 * 60 * 60;

#[derive(Clone)]
pub(crate) struct Auth {
    accounts: Arc<HashMap<String, String>>,
    redis: redis::Client,
    password_workers: Arc<Semaphore>,
}

#[derive(Debug)]
pub(crate) enum PasswordError {
    Busy,
    Worker(tokio::task::JoinError),
}

impl Auth {
    /// Creates the authentication service. Redis connections are opened on demand.
    pub(crate) fn new(accounts: HashMap<String, String>, redis: redis::Client) -> Self {
        Self {
            accounts: Arc::new(accounts),
            redis,
            password_workers: Arc::new(Semaphore::new(2)),
        }
    }

    /// Verifies a password off the async runtime with bounded hashing concurrency.
    pub(crate) async fn verify(
        &self,
        username: String,
        password: String,
    ) -> Result<bool, PasswordError> {
        let permit = self
            .password_workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| PasswordError::Busy)?;

        let accounts = self.accounts.clone();

        tokio::task::spawn_blocking(move || {
            let _permit = permit;

            let account = accounts.get(&username);
            let hash = account.or_else(|| accounts.values().next());

            let verified = hash
                .and_then(|hash| PasswordHash::new(hash).ok())
                .is_some_and(|hash| {
                    Argon2::default()
                        .verify_password(password.as_bytes(), &hash)
                        .is_ok()
                });

            verified && account.is_some()
        })
        .await
        .map_err(PasswordError::Worker)
    }

    /// Stores an expiring session tied to the account's current password hash.
    pub(crate) async fn create_session(&self, username: &str) -> redis::RedisResult<String> {
        let mut random = [0_u8; 32];
        SysRng
            .try_fill_bytes(&mut random)
            .expect("failed to generate a session ID");

        let id = hex::encode(random);
        let fingerprint = fingerprint(&self.accounts[username]);
        let value = format!("{fingerprint}:{username}");

        self.connection()
            .await?
            .set_ex::<_, _, ()>(key(&id), value, SESSION_SECONDS)
            .await?;

        Ok(id)
    }

    /// Resolves a session only while its account and configured password hash still match.
    pub(crate) async fn session_user(&self, id: &str) -> redis::RedisResult<Option<String>> {
        let value: Option<String> = self.connection().await?.get(key(id)).await?;

        Ok(value.and_then(|value| {
            let (version, username) = value.split_once(':')?;
            let hash = self.accounts.get(username)?;

            (version == fingerprint(hash)).then(|| username.to_owned())
        }))
    }

    /// Deletes a session so subsequent requests using its cookie require sign-in.
    pub(crate) async fn delete_session(&self, id: &str) -> redis::RedisResult<()> {
        self.connection().await?.del(key(id)).await
    }

    async fn connection(&self) -> redis::RedisResult<MultiplexedConnection> {
        let timeout = Some(Duration::from_secs(2));
        let config = AsyncConnectionConfig::new()
            .set_connection_timeout(timeout)
            .set_response_timeout(timeout);

        self.redis
            .get_multiplexed_async_connection_with_config(&config)
            .await
    }
}

fn fingerprint(hash: &str) -> String {
    hex::encode(Sha256::digest(hash.as_bytes()))
}

fn key(id: &str) -> String {
    let digest = hex::encode(Sha256::digest(id.as_bytes()));

    format!("charter:session:{digest}")
}
