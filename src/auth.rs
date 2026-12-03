use std::{collections::HashMap, sync::Arc};

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

#[derive(Clone)]
pub(crate) struct Auth {
    accounts: Arc<HashMap<String, String>>,
    password_workers: Arc<Semaphore>,
}

#[derive(Debug)]
pub(crate) enum PasswordError {
    Busy,
    Worker(tokio::task::JoinError),
}

impl Auth {
    /// Creates the authentication service.
    pub(crate) fn new(accounts: HashMap<String, String>) -> Self {
        Self {
            accounts: Arc::new(accounts),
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

    /// Captures the account and password fingerprint after successful verification.
    pub(crate) fn operator_session(&self, username: String) -> OperatorSession {
        let password_fingerprint = fingerprint(&self.accounts[&username]);

        OperatorSession {
            username,
            password_fingerprint,
        }
    }

    /// Checks that a session still matches the configured account and password.
    pub(crate) fn is_current(&self, session: &OperatorSession) -> bool {
        self.accounts
            .get(&session.username)
            .is_some_and(|hash| fingerprint(hash) == session.password_fingerprint)
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct OperatorSession {
    username: String,
    password_fingerprint: String,
}

fn fingerprint(hash: &str) -> String {
    hex::encode(Sha256::digest(hash.as_bytes()))
}

#[cfg(test)]
mod tests {
    use argon2::PasswordHasher;

    use super::*;

    #[tokio::test]
    async fn password_verification_requires_both_a_matching_account_and_password() {
        let hash = Argon2::default()
            .hash_password(b"correct password")
            .unwrap();
        let auth = Auth::new(HashMap::from([("operator".into(), hash.to_string())]));

        assert!(
            auth.verify("operator".into(), "correct password".into())
                .await
                .unwrap()
        );
        assert!(
            !auth
                .verify("operator".into(), "wrong password".into())
                .await
                .unwrap()
        );
        assert!(
            !auth
                .verify("unknown".into(), "correct password".into())
                .await
                .unwrap()
        );
    }

    #[test]
    fn existing_sessions_expire_if_the_account_is_removed_or_its_password_is_replaced() {
        let auth = Auth::new(HashMap::from([("operator".into(), "original hash".into())]));
        let session = auth.operator_session("operator".into());
        let unchanged = Auth::new(HashMap::from([("operator".into(), "original hash".into())]));
        let replaced = Auth::new(HashMap::from([(
            "operator".into(),
            "replacement hash".into(),
        )]));
        let removed = Auth::new(HashMap::new());

        assert!(unchanged.is_current(&session));
        assert!(!replaced.is_current(&session));
        assert!(!removed.is_current(&session));
    }
}
