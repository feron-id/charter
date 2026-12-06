use sqlx::{Error, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct Store {
    pool: PgPool,
}

pub(crate) struct Template {
    pub id: Uuid,
    pub title: String,
    pub validity_days: Option<i32>,
}

pub(crate) struct Credential {
    pub id: Uuid,
    pub template_id: Uuid,
    pub title: String,
    pub issuer_did: String,
    pub subject_did: String,
    pub issued_at: OffsetDateTime,
    pub expires_at: Option<OffsetDateTime>,
    pub jwt: String,
    pub hash: Vec<u8>,
    pub committed_at: Option<OffsetDateTime>,
    pub download_token: Uuid,
    pub download_expires_at: Option<OffsetDateTime>,
}

pub(crate) struct IssuedCredential {
    pub id: Uuid,
    pub title: String,
    pub subject_did: String,
    pub issued_at: OffsetDateTime,
    pub expires_at: Option<OffsetDateTime>,
    pub committed_at: Option<OffsetDateTime>,
}

impl Store {
    /// Opens the Postgres pool and applies any outstanding schema migrations.
    pub(crate) async fn connect(database_url: &str) -> anyhow::Result<Self> {
        let pool = PgPool::connect(database_url).await?;

        sqlx::migrate!().run(&pool).await?;

        Ok(Self { pool })
    }

    pub(crate) async fn list_templates(&self) -> Result<Vec<Template>, Error> {
        sqlx::query_file_as!(Template, "queries/list_templates.sql")
            .fetch_all(&self.pool)
            .await
    }

    pub(crate) async fn find_template(&self, id: Uuid) -> Result<Option<Template>, Error> {
        sqlx::query_file_as!(Template, "queries/find_template.sql", id)
            .fetch_optional(&self.pool)
            .await
    }

    pub(crate) async fn insert_template(
        &self,
        id: Uuid,
        title: &str,
        validity_days: Option<i32>,
    ) -> Result<(), Error> {
        sqlx::query_file!("queries/insert_template.sql", id, title, validity_days)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    pub(crate) async fn update_template(
        &self,
        id: Uuid,
        title: &str,
        validity_days: Option<i32>,
    ) -> Result<bool, Error> {
        let result = sqlx::query_file!("queries/update_template.sql", id, title, validity_days)
            .execute(&self.pool)
            .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Lists credential summaries, including pending commitments.
    pub(crate) async fn list_issued(&self) -> Result<Vec<IssuedCredential>, Error> {
        sqlx::query_file_as!(IssuedCredential, "queries/list_issued.sql")
            .fetch_all(&self.pool)
            .await
    }

    pub(crate) async fn find_credential(&self, id: Uuid) -> Result<Option<Credential>, Error> {
        sqlx::query_file_as!(Credential, "queries/find_credential.sql", id)
            .fetch_optional(&self.pool)
            .await
    }

    /// Saves the signed snapshot before contacting Anchor, preserving any previous attempt.
    pub(crate) async fn insert_pending(&self, credential: &Credential) -> Result<(), Error> {
        sqlx::query_file!(
            "queries/insert_pending.sql",
            credential.id,
            credential.template_id,
            credential.title,
            credential.issuer_did,
            credential.subject_did,
            credential.issued_at,
            credential.expires_at,
            credential.jwt,
            credential.hash,
            credential.download_token,
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Starts the download window on the first confirmed commitment.
    pub(crate) async fn mark_committed(&self, id: Uuid) -> Result<(), Error> {
        sqlx::query_file!("queries/mark_committed.sql", id)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    /// Reads the signed JWT while its confirmed credential's download window is open.
    pub(crate) async fn download(&self, token: Uuid) -> Result<Option<String>, Error> {
        let credential = sqlx::query_file!("queries/download.sql", token)
            .fetch_optional(&self.pool)
            .await?;

        Ok(credential.map(|credential| credential.jwt))
    }
    /// Returns the same offer code until redemption or expiry.
    pub(crate) async fn offer_code(&self, claim: Uuid) -> Result<Option<Uuid>, Error> {
        let row = sqlx::query_file!("queries/offer_code.sql", claim, Uuid::new_v4())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| row.code))
    }

    /// Exchanges the code atomically even if two wallets redeem it concurrently.
    pub(crate) async fn redeem_offer(&self, code: Uuid) -> Result<Option<(Uuid, i32)>, Error> {
        let row = sqlx::query_file!("queries/redeem_offer.sql", code, Uuid::new_v4())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| (row.token, row.expires_in)))
    }

    pub(crate) async fn offered_credential(&self, token: Uuid) -> Result<Option<String>, Error> {
        let row = sqlx::query_file!("queries/offered_credential.sql", token)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| row.jwt))
    }

    /// Replaces the claim link and invalidates any outstanding offer or access token.
    pub(crate) async fn replace_claim(&self, id: Uuid, previous: Uuid) -> Result<(), Error> {
        sqlx::query_file!("queries/replace_claim.sql", id, previous, Uuid::new_v4())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[sqlx::test]
    #[ignore = "requires an isolated PostgreSQL server configured through DATABASE_URL"]
    async fn issuance_retries_preserve_the_snapshot_and_download_window(
        pool: PgPool,
    ) -> anyhow::Result<()> {
        let store = Store { pool };
        let template_id = Uuid::new_v4();
        store
            .insert_template(template_id, "Membership", None)
            .await?;
        let mut credential = Credential {
            id: Uuid::new_v4(),
            template_id,
            title: "Membership".into(),
            issuer_did: "did:example:issuer".into(),
            subject_did: "did:example:holder".into(),
            issued_at: datetime!(2026-01-01 0:00 UTC),
            expires_at: None,
            jwt: "original.jwt".into(),
            hash: vec![1; 32],
            committed_at: None,
            download_token: Uuid::new_v4(),
            download_expires_at: None,
        };
        let token = credential.download_token;
        store.insert_pending(&credential).await?;
        assert!(store.download(token).await?.is_none());

        credential.jwt = "different.jwt".into();
        credential.hash = vec![2; 32];
        credential.download_token = Uuid::new_v4();
        store.insert_pending(&credential).await?;
        store.mark_committed(credential.id).await?;

        let saved = store.find_credential(credential.id).await?.unwrap();
        assert_eq!(saved.hash, vec![1; 32]);
        assert_eq!(
            store.download(token).await?.as_deref(),
            Some("original.jwt")
        );
        assert!(store.download(credential.download_token).await?.is_none());

        sqlx::query(
            "UPDATE issued_credentials
             SET committed_at = now() - interval '1 hour',
                 download_expires_at = now() - interval '45 minutes'
             WHERE id = $1",
        )
        .bind(credential.id)
        .execute(&store.pool)
        .await?;
        let expired = store.find_credential(credential.id).await?.unwrap();
        store.mark_committed(credential.id).await?;

        assert!(store.download(token).await?.is_none());
        let retried = store.find_credential(credential.id).await?.unwrap();
        assert_eq!(retried.committed_at, expired.committed_at);
        assert_eq!(retried.download_expires_at, expired.download_expires_at);

        store.replace_claim(credential.id, token).await?;
        let fresh = store.find_credential(credential.id).await?.unwrap();
        assert_ne!(fresh.download_token, token);
        assert_eq!(fresh.committed_at, expired.committed_at);
        assert_eq!(fresh.jwt, "original.jwt");
        assert_eq!(fresh.hash, vec![1; 32]);

        let code = store.offer_code(fresh.download_token).await?.unwrap();
        let (access, _) = store.redeem_offer(code).await?.unwrap();
        assert!(store.redeem_offer(code).await?.is_none());
        assert_eq!(
            store.offered_credential(access).await?.as_deref(),
            Some("original.jwt")
        );
        assert_eq!(
            store.offered_credential(access).await?.as_deref(),
            Some("original.jwt")
        );

        store
            .replace_claim(credential.id, fresh.download_token)
            .await?;
        let replacement = store.find_credential(credential.id).await?.unwrap();
        assert!(store.download(fresh.download_token).await?.is_none());
        assert!(store.offered_credential(access).await?.is_none());
        assert!(
            store
                .offer_code(replacement.download_token)
                .await?
                .is_some()
        );
        store
            .replace_claim(credential.id, fresh.download_token)
            .await?;
        assert_eq!(
            store
                .find_credential(credential.id)
                .await?
                .unwrap()
                .download_token,
            replacement.download_token
        );

        Ok(())
    }
}
