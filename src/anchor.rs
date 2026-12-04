use std::{fs, path::Path, time::Duration};

use anchor_client::{
    ClientError, CredentialStatusResult, CredentialVerificationResult, EventRequest, HistoryResult,
    InceptionRequest, QueryResult, RpcClient, TrustedChain, VerificationPolicy,
};
use anchor_identity::{
    CredentialHash, EventAuthorization, IdentityAction, IdentityId, IdentityState, KeySignature,
    PublicKey, apply_inception, apply_ordinary_event,
};
use anyhow::{Context, ensure};
use url::Url;

pub(crate) const DEFAULT_RPC_URL: &str = "http://127.0.0.1:26657";

pub(crate) struct Connection {
    client: RpcClient,
    trusted: TrustedChain,
    policy: VerificationPolicy,
}

impl Connection {
    /// Loads a trusted genesis and prepares a client for its Anchor network.
    pub(crate) fn new(node: &str, genesis: &Path) -> anyhow::Result<Self> {
        let node = Url::parse(node).context("invalid Anchor RPC URL")?;

        ensure!(
            matches!(node.scheme(), "http" | "https")
                && node.query().is_none()
                && node.fragment().is_none(),
            "Anchor RPC URL must use HTTP or HTTPS and omit the query and fragment"
        );

        let json = fs::read_to_string(genesis)
            .with_context(|| format!("reading trusted genesis {}", genesis.display()))?;
        let trusted =
            TrustedChain::from_genesis_json(&json).context("parsing trusted Anchor genesis")?;

        Ok(Self {
            client: RpcClient::new(node.as_str().trim_end_matches('/')),
            trusted,
            policy: VerificationPolicy {
                max_header_age: Duration::from_secs(300),
                max_clock_drift: Duration::from_secs(10),
            },
        })
    }

    /// Verifies the identity's state or absence against the configured chain.
    pub(crate) async fn query(&self, id: IdentityId) -> Result<QueryResult, ClientError> {
        anchor_client::query(&self.client, &self.trusted, &self.policy, id).await
    }

    /// Replays the issuer's signed history against its verified Anchor state.
    pub(crate) async fn history(&self, id: IdentityId) -> Result<HistoryResult, ClientError> {
        anchor_client::history(&self.client, &self.trusted, &self.policy, id).await
    }

    pub(crate) async fn credential_status(
        &self,
        id: IdentityId,
        hash: CredentialHash,
    ) -> Result<CredentialStatusResult, ClientError> {
        anchor_client::query_credential_status(&self.client, &self.trusted, &self.policy, id, hash)
            .await
    }

    pub(crate) async fn credential_verification(
        &self,
        id: IdentityId,
        hash: CredentialHash,
    ) -> Result<CredentialVerificationResult, ClientError> {
        anchor_client::query_credential_verification(
            &self.client,
            &self.trusted,
            &self.policy,
            id,
            hash,
        )
        .await
    }

    /// Prepares a hash commitment using the node's current identity head.
    pub(crate) async fn prepare_credential_commitment(
        &self,
        id: IdentityId,
        hash: CredentialHash,
    ) -> Result<EventRequest, ClientError> {
        anchor_client::prepare_commit_credential(&self.client, id, hash).await
    }

    /// Prepares a hash revocation using the node's current identity head.
    pub(crate) async fn prepare_credential_revocation(
        &self,
        id: IdentityId,
        hash: CredentialHash,
    ) -> Result<EventRequest, ClientError> {
        anchor_client::prepare_revoke_credential(&self.client, id, hash).await
    }

    /// Prepares an assertion-key authorization that extends the caller's verified state.
    pub(crate) async fn prepare_assertion_authorization(
        &self,
        state: &IdentityState,
        assertion: PublicKey,
    ) -> anyhow::Result<EventRequest> {
        let request =
            anchor_client::prepare_authorize_assertion_key(&self.client, *state.id(), assertion)
                .await?;

        ensure!(
            extends_verified_head(&request, state),
            "Anchor identity advanced since verification"
        );

        Ok(request)
    }

    /// Submits a signed ordinary event and returns the RPC-reported commit height.
    pub(crate) async fn finish_event(
        &self,
        request: EventRequest,
        authorization: EventAuthorization,
    ) -> Result<u64, ClientError> {
        anchor_client::finish_event(
            &self.client,
            &self.trusted,
            &self.policy,
            request,
            authorization,
        )
        .await
    }

    /// Submits a signed inception. Read the identity back with `query` for a state proof.
    pub(crate) async fn finish_inception(
        &self,
        request: InceptionRequest,
        signatures: Vec<KeySignature>,
    ) -> Result<(IdentityId, u64), ClientError> {
        anchor_client::finish_inception(
            &self.client,
            &self.trusted,
            &self.policy,
            request,
            signatures,
        )
        .await
    }
}

/// Checks that an event extends the exact state proven by Anchor.
pub(crate) fn extends_verified_head(request: &EventRequest, state: &IdentityState) -> bool {
    request.event().identity() == state.id()
        && request.event().previous() == state.latest_event()
        && Some(request.event().sequence()) == state.sequence().checked_next()
}

/// Replays the verified prefix ending immediately before the first matching commitment.
pub(crate) fn state_before_commitment(
    history: &HistoryResult,
    hash: &CredentialHash,
) -> anyhow::Result<IdentityState> {
    let index = commitment_index(history, hash).context("credential is not committed on Anchor")?;
    let (inception, events) = history.events[..index]
        .split_first()
        .context("missing issuer inception before credential commitment")?;
    let mut state = apply_inception(inception)?;
    for event in events {
        state = apply_ordinary_event(&state, event)?;
    }
    Ok(state)
}

/// A revocation is permanent for the exact hash, even if it is committed again.
pub(crate) fn has_revocation(history: &HistoryResult, hash: &CredentialHash) -> bool {
    history.events.iter().filter_map(|event| event.as_ordinary()).any(|event| {
        matches!(event.event().action(), IdentityAction::RevokeCredential(revocation) if revocation.credential() == hash)
    })
}

fn commitment_index(history: &HistoryResult, hash: &CredentialHash) -> Option<usize> {
    history.events.iter().position(|event| {
        event.as_ordinary().is_some_and(|event| {
            matches!(event.event().action(), IdentityAction::CommitCredential(commitment) if commitment.credential() == hash)
        })
    })
}
