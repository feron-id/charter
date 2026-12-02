use std::{fs, path::Path, time::Duration};

use anchor_client::{
    ClientError, EventRequest, InceptionRequest, QueryResult, RpcClient, TrustedChain,
    VerificationPolicy,
};
use anchor_identity::{EventAuthorization, IdentityId, IdentityState, KeySignature, PublicKey};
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
            request.event().previous() == state.latest_event()
                && Some(request.event().sequence()) == state.sequence().checked_next(),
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
