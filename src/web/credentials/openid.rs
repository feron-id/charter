use std::{borrow::Cow, sync::Arc};

use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use oid4vci::{
    CredentialOffer, Oid4vciCredential, StandardProfile,
    authorization::server::{Oid4VciAuthorizationServerParams, Oid4vciAuthorizationServerMetadata},
    client::Oid4vciTokenParams,
    credential::CredentialOrConfigurationId,
    endpoints::{
        credential::{CredentialResponse, ImmediateCredentialResponse},
        notification::NotificationRequest,
    },
    iref::{UriBuf, uri::Path as UriPath},
    offer::{CredentialOfferParameters, PreAuthorizedCodeGrant},
    open_auth2::{
        AccessTokenBuf, Stateful,
        endpoints::token::TokenResponse,
        grant::pre_authorized_code::PreAuthorizedCodeTokenRequest,
        server::{
            OAuth2Router, OAuth2Server, OAuth2ServerError,
            metadata::{GrantType, TokenEndpointAuthMethod},
        },
    },
    profile::{
        ProfileCredentialIssuerMetadata, ProfileCredentialRequest, ProfileCredentialResponse,
    },
    server::{CredentialErrorCode, Oid4vciRouter, Oid4vciServer, Oid4vciServerError},
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{App, Rejection, claim, database_error, not_found};

const CONFIGURATION: &str = "charter_attestation";

pub(super) fn routes(app: &App) -> Router<App> {
    // Config already requires HTTPS except for loopback development.
    Router::new()
        .oid4vci_routes()
        .oauth2_routes()
        .with_state(Arc::new(Server(app.clone())))
        .route("/claim/{token}/offer", get(offer))
        .layer(middleware::map_response(protocol_headers))
}

async fn protocol_headers(response: Response) -> Response {
    let mut response = claim::claim_headers(response).await;
    response.headers_mut().insert(
        header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );

    response
}

pub(super) fn offer_uri(origin: &str, token: Uuid) -> String {
    CredentialOffer::Reference(endpoint(origin, &format!("/claim/{token}/offer")))
        .to_uri()
        .into_string()
}

async fn offer(
    State(app): State<App>,
    Path(token): Path<Uuid>,
) -> Result<CredentialOfferParameters, Rejection> {
    claim::claimable_jwt(&app, token).await?;
    let code = app
        .store
        .offer_code(token)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;

    Ok(CredentialOfferParameters::new(
        endpoint(&app.origin, ""),
        vec![CONFIGURATION.into()],
        PreAuthorizedCodeGrant::new(code.to_string()),
    ))
}

struct Server(App);

impl Oid4vciServer for Server {
    type Profile = StandardProfile;

    async fn metadata(
        &self,
        path: Option<&UriPath>,
    ) -> Result<Cow<'_, ProfileCredentialIssuerMetadata<Self::Profile>>, Oid4vciServerError> {
        if path.is_some() {
            return Err(Oid4vciServerError::NotFound);
        }

        let origin = &self.0.origin;
        let metadata = serde_json::from_value(json!({
            "credential_issuer": origin,
            "credential_endpoint": endpoint(origin, "/credential"),
            "credential_configurations_supported": {
                (CONFIGURATION): {
                    "format": "jwt_vc_json-ld",
                    "credential_signing_alg_values_supported": ["EdDSA"],
                    "credential_definition": {
                        "@context": ["https://www.w3.org/ns/credentials/v2"],
                        "type": ["VerifiableCredential"]
                    }
                }
            }
        }))
        .map_err(Oid4vciServerError::other)?;
        Ok(Cow::Owned(metadata))
    }

    async fn nonce(&self) -> Result<String, Oid4vciServerError> {
        Err(Oid4vciServerError::NotFound)
    }

    async fn deferred_credential(
        &self,
        _: HeaderMap,
        _: AccessTokenBuf,
        _: String,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, Oid4vciServerError> {
        Err(Oid4vciServerError::NotFound)
    }

    async fn notification(
        &self,
        _: HeaderMap,
        _: AccessTokenBuf,
        _: NotificationRequest,
    ) -> Result<(), Oid4vciServerError> {
        Err(Oid4vciServerError::NotFound)
    }

    async fn credential(
        &self,
        headers: HeaderMap,
        access_token: AccessTokenBuf,
        request: ProfileCredentialRequest<Self::Profile>,
    ) -> Result<ProfileCredentialResponse<Self::Profile>, Oid4vciServerError> {
        let invalid_token = || Oid4vciServerError::Unauthorized("invalid access token".into());
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"));
        if !bearer {
            return Err(invalid_token());
        }

        let token = access_token.as_str().parse().map_err(|_| invalid_token())?;
        let jwt = self
            .0
            .store
            .offered_credential(token)
            .await
            .map_err(|error| {
                database_error(error);
                Oid4vciServerError::other("credential database unavailable")
            })?
            .ok_or_else(invalid_token)?;

        match request.credential {
            CredentialOrConfigurationId::Configuration(id) if id == CONFIGURATION => {}
            CredentialOrConfigurationId::Configuration(_) => {
                return Err(Oid4vciServerError::CredentialRequest(
                    CredentialErrorCode::UnknownCredentialConfiguration,
                    None,
                ));
            }
            CredentialOrConfigurationId::Credential(_) => {
                return Err(Oid4vciServerError::CredentialRequest(
                    CredentialErrorCode::UnknownCredentialIdentifier,
                    None,
                ));
            }
        }

        if request.proofs.is_some() {
            return Err(Oid4vciServerError::CredentialRequest(
                CredentialErrorCode::InvalidProof,
                None,
            ));
        }
        if request.credential_response_encryption.is_some() {
            return Err(Oid4vciServerError::CredentialRequest(
                CredentialErrorCode::InvalidEncryptionParameters,
                None,
            ));
        }

        claim::check_delivery(&self.0, &jwt)
            .await
            .map_err(|error| match error {
                Rejection::Status(StatusCode::NOT_FOUND) => Oid4vciServerError::CredentialRequest(
                    CredentialErrorCode::CredentialRequestDenied,
                    None,
                ),
                _ => Oid4vciServerError::other("credential status unavailable"),
            })?;

        Ok(CredentialResponse::Immediate(
            ImmediateCredentialResponse::new(vec![Oid4vciCredential::new(Value::String(jwt))]),
        ))
    }
}

impl OAuth2Server for Server {
    type Metadata = Oid4VciAuthorizationServerParams;
    type AuthorizationRequest = Value;
    type TokenRequest = PreAuthorizedCodeTokenRequest;
    type TokenResponse = TokenResponse<String, Oid4vciTokenParams>;

    async fn metadata(
        &self,
        path: Option<&UriPath>,
    ) -> Result<Cow<'_, Oid4vciAuthorizationServerMetadata>, OAuth2ServerError> {
        if path.is_some() {
            return Err(OAuth2ServerError::NotFound);
        }

        let origin = &self.0.origin;
        let mut metadata = Oid4vciAuthorizationServerMetadata::new(endpoint(origin, ""))
            .with_token_endpoint(endpoint(origin, "/token"));
        metadata.grant_types_supported = vec![GrantType::PreAuthorizedCode];
        metadata.token_endpoint_auth_methods_supported = vec![TokenEndpointAuthMethod::None];
        metadata
            .extra
            .pre_authorized_grant_anonymous_access_supported = true;
        Ok(Cow::Owned(metadata))
    }

    async fn authorize(&self, _: Stateful<Value>) -> impl IntoResponse {
        OAuth2ServerError::UnsupportedResponseType
    }

    async fn token(
        &self,
        _: HeaderMap,
        request: Self::TokenRequest,
    ) -> Result<Self::TokenResponse, OAuth2ServerError> {
        if request.tx_code.is_some() {
            return Err(OAuth2ServerError::InvalidRequest);
        }

        let code = request
            .pre_authorized_code
            .parse()
            .map_err(|_| OAuth2ServerError::InvalidGrant)?;
        let (token, expires_in) = self
            .0
            .store
            .redeem_offer(code)
            .await
            .map_err(|error| {
                database_error(error);
                OAuth2ServerError::TemporarilyUnavailable
            })?
            .ok_or(OAuth2ServerError::InvalidGrant)?;

        let access_token =
            AccessTokenBuf::new(token.to_string()).expect("a UUID is a valid access token");
        let mut response = TokenResponse::new(
            access_token,
            "Bearer".into(),
            Oid4vciTokenParams {
                authorization_details: vec![],
            },
        );
        response.expires_in = Some(expires_in as u64);
        Ok(response)
    }
}

fn endpoint(origin: &str, path: &str) -> UriBuf {
    UriBuf::new(format!("{origin}{path}").into_bytes()).expect("configured origin and URI path")
}
