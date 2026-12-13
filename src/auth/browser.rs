use anyhow::{Context, Result as AnyResult};
use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{OidcVerifier, endpoint};
use crate::{http::ApiError, model::Identity};

pub struct BrowserEndpoints {
    pub authorize: Url,
    pub token: Url,
    pub logout: Option<Url>,
}

pub struct BrowserIdentity {
    pub identity: Identity,
    pub name: Option<String>,
    pub acr: Option<String>,
    pub sid: Option<String>,
    pub issued_at: i64,
    pub session_expires_at: Option<i64>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
struct IdClaims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    nonce: String,
    iat: i64,
    acr: Option<String>,
    sid: Option<String>,
    iam_session_expires_at: Option<i64>,
    preferred_username: Option<String>,
    name: Option<String>,
    typ: Option<String>,
}

#[derive(Deserialize)]
pub struct LogoutClaims {
    pub iss: String,
    pub sub: Option<String>,
    pub sid: Option<String>,
    pub jti: String,
    pub iat: i64,
    events: Map<String, Value>,
    #[serde(flatten)]
    other_claims: Map<String, Value>,
}

impl OidcVerifier {
    pub async fn browser_endpoints(&self) -> Result<BrowserEndpoints, ApiError> {
        let endpoints: AnyResult<_> = async {
            let metadata = self.metadata().await?;
            let parse = |raw: &str| endpoint(raw, self.allow_loopback);
            Ok(BrowserEndpoints {
                authorize: parse(
                    &metadata
                        .authorization_endpoint
                        .context("OIDC authorization endpoint is missing")?,
                )?,
                token: parse(
                    &metadata
                        .token_endpoint
                        .context("OIDC token endpoint is missing")?,
                )?,
                logout: metadata
                    .end_session_endpoint
                    .as_deref()
                    .map(parse)
                    .transpose()?,
            })
        }
        .await;
        endpoints.map_err(|error| {
            tracing::warn!(%error, "could not load browser OIDC endpoints");
            ApiError::Unavailable
        })
    }

    pub async fn exchange_code(
        &self,
        endpoint: Url,
        fields: &[(&str, &str)],
    ) -> Result<String, ApiError> {
        let result = self
            .client
            .post(endpoint)
            .form(fields)
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(%error, "could not reach OIDC token endpoint");
                ApiError::Unavailable
            })?;
        if !result.status().is_success() {
            return Err(if result.status().is_server_error() {
                ApiError::Unavailable
            } else {
                ApiError::Unauthorized
            });
        }
        let tokens: TokenResponse = result.json().await.map_err(|_| ApiError::Unauthorized)?;
        Ok(tokens.id_token)
    }

    pub async fn verify_login(
        &self,
        token: &str,
        client: &str,
        nonce: &str,
    ) -> Result<BrowserIdentity, ApiError> {
        let header = decode_header(token).map_err(|_| ApiError::Unauthorized)?;
        if header.typ.as_deref().is_some_and(|typ| typ != "JWT") {
            return Err(ApiError::Unauthorized);
        }
        let key = self.browser_key(token, header).await?;
        let validation = self.browser_validation(client, &["iss", "aud", "sub", "exp"]);
        let claims = decode::<IdClaims>(token, &key, &validation)
            .map_err(|_| ApiError::Unauthorized)?
            .claims;
        let audience_is_single = match &claims.aud {
            Audience::Single(audience) => audience == client,
            Audience::Multiple(audiences) => audiences.len() == 1 && audiences[0] == client,
        };
        if claims.nonce != nonce
            || !recent(claims.iat)
            || claims.typ.as_deref().is_some_and(|typ| typ != "ID")
            || claims.azp.as_deref().is_some_and(|azp| azp != client)
            || (!audience_is_single && claims.azp.is_none())
        {
            return Err(ApiError::Unauthorized);
        }
        let identity = Identity {
            issuer: claims.iss,
            subject: claims.sub,
        };
        identity.validate().map_err(|_| ApiError::Unauthorized)?;
        let name = claims
            .preferred_username
            .or(claims.name)
            .filter(|name| crate::model::text(name, 255).is_ok());
        Ok(BrowserIdentity {
            identity,
            name,
            acr: claims.acr,
            sid: claims.sid,
            issued_at: claims.iat,
            session_expires_at: claims.iam_session_expires_at,
        })
    }

    pub async fn verify_logout(&self, token: &str, client: &str) -> Result<LogoutClaims, ApiError> {
        let header = decode_header(token).map_err(|_| ApiError::Unauthorized)?;
        if header
            .typ
            .as_deref()
            .is_some_and(|typ| !matches!(typ, "JWT" | "logout+jwt" | "application/logout+jwt"))
        {
            return Err(ApiError::Unauthorized);
        }
        let key = self.browser_key(token, header).await?;
        let validation = self.browser_validation(client, &["iss", "aud"]);
        let claims = decode::<LogoutClaims>(token, &key, &validation)
            .map_err(|_| ApiError::Unauthorized)?
            .claims;
        if !recent(claims.iat)
            || claims.other_claims.contains_key("nonce")
            || !claims
                .events
                .get("http://schemas.openid.net/event/backchannel-logout")
                .is_some_and(Value::is_object)
            || (claims.sub.is_none() && claims.sid.is_none())
        {
            return Err(ApiError::Unauthorized);
        }
        for part in [
            Some(claims.jti.as_str()),
            claims.sub.as_deref(),
            claims.sid.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            crate::model::text(part, 255).map_err(|_| ApiError::Unauthorized)?;
        }
        Ok(claims)
    }

    async fn browser_key(
        &self,
        token: &str,
        header: jsonwebtoken::Header,
    ) -> Result<jsonwebtoken::DecodingKey, ApiError> {
        if token.len() > 16_384 || header.alg != Algorithm::RS256 {
            return Err(ApiError::Unauthorized);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty() && kid.len() <= 255)
            .ok_or(ApiError::Unauthorized)?;
        self.key(kid).await
    }

    fn browser_validation(&self, client: &str, required: &[&str]) -> Validation {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer()]);
        validation.set_audience(&[client]);
        validation.set_required_spec_claims(required);
        validation.validate_nbf = true;
        validation.leeway = 5;
        validation
    }
}

fn recent(issued_at: i64) -> bool {
    let now = chrono::Utc::now().timestamp();
    (now - 300..=now + 5).contains(&issued_at)
}
