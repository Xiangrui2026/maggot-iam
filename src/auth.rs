use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result as AnyResult, ensure};
use axum::http::{HeaderMap, header::AUTHORIZATION};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::{Client, Url, redirect};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

use crate::{http::ApiError, model::Identity};

mod browser;
pub use browser::BrowserEndpoints;

const FRESH_FOR: Duration = Duration::from_secs(300);
const STALE_LIMIT: Duration = Duration::from_secs(900);
const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct OidcVerifier {
    issuer: String,
    discovery_url: Url,
    allow_loopback: bool,
    client: Client,
    cache: Arc<RwLock<KeyCache>>,
    refresh_gate: Arc<Mutex<()>>,
}

#[derive(Default)]
struct KeyCache {
    jwks_url: Option<Url>,
    keys: HashMap<String, DecodingKey>,
    loaded: Option<Instant>,
    last_attempt: Option<Instant>,
    refresh_failed: bool,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    end_session_endpoint: Option<String>,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    typ: Option<String>,
    azp: Option<String>,
    client_id: Option<String>,
    acr: Option<String>,
    #[serde(default)]
    scope: String,
}

pub struct Actor {
    pub identity: Identity,
    pub client_id: String,
    pub acr: Option<String>,
    scope: String,
}

impl Actor {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope
            .split_ascii_whitespace()
            .any(|item| item == scope)
    }
}

impl OidcVerifier {
    pub fn new(issuer: String, allow_loopback: bool) -> AnyResult<Self> {
        let parsed = endpoint(&issuer, allow_loopback)?;
        ensure!(parsed.query().is_none(), "issuer cannot contain a query");
        let discovery_url = endpoint(
            &format!(
                "{}/.well-known/openid-configuration",
                issuer.trim_end_matches('/')
            ),
            allow_loopback,
        )?;
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()?;
        Ok(Self {
            issuer,
            discovery_url,
            allow_loopback,
            client,
            cache: Arc::new(RwLock::new(KeyCache::default())),
            refresh_gate: Arc::new(Mutex::new(())),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        audience: &str,
    ) -> Result<Actor, ApiError> {
        let token = bearer_token(headers)?;
        let header = decode_header(token).map_err(|_| ApiError::Unauthorized)?;
        if header.alg != Algorithm::RS256 {
            return Err(ApiError::Unauthorized);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty() && kid.len() <= 255)
            .ok_or(ApiError::Unauthorized)?;
        let is_rfc9068 = matches!(header.typ.as_deref(), Some("at+jwt" | "application/at+jwt"));
        if !is_rfc9068 && header.typ.as_deref() != Some("JWT") {
            return Err(ApiError::Unauthorized);
        }

        let key = self.key(kid).await?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = 5;
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| ApiError::Unauthorized)?
            .claims;
        let client_id = if is_rfc9068 {
            claims.client_id
        } else if claims.typ.as_deref() == Some("Bearer") {
            claims.azp
        } else {
            return Err(ApiError::Unauthorized);
        };
        let client_id = client_id
            .filter(|id| crate::model::text(id, 255).is_ok())
            .ok_or(ApiError::Unauthorized)?;
        let identity = Identity {
            issuer: claims.iss,
            subject: claims.sub,
        };
        identity.validate().map_err(|_| ApiError::Unauthorized)?;
        Ok(Actor {
            identity,
            client_id,
            acr: claims.acr,
            scope: claims.scope,
        })
    }

    pub async fn ready(&self) -> Result<(), ApiError> {
        let fresh = self
            .cache
            .read()
            .await
            .loaded
            .is_some_and(|loaded| loaded.elapsed() < FRESH_FOR);
        if !fresh {
            self.refresh().await;
        }
        self.cache
            .read()
            .await
            .loaded
            .filter(|loaded| loaded.elapsed() < STALE_LIMIT)
            .map(|_| ())
            .ok_or(ApiError::Unavailable)
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey, ApiError> {
        {
            let cache = self.cache.read().await;
            if cache
                .loaded
                .is_some_and(|loaded| loaded.elapsed() < FRESH_FOR)
            {
                if let Some(key) = cache.keys.get(kid) {
                    return Ok(key.clone());
                }
            }
        }
        self.refresh().await;
        let cache = self.cache.read().await;
        if cache
            .loaded
            .is_none_or(|loaded| loaded.elapsed() >= STALE_LIMIT)
        {
            return Err(ApiError::Unavailable);
        }
        cache.keys.get(kid).cloned().ok_or_else(|| {
            if cache.refresh_failed {
                ApiError::Unavailable
            } else {
                ApiError::Unauthorized
            }
        })
    }

    async fn refresh(&self) {
        let _refresh = self.refresh_gate.lock().await;
        let jwks_url = {
            let mut cache = self.cache.write().await;
            if cache
                .last_attempt
                .is_some_and(|attempt| attempt.elapsed() < REFRESH_INTERVAL)
            {
                return;
            }
            cache.last_attempt = Some(Instant::now());
            cache.jwks_url.clone()
        };
        let refreshed = self.fetch_keys(jwks_url).await;
        let mut cache = self.cache.write().await;
        match refreshed {
            Ok((url, keys)) => {
                cache.keys = keys;
                cache.jwks_url = Some(url);
                cache.loaded = Some(Instant::now());
                cache.refresh_failed = false;
            }
            Err(error) => {
                tracing::warn!(%error, "OIDC signing keys could not be refreshed");
                cache.jwks_url = None;
                cache.refresh_failed = true;
            }
        }
    }

    async fn fetch_keys(
        &self,
        cached_url: Option<Url>,
    ) -> AnyResult<(Url, HashMap<String, DecodingKey>)> {
        let url = match cached_url {
            Some(url) => url,
            None => {
                let metadata = self.metadata().await?;
                endpoint(&metadata.jwks_uri, self.allow_loopback)?
            }
        };
        let key_set: KeySet = self
            .client
            .get(url.clone())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut keys = HashMap::new();
        for key in key_set.keys {
            if key.kty != "RSA"
                || key.alg.as_deref().is_some_and(|alg| alg != "RS256")
                || key.usage.as_deref().is_some_and(|usage| usage != "sig")
                || key
                    .key_ops
                    .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
            {
                continue;
            }
            let (Some(kid), Some(n), Some(e)) = (key.kid, key.n, key.e) else {
                continue;
            };
            let key =
                DecodingKey::from_rsa_components(&n, &e).context("invalid RSA signing key")?;
            ensure!(keys.insert(kid, key).is_none(), "duplicate signing key id");
        }
        ensure!(!keys.is_empty(), "OIDC issuer has no RS256 signing keys");
        Ok((url, keys))
    }

    async fn metadata(&self) -> AnyResult<Discovery> {
        let metadata: Discovery = self
            .client
            .get(self.discovery_url.clone())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(
            metadata.issuer == self.issuer,
            "OIDC discovery issuer mismatch"
        );
        Ok(metadata)
    }
}

pub fn endpoint(raw: &str, allow_loopback: bool) -> AnyResult<Url> {
    let url = Url::parse(raw)?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => domain == "localhost",
        None => false,
    };
    ensure!(
        url.scheme() == "https" || (allow_loopback && url.scheme() == "http" && loopback),
        "OIDC endpoints require HTTPS"
    );
    ensure!(
        url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid OIDC endpoint"
    );
    Ok(url)
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::Unauthorized)?;
    if values.next().is_some() {
        return Err(ApiError::Unauthorized);
    }
    let (scheme, token) = value.split_once(' ').ok_or(ApiError::Unauthorized)?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.len() > 16_384
        || !token
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-' | b'_'))
    {
        return Err(ApiError::Unauthorized);
    }
    Ok(token)
}
