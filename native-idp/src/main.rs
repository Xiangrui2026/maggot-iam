use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::{RngCore, rngs::OsRng};
use rsa::{
    RsaPrivateKey, pkcs1::EncodeRsaPrivateKey, pkcs8::DecodePrivateKey, traits::PublicKeyParts,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{collections::HashMap, sync::Arc};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;
mod account;
mod browser;
mod credentials;
mod directory;
mod import;
mod logout;
#[cfg(test)]
mod tests;
mod tokens;

const REALM: &str = "/identity/realms/maggot-iam";
type App = Arc<Provider>;
struct Provider {
    db: PgPool,
    issuer: String,
    clients: HashMap<String, Client>,
    sign: EncodingKey,
    verify: DecodingKey,
    kid: String,
    jwks: Value,
    workers: Arc<tokio::sync::Semaphore>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    secret_hash: Option<String>,
    backchannel: Option<String>,
    #[serde(default)]
    redirects: Vec<String>,
    #[serde(default)]
    logout: Vec<String>,
    #[serde(default)]
    browser_scopes: Vec<String>,
    service_sub: Option<String>,
    #[serde(default)]
    service_scopes: Vec<String>,
    #[serde(default)]
    admin: bool,
}
#[derive(Debug)]
struct Error(&'static str);
type Result<T> = std::result::Result<T, Error>;
impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Error("server_error")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self.0 {
            "invalid_client" | "invalid_token" => StatusCode::UNAUTHORIZED,
            "server_error" => StatusCode::INTERNAL_SERVER_ERROR,
            "slow_down" => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::BAD_REQUEST,
        };
        (status, Json(json!({"error":self.0}))).into_response()
    }
}
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn random() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    B64.encode(b)
}
fn hash(s: &str) -> String {
    B64.encode(Sha256::digest(s.as_bytes()))
}
fn equal(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn check(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error("invalid_request"))
    }
}
fn provider(
    db: PgPool,
    issuer: String,
    clients: HashMap<String, Client>,
    key: RsaPrivateKey,
) -> anyhow::Result<App> {
    anyhow::ensure!(key.n().bits() >= 2048);
    for (id, c) in &clients {
        anyhow::ensure!(
            !id.is_empty()
                && (c.admin == (id == "maggot-admin"))
                && (c.service_sub.is_none() || (c.secret_hash.is_some() && !c.admin))
        );
        anyhow::ensure!(
            id != directory::AUD && id != "maggot-authz-api" && id != "maggot-admin-api"
        );
        if matches!(id.as_str(), directory::READ | directory::WRITE) {
            anyhow::ensure!(c.redirects.is_empty() && c.service_sub.is_some());
        }
        anyhow::ensure!(
            c.secret_hash
                .as_ref()
                .is_none_or(|h| B64.decode(h).is_ok_and(|v| v.len() == 32) && h != &hash(""))
        );
        anyhow::ensure!(c.service_scopes.iter().all(|s| matches!(
            s.as_str(),
            "authz.check" | "authz.avatar.read" | "authz.scopes.write"
        )));
        anyhow::ensure!(
            c.browser_scopes
                .iter()
                .all(|s| matches!(s.as_str(), "profile" | "email" | "acr"))
        );
        for uri in c.redirects.iter().chain(&c.logout).chain(&c.backchannel) {
            let url = Url::parse(uri)?;
            anyhow::ensure!(
                (url.scheme() == "https"
                    || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1")))
                    && url.fragment().is_none()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && !uri.contains('*')
            );
        }
    }
    let n = B64.encode(key.n().to_bytes_be());
    let e = B64.encode(key.e().to_bytes_be());
    let kid = hash(&n);
    let jwks = json!({"keys":[{"kty":"RSA","use":"sig","kid":kid,"alg":"RS256","n":n,"e":e}]});
    Ok(Arc::new(Provider {
        db,
        issuer,
        clients,
        sign: EncodingKey::from_rsa_der(key.to_pkcs1_der()?.as_bytes()),
        verify: DecodingKey::from_rsa_components(&n, &e)?,
        kid,
        jwks,
        workers: Arc::new(tokio::sync::Semaphore::new(1)),
    }))
}
fn routes(p: App) -> Router {
    let protocol = Router::new()
        .route("/auth", get(browser::auth).post(browser::login))
        .route("/token", post(tokens::token))
        .route(
            "/certs",
            get(|State(p): State<App>| async move { Json(p.jwks.clone()) }),
        )
        .route("/userinfo", get(tokens::info).post(tokens::info))
        .route("/logout", get(browser::logout).post(browser::end));
    let realm = Router::new()
        .merge(account::routes())
        .route("/.well-known/openid-configuration", get(discovery))
        .nest("/protocol/openid-connect", protocol);
    Router::new()
        .merge(directory::routes())
        .nest(REALM, realm)
        .layer(DefaultBodyLimit::max(16384))
        .layer(axum::middleware::map_response(secure_headers))
        .with_state(p)
}
async fn secure_headers(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert("referrer-policy", "same-origin".parse().unwrap());
    h.insert(
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
            .parse()
            .unwrap(),
    );
    r
}
async fn discovery(State(p): State<App>) -> Json<Value> {
    let b = format!("{}/protocol/openid-connect", p.issuer);
    Json(json!({
        "issuer":p.issuer,
        "authorization_endpoint":format!("{b}/auth"),
        "token_endpoint":format!("{b}/token"),
        "jwks_uri":format!("{b}/certs"),
        "userinfo_endpoint":format!("{b}/userinfo"),
        "end_session_endpoint":format!("{b}/logout"),
        "backchannel_logout_supported":true,
        "backchannel_logout_session_supported":true,
        "response_types_supported":["code"],
        "grant_types_supported":["authorization_code","refresh_token","client_credentials"],
        "subject_types_supported":["public"],
        "id_token_signing_alg_values_supported":["RS256"],
        "token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],
        "code_challenge_methods_supported":["S256"],
        "scopes_supported":["openid","profile","email","acr","authz.check","authz.scopes.write","authz.avatar.read","iam.admin"],
        "acr_values_supported":["1","2"]
    }))
}
#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    // A separate, loopback-only rehearsal. Never inherit the production DATABASE_URL.
    let dsn = std::env::var("NATIVE_TEST_DATABASE_URL")?;
    let url = Url::parse(&dsn)?;
    anyhow::ensure!(
        url.scheme() == "postgres"
            && url.host_str() == Some("127.0.0.1")
            && url.path() == "/native_rehearsal"
            && url.query().is_none()
    );
    let key = RsaPrivateKey::read_pkcs8_pem_file(std::env::var("NATIVE_TEST_KEY")?)?;
    let clients = serde_json::from_slice(&std::fs::read(std::env::var("NATIVE_TEST_CLIENTS")?)?)?;
    let db = PgPoolOptions::new()
        .max_connections(4)
        .connect(&dsn)
        .await?;
    sqlx::migrate!().run(&db).await?;
    if std::env::args().nth(1).as_deref() == Some("import-fixtures") {
        let bytes = std::fs::read(std::env::var("NATIVE_FIXTURES")?)?;
        println!(
            "Imported {} fixture accounts",
            import::load(&db, &bytes).await?
        );
        return Ok(());
    }
    let p = provider(
        db.clone(),
        format!("http://127.0.0.1:9191{REALM}"),
        clients,
        key,
    )?;
    tokio::spawn(logout::run(p.clone()));
    tokio::spawn(async move {
        loop {
            for table in [
                "native_flows",
                "native_grants",
                "native_sessions",
                "native_limits",
            ] {
                if sqlx::query(&format!("DELETE FROM {table} WHERE deadline <= $1"))
                    .bind(now())
                    .execute(&db)
                    .await
                    .is_err()
                {
                    eprintln!("expiry maintenance failed")
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
    axum::serve(
        tokio::net::TcpListener::bind("127.0.0.1:9191").await?,
        routes(p),
    )
    .await?;
    Ok(())
}
