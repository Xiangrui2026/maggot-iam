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
    RsaPrivateKey,
    pkcs1::EncodeRsaPrivateKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    traits::PublicKeyParts,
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
mod ui;
mod vault;

const REALM: &str = "/identity/realms/maggot-iam";
type App = Arc<Provider>;
struct Provider {
    db: PgPool,
    issuer: String,
    clients: HashMap<String, Client>,
    vault: vault::Vault,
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
        vault: vault::Vault::new(&Sha256::digest(key.to_pkcs8_der()?.as_bytes()))
            .map_err(|_| anyhow::anyhow!("vault initialization failed"))?,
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
        .route("/account/", get(|| async { Redirect::to("/") }))
        .route("/account", get(|| async { Redirect::to("/") }))
        .merge(account::routes())
        .route("/.well-known/openid-configuration", get(discovery))
        .nest("/protocol/openid-connect", protocol);
    Router::new()
        .merge(directory::routes())
        .nest(REALM, realm)
        .route(
            "/health/ready",
            get(|State(p): State<App>| async move {
                match sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM native_users)")
                    .fetch_one(&p.db)
                    .await
                {
                    Ok(true) => StatusCode::OK,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                }
            }),
        )
        .layer(DefaultBodyLimit::max(16384))
        .layer(axum::middleware::map_response(secure_headers))
        .layer(axum::middleware::map_response({
            let secure = p.issuer.starts_with("https://");
            move |mut r: Response| async move {
                if secure {
                    for (k, v) in r.headers_mut().iter_mut() {
                        if k == header::SET_COOKIE {
                            *v = format!("{}; Secure", v.to_str().unwrap()).parse().unwrap();
                        }
                    }
                }
                r
            }
        }))
        .with_state(p)
}
async fn secure_headers(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert("referrer-policy", "same-origin".parse().unwrap());
    let script = STANDARD.encode(Sha256::digest(ui::SCRIPT.replace("\r\n", "\n").as_bytes()));
    h.insert("content-security-policy",format!("default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script}'; frame-ancestors 'none'; base-uri 'none'").parse().unwrap());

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
    if std::env::var("NATIVE_MODE").as_deref() == Ok("production") {
        return production().await;
    }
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
    let p = provider(
        db.clone(),
        format!("http://127.0.0.1:9191{REALM}"),
        clients,
        key,
    )?;
    if std::env::args().nth(1).as_deref() == Some("import-fixtures") {
        let bytes = std::fs::read(std::env::var("NATIVE_FIXTURES")?)?;
        println!(
            "Imported {} fixture accounts",
            import::load(&db, &p.vault, &bytes).await?
        );
        return Ok(());
    }
    serve(p, "127.0.0.1:9191").await
}
async fn serve(p: App, listen: &str) -> anyhow::Result<()> {
    let db = p.db.clone();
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
    axum::serve(tokio::net::TcpListener::bind(listen).await?, routes(p)).await?;
    Ok(())
}

async fn production() -> anyhow::Result<()> {
    use anyhow::ensure;
    let read = |name: &str| std::fs::read(format!("/run/identity/{name}"));
    let dsn = String::from_utf8(read("database")?)?;
    let url = Url::parse(dsn.trim())?;
    ensure!(
        url.scheme() == "postgres"
            && url.path() == "/native_identity"
            && url.username() == "native_identity"
            && url.host_str() == Some("postgres")
            && url.query().is_none()
    );
    let site = std::env::var("NATIVE_SITE")?;
    ensure!(
        site.bytes()
            .all(|v| v.is_ascii_alphanumeric() || b".-".contains(&v))
            && !site.is_empty()
    );
    let key = RsaPrivateKey::read_pkcs8_pem_file("/run/identity/signing.pem")?;
    let clients: HashMap<String, Client> = serde_json::from_slice(&read("clients.json")?)?;
    ensure!(clients.get("maggot-web").is_some_and(|c| {
        c.secret_hash.is_some()
            && c.redirects
                .contains(&format!("https://{site}/oidc/callback"))
    }));
    ensure!(
        clients
            .values()
            .flat_map(|c| c.redirects.iter().chain(&c.logout).chain(&c.backchannel))
            .all(|v| v.starts_with("https://"))
    );
    let db = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect(dsn.trim())
        .await?;
    let mut p = provider(db.clone(), format!("https://{site}{REALM}"), clients, key)?;
    let state = Arc::get_mut(&mut p).unwrap();
    let jwks: Value = serde_json::from_slice(&read("jwks.json")?)?;
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("invalid public keys"))?;
    ensure!(
        keys.iter()
            .all(|k| k.get("d").is_none() && k.get("k").is_none())
    );
    let public = &state.jwks["keys"][0];
    let matches: Vec<_> = keys
        .iter()
        .filter(|k| {
            k["n"] == public["n"]
                && k["e"] == public["e"]
                && k["alg"] == "RS256"
                && k["use"] == "sig"
        })
        .collect();
    ensure!(
        matches.len() == 1,
        "signing key does not match deployed JWKS"
    );
    state.kid = matches[0]["kid"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow::anyhow!("invalid kid"))?
        .to_string();
    state.jwks = jwks;
    state.vault =
        vault::Vault::new(&read("vault")?).map_err(|_| anyhow::anyhow!("invalid vault"))?;
    sqlx::migrate!().run(&db).await?;
    match std::env::args().nth(1).as_deref() {
        Some("import") => {
            let mut input = Vec::new();
            use std::io::Read;
            std::io::stdin()
                .take(16 * 1024 * 1024)
                .read_to_end(&mut input)?;
            println!(
                "Imported {} accounts",
                import::load(&db, &state.vault, &input).await?
            );
            return Ok(());
        }
        Some("serve") => {}
        _ => anyhow::bail!("expected import or serve"),
    }
    let rows = sqlx::query_as::<_, (String, Option<Vec<u8>>)>("SELECT sub,otp FROM native_users")
        .fetch_all(&db)
        .await?;
    ensure!(
        !rows.is_empty()
            && rows
                .iter()
                .all(|(sub, k)| k.as_ref().is_none_or(|k| state.vault.open(sub, k).is_ok())),
        "empty database or incorrect vault"
    );
    serve(p, "0.0.0.0:8080").await
}
