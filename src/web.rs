use std::{env, sync::Arc};

use anyhow::{Result as AnyResult, ensure};
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use uuid::Uuid;

mod profile;

const STANDARD_SESSION_SECONDS: i64 = 30 * 60;
const TRUSTED_SESSION_SECONDS: i64 = 5 * 24 * 60 * 60;

use crate::{
    AppState, admin,
    auth::{BrowserEndpoints, endpoint},
    authz::write_transaction,
    http::{ApiError, ApiJson},
    model::Identity,
};

#[derive(Clone)]
pub struct Config {
    origin: Url,
    client_id: String,
    secret: Option<String>,
    secure: bool,
    keycloak_totp: bool,
    require_mfa: bool,
    endpoints: Arc<OnceCell<BrowserEndpoints>>,
}

impl Config {
    #[cfg(test)]
    pub fn fixture() -> Self {
        Self {
            origin: Url::parse("http://127.0.0.1:3000/").unwrap(),
            client_id: "maggot-web".into(),
            secret: None,
            secure: false,
            keycloak_totp: true,
            require_mfa: false,
            endpoints: Arc::new(OnceCell::new()),
        }
    }

    pub fn from_env(allow_loopback: bool) -> AnyResult<Option<Self>> {
        let Ok(origin) = env::var("IAM_WEB_ORIGIN") else {
            return Ok(None);
        };
        let origin = endpoint(&origin, allow_loopback)?;
        ensure!(
            origin.path() == "/" && origin.query().is_none(),
            "IAM_WEB_ORIGIN must be an origin without a path or query"
        );
        let client_id = crate::setting("IAM_WEB_CLIENT_ID", "maggot-web");
        ensure!(
            crate::model::text(&client_id, 255).is_ok(),
            "IAM_WEB_CLIENT_ID is invalid"
        );
        let secret = env::var("IAM_WEB_CLIENT_SECRET")
            .ok()
            .filter(|value| !value.is_empty());
        ensure!(
            origin.scheme() != "https" || secret.is_some(),
            "IAM_WEB_CLIENT_SECRET is required for an HTTPS web origin"
        );
        Ok(Some(Self {
            secure: origin.scheme() == "https",
            origin,
            client_id,
            secret,
            keycloak_totp: env::var("IAM_KEYCLOAK_TOTP").as_deref() != Ok("0"),
            require_mfa: env::var("IAM_WEB_REQUIRE_MFA").as_deref() == Ok("1"),
            endpoints: Arc::new(OnceCell::new()),
        }))
    }

    fn cookie_name(&self, suffix: &str) -> String {
        format!(
            "{}maggot_{suffix}",
            if self.secure { "__Host-" } else { "" }
        )
    }

    fn cookie(&self, suffix: &str, value: &str, seconds: u32) -> String {
        format!(
            "{}={value}; Path=/; Max-Age={seconds}; HttpOnly; SameSite=Lax{}",
            self.cookie_name(suffix),
            if self.secure { "; Secure" } else { "" }
        )
    }

    fn callback(&self) -> Url {
        self.origin
            .join("/oidc/callback")
            .expect("validated web origin")
    }

    async fn endpoints(&self, state: &AppState) -> Result<&BrowserEndpoints, ApiError> {
        self.endpoints
            .get_or_try_init(|| state.oidc.browser_endpoints())
            .await
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(profile::routes())
        .route("/", get(home))
        .route("/login", get(login))
        .route("/register", get(register))
        .route("/security/totp", get(totp))
        .route("/security/password", get(password))
        .route("/security/email", get(email))
        .route("/logout", post(logout))
        .route("/oidc/callback", get(callback))
        .route("/oidc/backchannel-logout", post(backchannel_logout))
        .route("/admin", get(admin_page))
        .route("/admin/data", get(admin_data))
        .route("/admin/accounts", get(admin_accounts))
        .route("/admin/commands", post(admin_action))
        .route(
            "/assets/site.css",
            get(|| async { asset("text/css; charset=utf-8", include_str!("../web/site.css")) }),
        )
        .route(
            "/assets/admin.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_str!("../web/admin.js"),
                )
            }),
        )
}

fn config(state: &AppState) -> Result<&Config, ApiError> {
    state.web.as_ref().ok_or(ApiError::NotFound)
}

struct Session {
    identity: Identity,
    principal_id: Uuid,
    name: Option<String>,
    acr: Option<String>,
    csrf: String,
    hash: Vec<u8>,
}

async fn session(state: &AppState, headers: &HeaderMap) -> Result<Option<Session>, ApiError> {
    let web = config(state)?;
    let Some(cookie) = get_cookie(headers, &web.cookie_name("session")) else {
        return Ok(None);
    };
    let hash = digest(cookie);
    let record: Option<(String, String, Uuid, Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT session.issuer, session.subject, principal.id, session.display_name, session.acr, session.csrf
           FROM browser_sessions session
           JOIN identity_links link ON (link.issuer, link.subject) = (session.issuer, session.subject)
           JOIN principals principal ON principal.id = link.principal_id
          WHERE session.id_hash = $1 AND session.expires_at > now() AND principal.enabled AND principal.kind = 'user'",
    ).bind(&hash).fetch_optional(&state.db).await?;
    Ok(
        record.map(|(issuer, subject, principal_id, name, acr, csrf)| Session {
            identity: Identity { issuer, subject },
            principal_id,
            name,
            acr,
            csrf,
            hash,
        }),
    )
}

fn get_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut candidates = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let cookie = candidates.next()?;
    (candidates.next().is_none() && valid_secret(cookie)).then_some(cookie)
}

fn random_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn valid_secret(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    admin: bool,
}

#[derive(Clone, Copy)]
enum Flow {
    Login,
    Admin,
    Register,
    Totp,
    Password,
    Email,
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Result<Response, ApiError> {
    start(
        &state,
        &headers,
        if query.admin {
            Flow::Admin
        } else {
            Flow::Login
        },
    )
    .await
}

async fn register(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    start(&state, &headers, Flow::Register).await
}

async fn totp(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    account_action(&state, &headers, Flow::Totp).await
}

async fn password(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    account_action(&state, &headers, Flow::Password).await
}

async fn email(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    account_action(&state, &headers, Flow::Email).await
}

async fn account_action(
    state: &AppState,
    headers: &HeaderMap,
    flow: Flow,
) -> Result<Response, ApiError> {
    if !config(state)?.keycloak_totp {
        return Err(ApiError::NotFound);
    }
    if session(state, headers).await?.is_none() {
        return Ok(redirect("/login"));
    }
    start(state, headers, flow).await
}

async fn start(state: &AppState, headers: &HeaderMap, flow: Flow) -> Result<Response, ApiError> {
    let web = config(state)?;
    let mut authorize = web.endpoints(state).await?.authorize.clone();
    let csrf_state = random_secret();
    let nonce = random_secret();
    let verifier = random_secret();
    let challenge = URL_SAFE_NO_PAD.encode(digest(&verifier));
    let destination = match flow {
        Flow::Admin => "admin",
        Flow::Register => "register",
        Flow::Login | Flow::Totp | Flow::Password | Flow::Email => "account",
    };

    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM browser_flows WHERE expires_at <= now() OR state_hash = $1")
        .bind(get_cookie(headers, &web.cookie_name("flow")).map(digest))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO browser_flows (state_hash, nonce, code_verifier, destination) VALUES ($1, $2, $3, $4)")
        .bind(digest(&csrf_state)).bind(&nonce).bind(verifier).bind(destination).execute(&mut *tx).await?;
    tx.commit().await?;

    {
        let mut query = authorize.query_pairs_mut();
        query.extend_pairs([
            ("client_id", web.client_id.as_str()),
            ("redirect_uri", web.callback().as_str()),
            ("response_type", "code"),
            ("scope", "openid profile"),
            ("state", &csrf_state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("ui_locales", "zh-CN"),
        ]);
        if (web.require_mfa && !matches!(flow, Flow::Register)) || matches!(flow, Flow::Admin) {
            let claims = serde_json::json!({"id_token": {"acr": {"essential": true, "values": [state.admin_acr]}}});
            query.append_pair("claims", &claims.to_string());
            query.append_pair("acr_values", &state.admin_acr);
        }
        match flow {
            Flow::Register => {
                query.append_pair("prompt", "create");
            }
            Flow::Totp | Flow::Password | Flow::Email => {
                let action = match flow {
                    Flow::Totp => "CONFIGURE_TOTP",
                    Flow::Password => "UPDATE_PASSWORD",
                    _ => "UPDATE_EMAIL",
                };
                query.append_pair("kc_action", action);
                query.append_pair("max_age", "0");
            }
            Flow::Login | Flow::Admin => {}
        }
    }
    Ok(with_cookie(
        redirect(authorize.as_str()),
        &web.cookie("flow", &csrf_state, 300),
    ))
}

#[derive(Deserialize)]
struct Callback {
    state: Option<String>,
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn login_problem(
    status: StatusCode,
    title: &str,
    description: &str,
    destination: Option<&str>,
) -> Response {
    let (retry, label) = match destination {
        Some("admin") => ("/login?admin=true", "重新登录后台"),
        Some("register") => ("/register", "重新注册"),
        _ => ("/login", "重新登录"),
    };
    let secondary = if destination.is_none() {
        r#"<a class="button secondary" href="/admin">进入管理后台</a>"#
    } else {
        r#"<a class="button secondary" href="/">回到账号入口</a>"#
    };
    page(
        status,
        include_str!("../web/message.html")
            .replace("{{title}}", title)
            .replace("{{description}}", description)
            .replace(
                r#"<a class="button primary" href="/">回到账号入口</a>"#,
                &format!(r#"<a class="button primary" href="{retry}">{label}</a>{secondary}"#),
            ),
    )
}

fn expired_login(destination: Option<&str>) -> Response {
    login_problem(
        StatusCode::UNAUTHORIZED,
        "登录已过期",
        "这次登录已失效。请从下方入口重新登录，并在新页面完成验证。",
        destination,
    )
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(input): Query<Callback>,
) -> Result<Response, ApiError> {
    let web = config(&state)?;
    let Some(value) = input.state.as_deref().filter(|value| valid_secret(value)) else {
        return Ok(expired_login(None));
    };
    if get_cookie(&headers, &web.cookie_name("flow")) != Some(value)
        || input
            .iss
            .as_deref()
            .is_some_and(|issuer| issuer != state.oidc.issuer())
    {
        return Ok(expired_login(None));
    }
    let clear_flow = |response| with_cookie(response, &web.cookie("flow", "", 0));
    let flow: Option<(String, String, String, bool)> = sqlx::query_as(
        "DELETE FROM browser_flows WHERE state_hash = $1 RETURNING nonce, code_verifier, destination, expires_at > now()",
    ).bind(digest(value)).fetch_optional(&state.db).await?;
    let Some((nonce, verifier, destination, active)) = flow else {
        return Ok(clear_flow(expired_login(None)));
    };
    let retry_destination = Some(destination.as_str());
    if !active
        || (input.error.as_deref() == Some("temporarily_unavailable")
            && input.error_description.as_deref() == Some("authentication_expired"))
    {
        return Ok(clear_flow(expired_login(retry_destination)));
    }

    let code = input
        .code
        .as_deref()
        .filter(|code| code.len() <= 8192 && !code.is_empty());
    let (None, Some(code)) = (input.error, code) else {
        return Ok(clear_flow(login_problem(
            StatusCode::BAD_REQUEST,
            "登录未完成",
            "请从下方入口重新登录。",
            retry_destination,
        )));
    };
    let redirect_uri = web.callback();
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("client_id", web.client_id.as_str()),
        ("code", code),
        ("redirect_uri", redirect_uri.as_str()),
        ("code_verifier", &verifier),
    ];
    if let Some(secret) = &web.secret {
        fields.push(("client_secret", secret));
    }
    let profile = async {
        let token_url = web.endpoints(&state).await?.token.clone();
        let token = state.oidc.exchange_code(token_url, &fields).await?;
        state
            .oidc
            .verify_login(&token, &web.client_id, &nonce)
            .await
    }
    .await;
    let profile = match profile {
        Ok(profile) => profile,
        Err(ApiError::Unauthorized) => return Ok(clear_flow(expired_login(retry_destination))),
        Err(ApiError::Unavailable) => {
            return Ok(clear_flow(login_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "登录服务暂时不可用",
                "请稍后从下方入口重新登录。",
                retry_destination,
            )));
        }
        Err(error) => return Err(error),
    };
    if (web.require_mfa || destination == "admin")
        && profile.acr.as_deref() != Some(&state.admin_acr)
    {
        // Registration may finish with an enrollment session. Require an independent MFA login before admission.
        if destination == "register" {
            return Ok(clear_flow(redirect("/login")));
        }
        return Ok(clear_flow(login_problem(
            StatusCode::FORBIDDEN,
            "需要双因素验证",
            "请完成验证器绑定和双因素验证后再登录。",
            retry_destination,
        )));
    }
    let now = chrono::Utc::now().timestamp();
    let expiry = profile
        .session_expires_at
        .unwrap_or(now + STANDARD_SESSION_SECONDS)
        .min(now + TRUSTED_SESSION_SECONDS);
    if expiry <= now {
        return Ok(clear_flow(expired_login(retry_destination)));
    }
    let expires_at = chrono::DateTime::from_timestamp(expiry, 0).expect("bounded session expiry");

    let mut tx = write_transaction(&state.db).await?;
    let issuer = &profile.identity.issuer;
    let subject = &profile.identity.subject;
    let logged_out: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM browser_logout_events WHERE issuer = $1 AND expires_at > now()
            AND (sid = $3 OR (sid IS NULL AND subject = $2 AND issued_at >= $4)))",
    ).bind(issuer).bind(subject).bind(&profile.sid).bind(profile.issued_at).fetch_one(&mut *tx).await?;
    if logged_out {
        return Err(ApiError::Unauthorized);
    }
    let principal: Option<(Uuid, bool, String)> = sqlx::query_as(
        "SELECT principal.id, principal.enabled, principal.kind FROM identity_links link
          JOIN principals principal ON principal.id = link.principal_id WHERE link.issuer = $1 AND link.subject = $2",
    ).bind(issuer).bind(subject).fetch_optional(&mut *tx).await?;
    match principal {
        Some((id, true, kind)) if kind == "user" => {
            sqlx::query("UPDATE principals SET display_name = $2 WHERE id = $1 AND display_name IS DISTINCT FROM $2")
                .bind(id).bind(&profile.name).execute(&mut *tx).await?;
        }
        Some(_) => return Err(ApiError::Forbidden),
        None => {
            let id = Uuid::new_v4();
            sqlx::query("INSERT INTO principals (id, kind, display_name) VALUES ($1, 'user', $2)")
                .bind(id)
                .bind(&profile.name)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO identity_links (issuer, subject, principal_id) VALUES ($1, $2, $3)",
            )
            .bind(issuer)
            .bind(subject)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
    }
    sqlx::query("DELETE FROM browser_sessions WHERE expires_at <= now() OR id_hash = $1")
        .bind(get_cookie(&headers, &web.cookie_name("session")).map(digest))
        .execute(&mut *tx)
        .await?;
    let cookie = random_secret();
    sqlx::query("INSERT INTO browser_sessions (id_hash, issuer, subject, display_name, acr, idp_session, csrf, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(digest(&cookie)).bind(issuer).bind(subject).bind(&profile.name).bind(&profile.acr).bind(&profile.sid)
        .bind(random_secret()).bind(expires_at).execute(&mut *tx).await?;
    tx.commit().await?;

    let next = if destination == "admin" {
        "/admin"
    } else {
        "/"
    };
    let response = clear_flow(redirect(next));
    Ok(with_cookie(
        response,
        &web.cookie("session", &cookie, (expiry - now) as u32),
    ))
}

#[derive(Deserialize)]
struct LogoutForm {
    csrf: String,
    #[serde(default)]
    all: bool,
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(input): Form<LogoutForm>,
) -> Result<Response, ApiError> {
    let web = config(&state)?;
    let session = session(&state, &headers)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    verify_csrf(&session, Some(&input.csrf))?;
    sqlx::query("DELETE FROM browser_sessions WHERE id_hash = $1")
        .bind(session.hash)
        .execute(&state.db)
        .await?;
    let response = if input.all {
        match web
            .endpoints(&state)
            .await
            .ok()
            .and_then(|endpoints| endpoints.logout.clone())
        {
            Some(mut url) => {
                url.query_pairs_mut()
                    .append_pair("client_id", &web.client_id)
                    .append_pair("post_logout_redirect_uri", web.origin.as_str());
                page(
                    StatusCode::OK,
                    include_str!("../web/message.html")
                        .replace("{{title}}", "退出所有应用")
                        .replace(
                            "{{description}}",
                            "当前应用已退出。继续前往统一登录服务结束单点登录会话。",
                        )
                        .replace(
                            "href=\"/\">回到账号入口",
                            &format!("href=\"{}\">继续统一退出", escape(url.as_str())),
                        ),
                )
            }
            None => page(
                StatusCode::SERVICE_UNAVAILABLE,
                include_str!("../web/message.html")
                    .replace("{{title}}", "当前应用已退出")
                    .replace("{{description}}", "统一退出暂时不可用。"),
            ),
        }
    } else {
        redirect("/")
    };
    let response = with_cookie(response, &web.cookie("flow", "", 0));
    Ok(with_cookie(response, &web.cookie("session", "", 0)))
}

#[derive(Deserialize)]
struct LogoutToken {
    logout_token: String,
}

async fn backchannel_logout(
    State(state): State<AppState>,
    Form(input): Form<LogoutToken>,
) -> Result<StatusCode, ApiError> {
    let web = config(&state)?;
    let event = state
        .oidc
        .verify_logout(&input.logout_token, &web.client_id)
        .await?;
    let mut tx = write_transaction(&state.db).await?;
    sqlx::query("DELETE FROM browser_logout_events WHERE expires_at <= now()")
        .execute(&mut *tx)
        .await?;
    let result = sqlx::query("INSERT INTO browser_logout_events (issuer, jti, subject, sid, issued_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING")
        .bind(&event.iss).bind(event.jti).bind(&event.sub).bind(&event.sid).bind(event.iat).execute(&mut *tx).await?;
    if result.rows_affected() != 0 {
        sqlx::query(
            "DELETE FROM browser_sessions WHERE issuer = $1 AND ($2::text IS NULL OR subject = $2)
                     AND ($3::text IS NULL OR idp_session = $3)",
        )
        .bind(&event.iss)
        .bind(&event.sub)
        .bind(&event.sid)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::OK)
}

async fn home(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    config(&state)?;
    let body = if let Some(account) = session(&state, &headers).await? {
        profile::account_page(&state, &account).await?
    } else {
        include_str!("../web/index.html").to_owned()
    };
    Ok(page(StatusCode::OK, body))
}

async fn admin_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Some(account) = session(&state, &headers).await? else {
        return Ok(redirect("/login?admin=true"));
    };
    if !admin::browser_is_admin(&state.db, &account.identity).await? {
        return Ok(page(
            StatusCode::FORBIDDEN,
            include_str!("../web/message.html")
                .replace("{{title}}", "需要管理员授权")
                .replace("{{description}}", "当前账号没有平台管理权限。"),
        ));
    }
    if account.acr.as_deref() != Some(&state.admin_acr) {
        return Ok(redirect("/login?admin=true"));
    }
    let name = account.name.as_deref().unwrap_or(&account.identity.subject);
    Ok(page(
        StatusCode::OK,
        include_str!("../web/admin.html")
            .replace("{{name}}", &escape(name))
            .replace("{{csrf}}", &account.csrf),
    ))
}

async fn admin_data(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let account = admin_session(&state, &headers).await?;
    let data = admin::browser_dashboard(&state.db, &account.identity).await?;
    Ok(secure(Json(data).into_response()))
}

#[derive(Deserialize)]
struct AccountsQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    page: u32,
}

async fn admin_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AccountsQuery>,
) -> Result<Response, ApiError> {
    admin_session(&state, &headers).await?;
    let search = query.q.trim();
    if search.len() > 255 {
        return Err(ApiError::BadRequest("Account search is too long"));
    }
    let result: Value = sqlx::query_scalar(include_str!("../sql/admin_accounts.sql"))
        .bind(search)
        .bind(i64::from(query.page.saturating_sub(1)) * 25)
        .fetch_one(&state.db)
        .await?;
    Ok(secure(Json(result).into_response()))
}

async fn admin_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(command): ApiJson<Value>,
) -> Result<StatusCode, ApiError> {
    let account = admin_session(&state, &headers).await?;
    verify_csrf(
        &account,
        headers
            .get("x-csrf-token")
            .and_then(|header| header.to_str().ok()),
    )?;
    admin::browser_command(&state, &account.identity, command).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_session(state: &AppState, headers: &HeaderMap) -> Result<Session, ApiError> {
    let account = session(state, headers)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if account.acr.as_deref() != Some(&state.admin_acr)
        || !admin::browser_is_admin(&state.db, &account.identity).await?
    {
        return Err(ApiError::Forbidden);
    }
    Ok(account)
}

fn verify_csrf(account: &Session, supplied: Option<&str>) -> Result<(), ApiError> {
    if supplied == Some(account.csrf.as_str()) {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page(status: StatusCode, body: String) -> Response {
    secure((status, Html(body)).into_response())
}
fn redirect(location: &str) -> Response {
    secure(Redirect::to(location).into_response())
}

fn with_cookie(mut response: Response, value: &str) -> Response {
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(value).expect("generated cookie is ASCII"),
    );
    response
}

fn secure(mut response: Response) -> Response {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            ("content-type", content_type),
            ("cache-control", "public, max-age=3600"),
            ("x-content-type-options", "nosniff"),
        ],
        body,
    )
        .into_response()
}
