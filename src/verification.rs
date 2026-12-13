use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rand::rngs::OsRng;
use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::Mutex;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{AppState, admin, auth::OidcVerifier, router};

const ADMIN_AUD: &str = "maggot-admin-api";
const QUERY_AUD: &str = "maggot-authz-api";
const ADMIN_CLIENT: &str = "maggot-admin";
const CHECK: &str = "/v1/authorization/check";

struct FixtureIssuer {
    issuer: String,
    signing_key: EncodingKey,
    server: tokio::task::JoinHandle<()>,
    exchange: Arc<Mutex<Option<FixtureExchange>>>,
}

struct FixtureExchange {
    challenge: String,
    token: String,
}

impl FixtureIssuer {
    async fn start() -> Self {
        let key = tokio::task::spawn_blocking(|| RsaPrivateKey::new(&mut OsRng, 2048).unwrap())
            .await
            .unwrap();
        let signing_key = EncodingKey::from_rsa_der(key.to_pkcs1_der().unwrap().as_bytes());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let metadata = json!({ "issuer": issuer, "jwks_uri": format!("{issuer}/keys"),
            "authorization_endpoint": format!("{issuer}/authorize"), "token_endpoint": format!("{issuer}/token"),
            "end_session_endpoint": format!("{issuer}/logout") });
        let jwks = json!({ "keys": [{
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key",
            "n": URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
        }] });
        let exchange: Arc<Mutex<Option<FixtureExchange>>> = Arc::new(Mutex::new(None));
        let handler_exchange = exchange.clone();
        let application = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async { Json(metadata) }),
            )
            .route("/keys", get(move || async { Json(jwks) }))
            .route(
                "/token",
                post(
                    move |Form(form): Form<HashMap<String, String>>| async move {
                        let mut pending = handler_exchange.lock().await;
                        if let Some(current) = pending.as_ref() {
                            let challenge = form.get("code_verifier").map(|value| {
                                URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
                            });
                            if challenge.as_deref() == Some(&current.challenge)
                                && form.get("code").map(String::as_str) == Some("test-code")
                                && form.get("client_id").map(String::as_str) == Some("maggot-web")
                                && form.get("redirect_uri").map(String::as_str)
                                    == Some("http://127.0.0.1:3000/oidc/callback")
                            {
                                return Json(json!({"id_token": pending.take().unwrap().token}))
                                    .into_response();
                            }
                        }
                        StatusCode::BAD_REQUEST.into_response()
                    },
                ),
            );
        let server = tokio::spawn(async { axum::serve(listener, application).await.unwrap() });
        Self {
            issuer,
            signing_key,
            server,
            exchange,
        }
    }

    fn token(&self, subject: &str, client: &str, audience: &str, scope: &str, acr: &str) -> String {
        let claims = json!({ "iss": self.issuer, "sub": subject, "azp": client, "aud": audience,
            "scope": scope, "acr": acr, "typ": "Bearer", "exp": chrono::Utc::now().timestamp() + 300,
        });
        self.sign(&claims)
    }

    fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        encode(&header, claims, &self.signing_key).unwrap()
    }
}

impl Drop for FixtureIssuer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 65_536).await.unwrap();
    let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, value)
}

async fn command(app: &Router, token: &str, input: Value, expected: StatusCode) {
    let (status, body) = request(app, "POST", "/v1/admin/commands", token, input.clone()).await;
    assert_eq!(status, expected, "{}: {body}", input["operation"]);
}

async fn decision(app: &Router, token: &str, input: Value, expected: bool) {
    let (status, body) = request(app, "POST", CHECK, token, input).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowed"], expected);
    assert!(Uuid::parse_str(body["decisionId"].as_str().unwrap()).is_ok());
}

async fn web_request(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 262_144).await.unwrap();
    (
        parts.status,
        parts.headers,
        String::from_utf8(bytes.to_vec()).unwrap(),
    )
}

fn cookie(headers: &HeaderMap, name: &str) -> String {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(name))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn browser_sign_in(
    app: &Router,
    idp: &FixtureIssuer,
    path: &str,
    sub: &str,
    acr: &str,
    session_lifetime: Option<i64>,
) -> (StatusCode, HeaderMap, String) {
    let (status, headers, _) = web_request(
        app,
        Request::builder().uri(path).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let flow_cookie = cookie(&headers, "maggot_flow=");
    let url = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["code_challenge_method"], "S256");
    if path == "/register" {
        assert_eq!(params["prompt"], "create");
        assert!(!params.contains_key("acr_values"));
    } else if path.contains("admin=true") {
        assert_eq!(params["acr_values"], "2");
    } else {
        assert!(!params.contains_key("acr_values"));
    }
    let now = chrono::Utc::now().timestamp();
    let mut claims = json!({"iss": idp.issuer, "sub": sub, "aud": "maggot-web", "azp": "maggot-web",
        "iat": now, "exp": now + 300, "nonce": params["nonce"], "typ": "ID", "acr": acr,
        "preferred_username": "<test-user>", "sid": format!("{sub}-session")});
    if let Some(seconds) = session_lifetime {
        claims["iam_session_expires_at"] = json!(now + seconds);
    }
    let token = idp.sign(&claims);
    *idp.exchange.lock().await = Some(FixtureExchange {
        challenge: params["code_challenge"].clone(),
        token,
    });
    let callback = format!("/oidc/callback?state={}&code=test-code", params["state"]);
    let request_without_cookie = Request::builder()
        .uri(&callback)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        web_request(app, request_without_cookie).await.0,
        StatusCode::UNAUTHORIZED
    );
    let make_callback = || {
        Request::builder()
            .uri(&callback)
            .header("cookie", &flow_cookie)
            .body(Body::empty())
            .unwrap()
    };
    let result = web_request(app, make_callback()).await;
    assert_eq!(
        web_request(app, make_callback()).await.0,
        StatusCode::UNAUTHORIZED
    );
    result
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires an isolated PostgreSQL server via DATABASE_URL"]
async fn browser_policy_flow(db: PgPool) {
    let idp = FixtureIssuer::start().await;
    admin::bootstrap(&db, &idp.issuer, "operator")
        .await
        .unwrap();
    let app = router(AppState {
        db: db.clone(),
        oidc: OidcVerifier::new(idp.issuer.clone(), true).unwrap(),
        admin_audience: ADMIN_AUD.into(),
        admin_client: ADMIN_CLIENT.into(),
        admin_acr: "2".into(),
        query_audience: QUERY_AUD.into(),
        web: Some(crate::web::Config::fixture()),
        sync_accounts: false,
    });
    let (status, headers, html) = web_request(
        &app,
        Request::builder().uri("/").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    assert!(html.contains("注册账号"));

    let (status, headers, _) = web_request(
        &app,
        Request::builder()
            .uri("/login?admin=true")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let admin_flow = cookie(&headers, "maggot_flow=");
    let old_state = admin_flow.strip_prefix("maggot_flow=").unwrap();
    let expired = format!(
        "/oidc/callback?error=temporarily_unavailable&error_description=authentication_expired&state={old_state}"
    );
    let (status, headers, html) = web_request(
        &app,
        Request::builder()
            .uri(&expired)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!headers.contains_key("set-cookie"));
    assert!(html.contains("登录已过期") && html.contains("href=\"/admin\""));

    let (status, headers, html) = web_request(
        &app,
        Request::builder()
            .uri(&expired)
            .header("cookie", &admin_flow)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(cookie(&headers, "maggot_flow="), "maggot_flow=");
    assert!(html.contains("登录已过期") && html.contains("href=\"/login?admin=true\""));
    assert!(!html.contains(old_state));
    let (_, _, html) = web_request(
        &app,
        Request::builder()
            .uri(&expired)
            .header("cookie", &admin_flow)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(!html.contains("href=\"/login?admin=true\""));

    let (status, _, _) = browser_sign_in(&app, &idp, "/login", "expired", "1", Some(-1)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, headers, _) = browser_sign_in(&app, &idp, "/register", "user", "1", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers["location"], "/");
    assert!(headers.get_all("set-cookie").iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value.starts_with("maggot_session=") && value.contains("Max-Age=1800;")
        })
    }));
    let user_cookie = cookie(&headers, "maggot_session=");
    let account_request = || {
        Request::builder()
            .uri("/")
            .header("cookie", &user_cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (status, _, html) = web_request(&app, account_request()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("设置邮箱")
            && html.contains("管理双因素验证")
            && html.contains("avatar-silhouette")
    );
    let user_csrf = html
        .split_once("name=\"csrf-token\" content=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let profile = Request::builder()
        .method("POST")
        .uri("/account/profile")
        .header("cookie", &user_cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrf={user_csrf}&display_name=%3CTest%3E&bio=Hello"
        )))
        .unwrap();
    assert_eq!(web_request(&app, profile).await.0, StatusCode::SEE_OTHER);
    let (_, _, html) = web_request(&app, account_request()).await;
    assert!(html.contains("&lt;Test&gt;") && html.contains("Hello"));
    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbaImage::from_pixel(5, 8, image::Rgba([30, 60, 90, 255]))
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let avatar_request = |method: &str, csrf: &str, body: Vec<u8>| {
        Request::builder()
            .method(method)
            .uri("/account/avatar")
            .header("cookie", &user_cookie)
            .header("x-csrf-token", csrf)
            .body(Body::from(body))
            .unwrap()
    };
    assert_eq!(
        app.clone()
            .oneshot(avatar_request("POST", "wrong", png.get_ref().clone()))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(avatar_request("POST", user_csrf, png.into_inner()))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    let downloaded = app
        .clone()
        .oneshot(avatar_request("GET", "", vec![]))
        .await
        .unwrap();
    assert_eq!(downloaded.status(), StatusCode::OK);
    assert_eq!(downloaded.headers()["content-type"], "image/png");
    let image =
        image::load_from_memory(&to_bytes(downloaded.into_body(), 262_144).await.unwrap()).unwrap();
    assert_eq!((image.width(), image.height()), (5, 5));
    assert_eq!(
        app.clone()
            .oneshot(avatar_request("DELETE", user_csrf, vec![]))
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.clone()
            .oneshot(avatar_request("GET", "", vec![]))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let user_request = || {
        Request::builder()
            .uri("/admin")
            .header("cookie", &user_cookie)
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        web_request(&app, user_request()).await.0,
        StatusCode::FORBIDDEN
    );
    let totp = Request::builder()
        .uri("/security/totp")
        .header("cookie", &user_cookie)
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = web_request(&app, totp).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        headers["location"]
            .to_str()
            .unwrap()
            .contains("kc_action=CONFIGURE_TOTP")
    );

    let (status, _, _) = browser_sign_in(
        &app,
        &idp,
        "/login?admin=true",
        "operator",
        "1",
        Some(432000),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, headers, _) = browser_sign_in(
        &app,
        &idp,
        "/login?admin=true",
        "operator",
        "2",
        Some(432000),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let max_age = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("maggot_session="))
        .unwrap()
        .split("Max-Age=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    assert!((431990..=432000).contains(&max_age));
    let remaining: i64 = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM (expires_at - now())))::bigint FROM browser_sessions WHERE subject = 'operator'",
    ).fetch_one(&db).await.unwrap();
    assert!((431990..=432000).contains(&remaining));
    let admin_cookie = cookie(&headers, "maggot_session=");
    let get = |path: &str| {
        Request::builder()
            .uri(path)
            .header("cookie", &admin_cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (status, _, html) = web_request(&app, get("/admin")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("&lt;test-user&gt;") && !html.contains("<test-user>"));
    let csrf = html
        .split_once("name=\"csrf-token\" content=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let post = |token: &str| {
        Request::builder()
            .method("POST")
            .uri("/admin/commands")
            .header("cookie", &admin_cookie)
            .header("x-csrf-token", token)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"operation":"register_application","appId":"test-app","name":"Test App"}"#,
            ))
            .unwrap()
    };
    assert_eq!(
        web_request(&app, post("wrong")).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, body) = web_request(&app, post(csrf)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _, body) = web_request(&app, get("/admin/data")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let data: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(data["counts"]["applications"], 1);
    assert_eq!(data["counts"]["principals"], 2);

    sqlx::query(
        "INSERT INTO principals (id, kind, display_name, created_at)
        SELECT gen_random_uuid(), 'user', 'directory-' || n, now() + n * interval '1 sec'
        FROM generate_series(1, 26) n",
    )
    .execute(&db)
    .await
    .unwrap();
    let (status, headers, body) = web_request(&app, get("/admin/accounts?q=directory-")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    let accounts: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(accounts["total"], 26);
    assert_eq!(accounts["accounts"].as_array().unwrap().len(), 25);
    assert_eq!(accounts["accounts"][0]["name"], "directory-26");
    let (_, _, body) = web_request(&app, get("/admin/accounts?q=directory-&page=2")).await;
    let accounts: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(accounts["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(accounts["accounts"][0]["name"], "directory-1");
    let request = Request::builder()
        .uri("/admin/accounts")
        .header("cookie", &user_cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(web_request(&app, request).await.0, StatusCode::FORBIDDEN);

    let token = idp.sign(&json!({"iss": idp.issuer, "aud": "maggot-web", "sub": "operator", "sid": "operator-session",
        "iat": chrono::Utc::now().timestamp(), "jti": "logout-test", "events": {"http://schemas.openid.net/event/backchannel-logout": {}}}));
    let logout = || {
        Request::builder()
            .method("POST")
            .uri("/oidc/backchannel-logout")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("logout_token={token}")))
            .unwrap()
    };
    assert_eq!(web_request(&app, logout()).await.0, StatusCode::OK);
    assert_eq!(web_request(&app, logout()).await.0, StatusCode::OK);
    assert_eq!(
        web_request(&app, get("/admin/data")).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires an isolated PostgreSQL server via DATABASE_URL"]
async fn abac_policy_flow(db: PgPool) {
    let idp = FixtureIssuer::start().await;
    admin::bootstrap(&db, &idp.issuer, "operator")
        .await
        .unwrap();
    let app = router(AppState {
        db: db.clone(),
        oidc: OidcVerifier::new(idp.issuer.clone(), true).unwrap(),
        admin_audience: ADMIN_AUD.into(),
        admin_client: ADMIN_CLIENT.into(),
        admin_acr: "2".into(),
        query_audience: QUERY_AUD.into(),
        web: None,
        sync_accounts: false,
    });
    let operator = idp.token("operator", ADMIN_CLIENT, ADMIN_AUD, "iam.admin", "2");
    let service = idp.token(
        "client-user",
        "shiku-query",
        QUERY_AUD,
        "authz.check authz.scopes.write",
        "1",
    );
    let principal = Uuid::new_v4();
    let admin_principal = Uuid::new_v4();
    let ok = StatusCode::NO_CONTENT;
    for input in [
        json!({"operation":"register_application","appId":"shiku","name":"石库"}),
        json!({"operation":"publish_manifest","appId":"shiku","version":1,"scopeTypes":["sample"],
            "permissions":[{"key":"shiku:sample.read","targetTypes":["sample"]},{"key":"shiku:sample.edit","targetTypes":["sample"]}]}),
        json!({"operation":"put_query_client","appId":"shiku","clientId":"shiku-query","subject":"client-user","enabled":true}),
        json!({"operation":"register_principal","id":principal,"kind":"user","identity":{"issuer":idp.issuer,"subject":"reader"}}),
        json!({"operation":"register_principal","id":admin_principal,"kind":"user","identity":{"issuer":idp.issuer,"subject":"operator"}}),
        json!({"operation":"put_attribute","appId":"shiku","source":"subject","key":"clearance","valueType":"number"}),
        json!({"operation":"put_attribute","appId":"shiku","source":"subject","key":"shitpool_admin","valueType":"boolean"}),
        json!({"operation":"put_attribute","appId":"shiku","source":"resource","key":"published","valueType":"boolean"}),
        json!({"operation":"put_policy","appId":"shiku","key":"read-published","permission":"shiku:sample.read","enabled":true,
            "conditions":[{"source":"subject","key":"clearance","op":"gte","value":3},{"source":"resource","key":"published","op":"eq","value":true}]}),
    ] {
        command(&app, &operator, input, ok).await;
    }
    let path = "/v1/authorization/check-subject-attribute";
    let lookup =
        json!({"subject":{"issuer":idp.issuer,"subject":"operator"},"key":"shitpool_admin"});
    let (status, result) = request(&app, "POST", path, &service, lookup.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["allowed"], false);
    assert_eq!(
        request(&app, "POST", path, &operator, lookup.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    for (value, allowed) in [
        (json!(true), true),
        (json!(false), false),
        (Value::Null, false),
    ] {
        command(&app, &operator, json!({"operation":"put_subject_attribute","appId":"shiku","principalId":admin_principal,"key":"shitpool_admin","value":value}), ok).await;
        let (status, result) = request(&app, "POST", path, &service, lookup.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["allowed"], allowed);
    }
    let avatar_path = "/v1/authorization/subject-avatar";
    let target = json!({"subject":{"issuer":idp.issuer,"subject":"reader"}});
    assert_eq!(
        request(&app, "POST", avatar_path, &service, target.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let profile_reader = idp.token(
        "client-user",
        "shiku-query",
        QUERY_AUD,
        "authz.avatar.read",
        "1",
    );
    assert_eq!(
        request(&app, "POST", avatar_path, &profile_reader, target.clone())
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    sqlx::query("INSERT INTO account_profiles (principal_id, avatar_png) VALUES ($1, decode('89504e470d0a1a0a','hex'))")
        .bind(principal)
        .execute(&db).await.unwrap();
    let response: Request<Body> = Request::builder()
        .method("POST")
        .uri(avatar_path)
        .header(header::AUTHORIZATION, format!("Bearer {profile_reader}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(target.to_string()))
        .unwrap();
    let response = app.clone().oneshot(response).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
    let mut read = json!({"subject":{"issuer":idp.issuer,"subject":"reader"},"permission":"shiku:sample.read",
        "target":{"type":"sample","id":"sample-42"},"resourceAttributes":{"published":true}});
    decision(&app, &service, read.clone(), false).await;
    let put_clearance = |value: Value| json!({"operation":"put_subject_attribute","appId":"shiku","principalId":principal,"key":"clearance","value":value});
    command(
        &app,
        &operator,
        put_clearance(json!("4")),
        StatusCode::BAD_REQUEST,
    )
    .await;
    command(&app, &operator, put_clearance(json!(4)), ok).await;
    decision(&app, &service, read.clone(), true).await;
    read["orgId"] = json!("ignored-legacy-input");
    decision(&app, &service, read.clone(), true).await;
    command(&app, &operator, put_clearance(Value::Null), ok).await;
    decision(&app, &service, read.clone(), false).await;
    read["subject"]["subject"] = json!("operator");
    decision(&app, &service, read.clone(), true).await;
    read["resourceAttributes"]["published"] = json!("true");
    decision(&app, &service, read.clone(), false).await;
    read["resourceAttributes"]["published"] = json!(true);
    read["permission"] = json!("shiku:sample.edit");
    decision(&app, &service, read.clone(), false).await;
    read["permission"] = json!("reports:sample.read");
    assert_eq!(
        request(&app, "POST", CHECK, &service, read.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    read["permission"] = json!("shiku:sample.read");
    command(&app, &operator, json!({"operation":"set_policy_enabled","appId":"shiku","key":"read-published","enabled":false}), ok).await;
    decision(&app, &service, read.clone(), false).await;
    command(&app, &operator, json!({"operation":"set_policy_enabled","appId":"shiku","key":"read-published","enabled":true}), ok).await;
    let archived = request(
        &app,
        "PUT",
        "/v1/authorization/scopes",
        &service,
        json!({"scope":{"type":"sample","id":"sample-42"},"archived":true}),
    )
    .await;
    assert_eq!(archived.0, ok, "{}", archived.1);
    decision(&app, &service, read.clone(), false).await;
    read["target"]["id"] = json!("live-sample");
    decision(&app, &service, read.clone(), true).await;
    command(
        &app,
        &operator,
        json!({"operation":"set_principal_enabled","principalId":admin_principal,"enabled":false}),
        ok,
    )
    .await;
    decision(&app, &service, read, false).await;
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires an isolated PostgreSQL server via DATABASE_URL"]
async fn database_policy_flow(db: PgPool) {
    let idp = FixtureIssuer::start().await;
    let admin_token = idp.token("operator", ADMIN_CLIENT, ADMIN_AUD, "openid iam.admin", "2");
    let manager_token = idp.token("manager", ADMIN_CLIENT, ADMIN_AUD, "iam.admin", "2");
    let low_acr = idp.token("operator", ADMIN_CLIENT, ADMIN_AUD, "iam.admin", "1");
    let shiku_token = idp.token(
        "shiku-worker",
        "shiku-query",
        QUERY_AUD,
        "authz.check authz.scopes.write",
        "1",
    );
    let reports_token = idp.token(
        "reports-worker",
        "reports-query",
        QUERY_AUD,
        "authz.check",
        "1",
    );
    let wrong_subject = idp.token("user", "shiku-query", QUERY_AUD, "authz.check", "1");
    admin::bootstrap(&db, &idp.issuer, "operator")
        .await
        .unwrap();
    let app = router(AppState {
        db: db.clone(),
        oidc: OidcVerifier::new(idp.issuer.clone(), true).unwrap(),
        admin_audience: ADMIN_AUD.into(),
        admin_client: ADMIN_CLIENT.into(),
        admin_acr: "2".into(),
        query_audience: QUERY_AUD.into(),
        web: None,
        sync_accounts: false,
    });
    let user = Uuid::new_v4();
    let manager = Uuid::new_v4();
    let binding = Uuid::new_v4();
    let ok = StatusCode::NO_CONTENT;
    let forbidden = StatusCode::FORBIDDEN;
    let org = "lab-a";
    let space_a = json!({"type": "workspace", "id": "vault-a"});
    let space_b = json!({"type": "workspace", "id": "vault-b"});
    let role = json!({"key": "viewer", "version": 1});
    let subject = json!({"issuer": idp.issuer, "subject": "user"});
    let org_command =
        json!({"operation": "put_organization", "orgId": org, "name": "Lab A", "enabled": true});
    command(&app, &low_acr, org_command.clone(), forbidden).await;
    command(&app, &admin_token, org_command, ok).await;
    for (app_id, client_id, client_sub, permission) in [
        ("shiku", "shiku-query", "shiku-worker", "shiku:sample.read"),
        (
            "reports",
            "reports-query",
            "reports-worker",
            "reports:dashboard.read",
        ),
    ] {
        command(
            &app,
            &admin_token,
            json!({"operation": "register_application", "appId": app_id, "name": app_id}),
            ok,
        )
        .await;
        command(&app, &admin_token, json!({"operation": "publish_manifest", "appId": app_id, "version": 1,
            "scopeTypes": ["workspace"], "permissions": [{"key": permission, "targetTypes": ["workspace"]}],
            "roleTemplates": [{"key": "viewer", "permissions": [permission]}]}), ok).await;
        command(&app, &admin_token, json!({"operation": "set_organization_application", "orgId": org, "appId": app_id, "enabled": true}), ok).await;
        command(
            &app,
            &admin_token,
            json!({"operation": "put_query_client", "appId": app_id, "clientId": client_id,
            "subject": client_sub, "organizations": [org], "enabled": true}),
            ok,
        )
        .await;
        command(
            &app,
            &admin_token,
            json!({"operation": "instantiate_role", "orgId": org, "appId": app_id,
            "role": role, "name": "Viewer", "templateKey": "viewer", "manifestVersion": 1}),
            ok,
        )
        .await;
    }
    for (id, sub) in [(manager, "manager"), (user, "user")] {
        command(
            &app,
            &admin_token,
            json!({"operation": "register_principal", "id": id, "kind": "user",
            "identity": {"issuer": idp.issuer, "subject": sub}}),
            ok,
        )
        .await;
        command(
            &app,
            &admin_token,
            json!({"operation": "set_member", "orgId": org, "principalId": id, "enabled": true}),
            ok,
        )
        .await;
    }
    for scope in [&space_a, &space_b] {
        let (status, body) = request(
            &app,
            "PUT",
            "/v1/authorization/scopes",
            &shiku_token,
            json!({"orgId": org, "scope": scope, "archived": false}),
        )
        .await;
        assert_eq!(status, ok, "{body}");
    }
    command(&app, &admin_token, json!({"operation": "set_scope", "orgId": org, "appId": "reports", "scope": space_a, "archived": false}), ok).await;
    command(&app, &admin_token, json!({"operation": "set_delegation", "orgId": org, "appId": "shiku", "principalId": manager,
        "role": role, "scope": space_a, "enabled": true}), ok).await;
    let grant = json!({"operation": "put_binding", "binding": {"id": binding, "orgId": org, "appId": "shiku",
        "principalId": user, "role": role, "scope": space_a }});
    let mut out_of_scope_grant = grant.clone();
    out_of_scope_grant["binding"]["scope"] = space_b.clone();
    command(&app, &manager_token, out_of_scope_grant.clone(), forbidden).await;
    command(&app, &manager_token, grant.clone(), ok).await;
    command(&app, &manager_token, grant.clone(), ok).await;
    command(&app, &admin_token, out_of_scope_grant, StatusCode::CONFLICT).await;

    let check_a = json!({"subject": subject, "orgId": org, "permission": "shiku:sample.read", "target": space_a});
    decision(&app, &shiku_token, check_a.clone(), true).await;
    let mut check_b = check_a.clone();
    check_b["target"] = space_b.clone();
    decision(&app, &shiku_token, check_b, false).await;
    let (status, body) = request(
        &app,
        "POST",
        "/v1/authorization/batch-check",
        &shiku_token,
        json!({"subject": subject, "orgId": org, "checks": [
            {"permission": "shiku:sample.read", "target": space_b},
            {"permission": "shiku:sample.read", "target": space_a}
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[0]["allowed"], false);
    assert_eq!(body[1]["allowed"], true);

    assert_eq!(
        request(&app, "POST", CHECK, &reports_token, check_a.clone())
            .await
            .0,
        forbidden
    );
    assert_eq!(
        request(&app, "POST", CHECK, &wrong_subject, check_a.clone())
            .await
            .0,
        forbidden
    );
    assert_eq!(
        request(&app, "POST", CHECK, &admin_token, check_a.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let mut check_other = check_a.clone();
    check_other["orgId"] = json!("lab-b");
    assert_eq!(
        request(&app, "POST", CHECK, &shiku_token, check_other)
            .await
            .0,
        forbidden
    );

    let id_token = idp.sign(&json!({"iss": idp.issuer, "sub": "shiku-worker", "azp": "shiku-query",
        "aud": QUERY_AUD, "scope": "authz.check", "typ": "ID", "exp": chrono::Utc::now().timestamp() + 300}));
    assert_eq!(
        request(&app, "POST", CHECK, &id_token, check_a.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let mut reports_check = check_a.clone();
    reports_check["permission"] = json!("reports:dashboard.read");
    decision(&app, &reports_token, reports_check, false).await;

    command(&app, &manager_token, json!({"operation": "revoke_binding", "orgId": org, "appId": "shiku", "bindingId": binding}), ok).await;
    decision(&app, &shiku_token, check_a.clone(), false).await;
    command(&app, &manager_token, grant.clone(), ok).await;
    decision(&app, &shiku_token, check_a.clone(), false).await;

    let mut org_grant = grant;
    org_grant["binding"]["id"] = json!(Uuid::new_v4());
    org_grant["binding"]["scope"] = json!({"type": "organization"});
    command(&app, &admin_token, org_grant, ok).await;
    decision(&app, &shiku_token, check_a.clone(), true).await;
    for enabled in [false, true] {
        command(&app, &admin_token, json!({"operation": "set_member", "orgId": org, "principalId": user, "enabled": enabled}), ok).await;
        decision(&app, &shiku_token, check_a.clone(), false).await;
    }
    let (status, body) = request(
        &app,
        "GET",
        "/v1/admin/audit?orgId=lab-a",
        &admin_token,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["action"] == "revoke_binding")
    );
}
