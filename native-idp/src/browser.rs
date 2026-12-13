use super::*;
use credentials::{otp, password, throttle};
#[derive(Serialize, Deserialize)]
pub struct Request {
    pub client_id: String,
    pub redirect_uri: String,
    response_type: String,
    pub scope: String,
    state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    code_challenge_method: String,
    prompt: Option<String>,
    acr_values: Option<String>,
    claims: Option<String>,
    max_age: Option<u32>,
    kc_action: Option<String>,
}
impl Request {
    fn strong(&self, p: &App) -> bool {
        p.clients[&self.client_id].admin
            || self.acr_values.as_deref() == Some("2")
            || self.claims.is_some()
    }
}
pub fn cookie(h: &HeaderMap, key: &str) -> String {
    h.get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .filter_map(|v| v.trim().split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.to_owned())
        .unwrap_or_default()
}
pub fn set(mut r: Response, key: &str, value: &str, age: i64) -> Response {
    r.headers_mut().append(
        header::SET_COOKIE,
        format!("{key}={value}; HttpOnly; SameSite=Lax; Path={REALM}; Max-Age={age}")
            .parse()
            .unwrap(),
    );
    r
}
pub fn page(title: &str, hidden: &str, fields: &str) -> Response {
    Html(format!(r#"<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} · Maggot IAM</title>
 <style>body{{background:#f4f6fb;color:#15223b;font:16px system-ui;margin:10vh auto;padding:20px;max-width:390px}}form{{display:grid;gap:16px;background:white;padding:30px;border-radius:18px;box-shadow:0 10px 40px #23335a12}}input,button{{padding:12px;border-radius:8px;border:1px solid #ccd4df;font:inherit}}button{{background:#2345bc;color:white}}small{{color:#466096}}</style>
 <form method="post"><small>MAGGOT IAM</small><h2>{title}</h2>{hidden}{fields}<button>{title}</button></form></html>"#)).into_response()
}
async fn issue(p: &App, q: &Request, sid: Uuid) -> Result<Response> {
    let code = random();
    sqlx::query("INSERT INTO native_grants VALUES($1,'code',$2,$3,$4,$5)")
        .bind(hash(&code))
        .bind(&q.client_id)
        .bind(sid)
        .bind(sqlx::types::Json(q))
        .bind(now() + 60)
        .execute(&p.db)
        .await?;
    let mut url = Url::parse(&q.redirect_uri).map_err(|_| Error("invalid_request"))?;
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("iss", &p.issuer);
    if let Some(state) = &q.state {
        url.query_pairs_mut().append_pair("state", state);
    }
    Ok(Redirect::to(url.as_str()).into_response())
}
pub async fn auth(
    State(p): State<App>,
    h: HeaderMap,
    Query(q): Query<Request>,
) -> Result<Response> {
    let c = p.clients.get(&q.client_id).ok_or(Error("invalid_client"))?;
    check(
        c.redirects.contains(&q.redirect_uri)
            && q.response_type == "code"
            && q.code_challenge_method == "S256"
            && B64.decode(&q.code_challenge).is_ok_and(|b| b.len() == 32),
    )?;
    check(
        matches!(
            q.prompt.as_deref(),
            None | Some("login" | "create" | "none")
        ) && matches!(q.acr_values.as_deref(), None | Some("1" | "2")),
    )?;
    check(
        q.scope.split_ascii_whitespace().any(|s| s == "openid")
            && q.scope.split_ascii_whitespace().all(|s| {
                s == "openid"
                    || c.browser_scopes.iter().any(|v| v == s)
                    || (c.admin && s == "iam.admin")
            }),
    )?;
    check(q.kc_action.is_none() || q.client_id == "maggot-web")?;
    check(matches!(
        q.kc_action.as_deref(),
        None | Some("CONFIGURE_TOTP" | "UPDATE_PASSWORD" | "UPDATE_EMAIL")
    ))?;
    throttle(&p, "flows", 180).await?;
    if q.kc_action.is_none()
        && !matches!(q.prompt.as_deref(), Some("login" | "create"))
        && q.max_age != Some(0)
    {
        let existing:Option<Uuid>=sqlx::query_scalar("SELECT sid FROM native_sessions JOIN native_users USING(sub) WHERE hash=$1 AND enabled AND (NOT require_otp OR otp IS NOT NULL) AND deadline>$2 AND (acr='2' OR NOT $3) AND started >= $4")
 .bind(hash(&cookie(&h,"native_sso"))).bind(now()).bind(q.strong(&p)).bind(now()-i64::from(q.max_age.unwrap_or(u32::MAX))).fetch_optional(&p.db).await?;
        if let Some(sid) = existing {
            return issue(&p, &q, sid).await;
        }
    }
    if q.prompt.as_deref() == Some("none") {
        return Err(Error("login_required"));
    }
    let flow = random();
    let binding = random();
    let setup = if q.kc_action.as_deref() == Some("CONFIGURE_TOTP") {
        let mut b = [0; 20];
        OsRng.fill_bytes(&mut b);
        Some(data_encoding::BASE32_NOPAD.encode(&b))
    } else {
        None
    };
    sqlx::query("INSERT INTO native_flows VALUES($1,$2,$3,$4)")
        .bind(hash(&flow))
        .bind(hash(&binding))
        .bind(json!([
            q,
            setup
                .as_ref()
                .map(|v| p
                    .vault
                    .seal(&format!("flow/{flow}"), v.as_bytes())
                    .map(|b| B64.encode(b)))
                .transpose()?
        ]))
        .bind(now() + 300)
        .execute(&p.db)
        .await?;
    let register = q.prompt.as_deref() == Some("create");
    let mut fields = String::from(
        r#"<input name="username" placeholder="用户名" autocomplete="username" required><input type="password" name="password" placeholder="密码（至少 12 位）" required>"#,
    );
    if register {
        fields.push_str("<small>密码至少 12 位，姓名和双因素验证可以稍后设置。</small>");
    }
    if !register {
        fields.push_str(r#"<input name="otp" inputmode="numeric" autocomplete="one-time-code" placeholder="已开启双因素验证时填写动态码">"#);
    }
    let title = match q.kc_action.as_deref() {
        Some("UPDATE_PASSWORD") => {
            fields.push_str(r#"<input name="new_password" type="password" autocomplete="new-password" placeholder="新密码" required>"#);
            "更改密码"
        }
        Some("UPDATE_EMAIL") => {
            fields.push_str(r#"<input name="email" type="email" placeholder="新邮箱" required>"#);
            "修改邮箱"
        }
        Some("CONFIGURE_TOTP") => {
            fields.push_str(&format!(r#"<span>请在验证器中手动添加密钥</span><code>{}</code><input name="new_otp" placeholder="新验证器动态码" required>"#,setup.unwrap()));
            "绑定验证器"
        }
        _ if register => "注册",
        _ => "登录",
    };
    fields.push_str(r#"<label><input name="rememberMe" type="checkbox"> 信任此设备（5 天，未勾选为 30 分钟）</label>"#);
    Ok(set(
        page(
            title,
            &format!(r#"<input type="hidden" name="flow" value="{flow}">"#),
            &fields,
        ),
        "native_flow",
        &binding,
        300,
    ))
}
#[derive(Deserialize)]
pub struct Login {
    flow: String,
    username: String,
    password: String,
    otp: Option<String>,
    new_password: Option<String>,
    email: Option<String>,
    new_otp: Option<String>,
    #[serde(rename = "rememberMe")]
    trusted: Option<String>,
}
pub async fn login(State(p): State<App>, h: HeaderMap, Form(f): Form<Login>) -> Response {
    match authenticate(p, h, f).await {
        Ok(response) => response,
        Err(error) => {
            let message = match error.0 {
                "slow_down" => "请求过于频繁，请稍后再试。",
                "server_error" => "暂时无法完成登录，请稍后再试。",
                "interaction_required" => "请先在 IAM 账号中心完成双因素验证设置。",
                _ => "请检查用户名、密码和动态码。若验证码已经用过，请等待下一组。",
            };
            let status = error.into_response().status();
            (status, Html(format!(r#"<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>登录未完成 · Maggot IAM</title><main style="font:16px system-ui;max-width:380px;margin:15vh auto;padding:24px"><h2>登录未完成</h2><p>{message}</p><p>请从原应用重新发起登录。</p><a href="/">返回 IAM 账号中心</a></main>"#))).into_response()
        }
    }
}
async fn authenticate(p: App, h: HeaderMap, f: Login) -> Result<Response> {
    check(h.get("origin").and_then(|s| s.to_str().ok()) == p.issuer.strip_suffix(REALM))?;
    let raw: Value = sqlx::query_scalar(
        "DELETE FROM native_flows WHERE hash=$1 AND binding=$2 AND deadline>$3 RETURNING data",
    )
    .bind(hash(&f.flow))
    .bind(hash(&cookie(&h, "native_flow")))
    .bind(now())
    .fetch_optional(&p.db)
    .await?
    .ok_or(Error("invalid_request"))?;
    let (q, setup): (Request, Option<String>) =
        serde_json::from_value(raw).map_err(|_| Error("invalid_request"))?;
    check(!f.username.is_empty() && f.username.len() <= 255)?;
    let attempt_key = format!("login:{}", f.username.to_lowercase());
    throttle(&p, &attempt_key, 5).await?;
    throttle(&p, "all-logins", 60).await?;
    let register = q.prompt.as_deref() == Some("create");
    let denied = Error("access_denied");
    let (sub, old, key, required): (String, Option<String>, Option<Vec<u8>>, bool) = if register {
        check(
            q.kc_action.is_none()
                && !q.strong(&p)
                && f.username
                    .chars()
                    .all(|c| c.is_alphanumeric() || "-_.".contains(c)),
        )?;
        (Uuid::new_v4().to_string(), None, None, false)
    } else {
        sqlx::query_as("SELECT sub,password_hash,otp,require_otp FROM native_users WHERE enabled AND (lower(username)=lower($1) OR lower(email)=lower($1))").bind(&f.username).fetch_optional(&p.db).await?.ok_or(denied)?
    };
    let verified = password(&p, f.password, old).await?;
    let step = now() / 30;
    if let Some(k) = &key {
        if !equal(
            &otp(&p.vault.open(&sub, k)?, step),
            f.otp.as_deref().unwrap_or(""),
        ) {
            return Err(Error("access_denied"));
        }
    } else if q.strong(&p) || required {
        if !required {
            return Err(Error("access_denied"));
        }
        if q.kc_action.as_deref() != Some("CONFIGURE_TOTP") {
            if q.client_id != "maggot-web" {
                return Err(Error("interaction_required"));
            }
            let mut enrollment = q;
            enrollment.kc_action = Some("CONFIGURE_TOTP".into());
            return auth(State(p), h, Query(enrollment)).await;
        }
    }
    let mut updated = verified.clone();
    let mut email = None;
    let mut secret = key.clone();
    match q.kc_action.as_deref() {
        Some("UPDATE_PASSWORD") => {
            updated = password(&p, f.new_password.unwrap_or_default(), None).await?
        }
        Some("UPDATE_EMAIL") => {
            let v = f.email.unwrap_or_default();
            check(
                v.len() <= 254
                    && !v.chars().any(char::is_whitespace)
                    && v.split_once('@')
                        .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@')),
            )?;
            email = Some(v)
        }
        Some("CONFIGURE_TOTP") => {
            let k = data_encoding::BASE32_NOPAD
                .decode(
                    &p.vault.open(
                        &format!("flow/{}", f.flow),
                        &B64.decode(setup.unwrap_or_default())
                            .map_err(|_| Error("invalid_request"))?,
                    )?,
                )
                .map_err(|_| Error("invalid_request"))?;
            check(k.len() == 20 && equal(&otp(&k, step), f.new_otp.as_deref().unwrap_or("")))?;
            secret = Some(p.vault.seal(&sub, &k)?)
        }
        _ => {}
    }
    let mut tx = p.db.begin().await?;
    if register {
        sqlx::query("INSERT INTO native_users(sub,username,password_hash) VALUES($1,$2,$3)")
            .bind(&sub)
            .bind(&f.username)
            .bind(verified)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error("access_denied"))?;
    } else {
        let count=sqlx::query("UPDATE native_users SET password_hash=$2,email=coalesce($3,email),verified=CASE WHEN $3 IS NULL THEN verified ELSE false END,otp=$4,last_step=CASE WHEN $4 IS NULL THEN -1 ELSE $5 END WHERE sub=$1 AND enabled AND password_hash=$6 AND otp IS NOT DISTINCT FROM $7 AND last_step<$5")
 .bind(&sub).bind(updated).bind(email).bind(secret).bind(step).bind(verified).bind(&key).execute(&mut *tx).await?.rows_affected();
        check(count == 1)?;
        if q.kc_action.is_some() {
            sqlx::query("DELETE FROM native_sessions WHERE sub=$1")
                .bind(&sub)
                .execute(&mut *tx)
                .await?;
        }
    }
    let sid = Uuid::new_v4();
    let token = random();
    let age = if f.trusted.is_some() { 432000i64 } else { 1800 };
    let start = now();
    sqlx::query("INSERT INTO native_sessions VALUES($1,$2,$3,$4,$5,$6)")
        .bind(hash(&token))
        .bind(sid)
        .bind(&sub)
        .bind(
            if key.is_some() || q.kc_action.as_deref() == Some("CONFIGURE_TOTP") {
                "2"
            } else {
                "1"
            },
        )
        .bind(start)
        .bind(start + age)
        .execute(&mut *tx)
        .await?;
    // Only a completed login clears its failure budget. Keep the aggregate limit.
    sqlx::query("DELETE FROM native_limits WHERE name=$1")
        .bind(hash(&attempt_key))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(set(
        set(issue(&p, &q, sid).await?, "native_sso", &token, age),
        "native_flow",
        "",
        0,
    ))
}
#[derive(Deserialize)]
pub struct Logout {
    client_id: String,
    post_logout_redirect_uri: String,
}
pub async fn logout() -> Response {
    page("确认退出单点登录", "", "").into_response()
}
pub async fn end(State(p): State<App>, h: HeaderMap, Query(q): Query<Logout>) -> Result<Response> {
    check(
        h.get("origin").and_then(|s| s.to_str().ok()) == p.issuer.strip_suffix(REALM)
            && p.clients
                .get(&q.client_id)
                .is_some_and(|c| c.logout.contains(&q.post_logout_redirect_uri)),
    )?;
    sqlx::query("DELETE FROM native_sessions WHERE hash=$1")
        .bind(hash(&cookie(&h, "native_sso")))
        .execute(&p.db)
        .await?;
    Ok(set(
        Redirect::to(&q.post_logout_redirect_uri).into_response(),
        "native_sso",
        "",
        0,
    ))
}
