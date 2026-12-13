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
    pub prompt: Option<String>,
    acr_values: Option<String>,
    claims: Option<String>,
    max_age: Option<u32>,
    pub kc_action: Option<String>,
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
    ui::form(
        title,
        "",
        &format!("{hidden}{fields}"),
        title,
        r#"<a href="/">返回账号中心</a>"#,
        "",
    )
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

    render(&p, &q, &Step::Password, now() + 300, "", "").await
}

#[derive(Serialize, Deserialize)]
enum Step {
    Password,
    Otp(Proof),
    Action(Proof, Option<String>),
}
#[derive(Serialize, Deserialize)]
struct Proof {
    sub: String,
    fingerprint: String,
    attempt_key: String,
    trusted: bool,
    accepted_step: Option<i64>,
}
#[derive(sqlx::FromRow)]
struct Account {
    sub: String,
    password_hash: String,
    otp: Option<Vec<u8>>,
    require_otp: bool,
    last_step: i64,
}
impl Account {
    fn fingerprint(&self) -> String {
        hash(
            &json!([
                self.sub,
                self.password_hash,
                self.otp,
                self.require_otp,
                self.last_step
            ])
            .to_string(),
        )
    }
}

async fn render(
    p: &App,
    q: &Request,
    step: &Step,
    deadline: i64,
    error: &str,
    username: &str,
) -> Result<Response> {
    let flow = random();
    let binding = random();
    let age = deadline - now();
    check(age > 0)?;
    let previous = format!(r#"<a href="{}">返回登录</a>"#, ui::link(q, "login"));
    let (title,desc,fields,submit,links)=match step{
 Step::Password=>ui::first(q,!q.strong(p),username),
 Step::Otp(_)=>("双因素验证","打开验证器应用，输入当前显示的 6 位动态码。".to_owned(),ui::pin("otp"),"验证并继续",previous),
 Step::Action(_,Some(secret))=>("绑定验证器","在验证器应用中选择手动添加，输入下方密钥，再填入生成的动态码。".to_owned(),format!("<code>{secret}</code>{}",ui::pin("new_otp")),"确认绑定",previous),
 Step::Action(_,None) if q.kc_action.as_deref()==Some("UPDATE_PASSWORD")=>("更改密码","请使用至少 12 位字符的新密码。".to_owned(),ui::pass("new_password","新密码",true),"保存新密码",previous),
 Step::Action(_,None)=>("修改邮箱","输入要关联到当前账号的邮箱。".to_owned(),r#"<label>新邮箱<input name="email" type="email" autocomplete="email" placeholder="you@example.com" required></label>"#.to_owned(),"保存邮箱",previous)
 };
    // The client receives a random handle only. No password or verified identity is echoed.
    let sealed = p.vault.seal(
        &format!("flow/{flow}"),
        &serde_json::to_vec(&(q, step)).map_err(|_| Error("server_error"))?,
    )?;
    sqlx::query("INSERT INTO native_flows VALUES($1,$2,$3,$4)")
        .bind(hash(&flow))
        .bind(hash(&binding))
        .bind(json!(B64.encode(sealed)))
        .bind(deadline)
        .execute(&p.db)
        .await?;
    let fields = format!(r#"<input type="hidden" name="flow" value="{flow}">{fields}"#);
    let mut r = ui::form(title, &desc, &fields, submit, &links, error);
    if !error.is_empty() {
        *r.status_mut() = StatusCode::BAD_REQUEST;
    }
    Ok(set(r, "native_flow", &binding, age))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Login {
    flow: String,
    username: String,
    password: String,
    otp: String,
    new_password: String,
    email: String,
    new_otp: String,
    #[serde(rename = "rememberMe")]
    trusted: Option<String>,
}

pub async fn login(State(p): State<App>, h: HeaderMap, Form(f): Form<Login>) -> Response {
    match authenticate(p, h, f).await {
        Ok(r) => r,
        Err(error) => {
            let message = match error.0 {
                "slow_down" => "操作过于频繁，请稍后再试。",
                "server_error" => "暂时无法完成登录，请稍后再试。",
                "interaction_required" => "请先在账号中心完成双因素验证设置。",
                _ => "登录请求已过期或已使用，请从原应用重新登录。",
            };
            let mut r = ui::shell(
                "登录未完成",
                message,
                r#"<p class="switch"><a href="/login">重新登录 IAM</a></p>"#,
            );
            *r.status_mut() = error.into_response().status();
            r
        }
    }
}
async fn resume(p: &App, proof: &Proof) -> Result<Account> {
    let account:Account=sqlx::query_as("SELECT sub,password_hash,otp,require_otp,last_step FROM native_users WHERE enabled AND sub=$1").bind(&proof.sub).fetch_optional(&p.db).await?.ok_or(Error("invalid_request"))?;
    check(equal(&account.fingerprint(), &proof.fingerprint))?;
    Ok(account)
}
async fn authenticate(p: App, h: HeaderMap, f: Login) -> Result<Response> {
    check(h.get("origin").and_then(|s| s.to_str().ok()) == p.issuer.strip_suffix(REALM))?;
    let (data,deadline):(Value,i64)=sqlx::query_as("DELETE FROM native_flows WHERE hash=$1 AND binding=$2 AND deadline>$3 RETURNING data,deadline")
 .bind(hash(&f.flow)).bind(hash(&cookie(&h,"native_flow"))).bind(now()).fetch_optional(&p.db).await?.ok_or(Error("invalid_request"))?;
    let bytes = B64
        .decode(data.as_str().ok_or(Error("invalid_request"))?)
        .map_err(|_| Error("invalid_request"))?;
    let (mut q, stage): (Request, Step) =
        serde_json::from_slice(&p.vault.open(&format!("flow/{}", f.flow), &bytes)?)
            .map_err(|_| Error("invalid_request"))?;
    check(
        p.clients
            .get(&q.client_id)
            .is_some_and(|c| c.redirects.contains(&q.redirect_uri)),
    )?;
    let register = q.prompt.as_deref() == Some("create");
    let (account, proof, action) = match stage {
        Step::Password => {
            check(!f.username.is_empty() && f.username.len() <= 255)?;
            let attempt_key = format!("login:{}", f.username.to_lowercase());
            throttle(&p, &attempt_key, 5).await?;
            throttle(&p, "all-logins", 60).await?;
            let account = if register {
                check(q.kc_action.is_none() && !q.strong(&p))?;
                if !f
                    .username
                    .chars()
                    .all(|c| c.is_alphanumeric() || "-_.".contains(c))
                {
                    return render(
                        &p,
                        &q,
                        &Step::Password,
                        deadline,
                        "用户名只能包含文字、数字、短横线、下划线和点。",
                        &f.username,
                    )
                    .await;
                }
                if f.password.chars().count() < 12 {
                    return render(
                        &p,
                        &q,
                        &Step::Password,
                        deadline,
                        "密码至少需要 12 位字符。",
                        &f.username,
                    )
                    .await;
                }
                Account {
                    sub: Uuid::new_v4().to_string(),
                    password_hash: password(&p, f.password, None).await?,
                    otp: None,
                    require_otp: false,
                    last_step: -1,
                }
            } else {
                let row:Option<Account>=sqlx::query_as("SELECT sub,password_hash,otp,require_otp,last_step FROM native_users WHERE enabled AND (lower(username)=lower($1) OR lower(email)=lower($1))").bind(&f.username).fetch_optional(&p.db).await?;
                let denied = "账号或密码不正确，请重新输入。";
                let Some(row) = row else {
                    return render(&p, &q, &Step::Password, deadline, denied, &f.username).await;
                };
                match password(&p, f.password, Some(row.password_hash.clone())).await {
                    Ok(_) => {}
                    Err(Error("access_denied")) => {
                        return render(&p, &q, &Step::Password, deadline, denied, &f.username)
                            .await;
                    }
                    Err(e) => return Err(e),
                }
                row
            };
            let proof = Proof {
                sub: account.sub.clone(),
                fingerprint: account.fingerprint(),
                attempt_key,
                trusted: f.trusted.is_some(),
                accepted_step: None,
            };
            if account.otp.is_some() {
                return render(&p, &q, &Step::Otp(proof), deadline, "", "").await;
            }
            if q.strong(&p) || account.require_otp {
                if !account.require_otp || q.client_id != "maggot-web" {
                    return Err(Error("interaction_required"));
                }
                q.kc_action = Some("CONFIGURE_TOTP".into());
            }
            (account, proof, None)
        }
        Step::Otp(mut proof) => {
            let account = resume(&p, &proof).await?;
            throttle(&p, &format!("otp:{}", account.sub), 5).await?;
            let k = account.otp.as_ref().ok_or(Error("invalid_request"))?;
            let step = now() / 30;
            if account.last_step >= step
                || !equal(&otp(&p.vault.open(&account.sub, k)?, step), f.otp.trim())
            {
                return render(
                    &p,
                    &q,
                    &Step::Otp(proof),
                    deadline,
                    "动态码不正确或已使用，请输入最新的动态码。",
                    "",
                )
                .await;
            }
            proof.accepted_step = Some(step);
            (account, proof, None)
        }
        Step::Action(proof, setup) => {
            let account = resume(&p, &proof).await?;
            check(
                q.kc_action.is_some() && (account.otp.is_none() || proof.accepted_step.is_some()),
            )?;
            (account, proof, Some(setup))
        }
    };
    if let Some(kind) = q.kc_action.as_deref()
        && action.is_none()
    {
        let setup = if kind == "CONFIGURE_TOTP" {
            let mut b = [0; 20];
            OsRng.fill_bytes(&mut b);
            Some(data_encoding::BASE32_NOPAD.encode(&b))
        } else {
            None
        };
        return render(&p, &q, &Step::Action(proof, setup), deadline, "", "").await;
    }
    let Account {
        sub,
        password_hash: verified,
        otp: key,
        require_otp,
        last_step,
    } = account;
    let trusted = proof.trusted;
    let mut step = proof.accepted_step.unwrap_or(-1);
    let mut updated = verified.clone();
    let mut email = None;
    let mut secret = key.clone();
    match q.kc_action.as_deref() {
        Some("UPDATE_PASSWORD") => {
            if f.new_password.chars().count() < 12 {
                return render(
                    &p,
                    &q,
                    &Step::Action(proof, None),
                    deadline,
                    "新密码至少需要 12 位字符。",
                    "",
                )
                .await;
            }
            updated = password(&p, f.new_password, None).await?
        }
        Some("UPDATE_EMAIL") => {
            let v = f.email;
            if !(v.len() <= 254
                && !v.chars().any(char::is_whitespace)
                && v.split_once('@')
                    .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@')))
            {
                return render(
                    &p,
                    &q,
                    &Step::Action(proof, None),
                    deadline,
                    "请输入有效的邮箱地址。",
                    "",
                )
                .await;
            }
            email = Some(v)
        }
        Some("CONFIGURE_TOTP") => {
            let setup = action.flatten().ok_or(Error("invalid_request"))?;
            let k = data_encoding::BASE32_NOPAD
                .decode(setup.as_bytes())
                .map_err(|_| Error("invalid_request"))?;
            throttle(&p, &format!("setup:{sub}"), 5).await?;
            step = now() / 30;
            if !equal(&otp(&k, step), f.new_otp.trim()) {
                return render(
                    &p,
                    &q,
                    &Step::Action(proof, Some(setup)),
                    deadline,
                    "动态码不正确，请检查密钥与设备时间。",
                    "",
                )
                .await;
            }
            secret = Some(p.vault.seal(&sub, &k)?);
        }
        None => {}
        _ => return Err(Error("invalid_request")),
    }
    check(deadline > now())?;
    let attempt_key = proof.attempt_key;
    let mut tx = p.db.begin().await?;
    if register {
        if sqlx::query("INSERT INTO native_users(sub,username,password_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(&sub)
            .bind(&f.username)
            .bind(verified)
            .execute(&mut *tx)
            .await?.rows_affected()==0{
            tx.rollback().await?;
            return render(&p,&q,&Step::Password,deadline,"此用户名无法使用，请换一个或直接登录。",&f.username).await
        }
    } else {
        let count=sqlx::query("UPDATE native_users SET password_hash=$2,email=coalesce($3,email),verified=CASE WHEN $3 IS NULL THEN verified ELSE false END,otp=$4,last_step=CASE WHEN $4 IS NULL THEN -1 ELSE $5 END WHERE sub=$1 AND enabled AND password_hash=$6 AND otp IS NOT DISTINCT FROM $7 AND last_step=$8 AND require_otp=$9 AND ($4 IS NULL OR last_step<$5)")
 .bind(&sub).bind(updated).bind(email).bind(secret).bind(step).bind(verified).bind(&key).bind(last_step).bind(require_otp).execute(&mut *tx).await?.rows_affected();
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
    let age = if trusted { 432000i64 } else { 1800 };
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
    if key.is_some() {
        sqlx::query("DELETE FROM native_limits WHERE name=$1")
            .bind(hash(&format!("otp:{sub}")))
            .execute(&mut *tx)
            .await?;
    }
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
