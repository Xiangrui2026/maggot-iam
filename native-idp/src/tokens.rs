use super::*;
use browser::Request;
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Exchange {
    grant_type: String,
    client_id: String,
    client_secret: Option<String>,
    scope: Option<String>,
    code: String,
    code_verifier: String,
    redirect_uri: String,
    refresh_token: String,
}
pub fn sign(p: &App, claims: Value) -> Result<String> {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(p.kid.clone());
    jsonwebtoken::encode(&header, &claims, &p.sign).map_err(|_| Error("server_error"))
}
fn basic(s: &str) -> Result<String> {
    let bytes = STANDARD.decode(s).map_err(|_| Error("invalid_client"))?;
    String::from_utf8(bytes).map_err(|_| Error("invalid_client"))
}
fn profile(mut v: Value, scope: &str, name: &str, email: Option<&str>, verified: bool) -> Value {
    for s in scope.split_ascii_whitespace() {
        match s {
            "profile" => v["preferred_username"] = json!(name),
            "email" => {
                if let Some(addr) = email {
                    v["email"] = json!(addr);
                    v["email_verified"] = json!(verified)
                }
            }
            _ => {}
        }
    }
    v
}
#[derive(sqlx::FromRow)]
struct Identity {
    sub: String,
    username: String,
    email: Option<String>,
    verified: bool,
    sid: Uuid,
    started: i64,
    deadline: i64,
    acr: String,
    data: Value,
}
pub async fn token(
    State(p): State<App>,
    h: HeaderMap,
    Form(mut f): Form<Exchange>,
) -> Result<Json<Value>> {
    if let Some(v) = h.get(header::AUTHORIZATION) {
        check(f.client_secret.is_none())?;
        let text = basic(
            v.to_str()
                .ok()
                .and_then(|s| s.strip_prefix("Basic "))
                .ok_or(Error("invalid_client"))?,
        )?;
        let (id, secret) = text.split_once(':').ok_or(Error("invalid_client"))?;
        let decode = |encoded: &str| -> Result<String> {
            check(!encoded.contains('&'))?;
            url::form_urlencoded::parse(format!("v={encoded}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .ok_or(Error("invalid_client"))
        };
        let id = decode(id)?;
        check(f.client_id.is_empty() || f.client_id == id)?;
        f.client_id = id;
        f.client_secret = Some(decode(secret)?);
    }
    let id = &f.client_id;
    let client = p.clients.get(id).ok_or(Error("invalid_client"))?;
    match (&client.secret_hash, &f.client_secret) {
        (None, None) => {}
        (Some(expected), Some(s)) if equal(expected, &hash(s)) => {}
        _ => return Err(Error("invalid_client")),
    }
    let t = now();
    if f.grant_type == "client_credentials" {
        let sub = client
            .service_sub
            .as_ref()
            .ok_or(Error("unauthorized_client"))?;
        if matches!(id.as_str(), directory::READ | directory::WRITE) {
            check(f.scope.is_none())?;
            let jwt = sign(
                &p,
                json!({"iss":p.issuer,"sub":sub,"azp":id,"aud":directory::AUD,"typ":"Bearer","iat":t,"exp":t+120,"jti":random()}),
            )?;
            return Ok(Json(
                json!({"access_token":jwt,"token_type":"Bearer","expires_in":120}),
            ));
        }
        let scope = f.scope.unwrap_or_else(|| "authz.check".into());
        if scope.trim().is_empty()
            || !scope
                .split_ascii_whitespace()
                .all(|s| client.service_scopes.iter().any(|v| v == s))
        {
            return Err(Error("invalid_scope"));
        }
        let jwt = sign(
            &p,
            json!({"iss":p.issuer,"sub":sub,"azp":id,"aud":"maggot-authz-api","scope":scope,"typ":"Bearer","iat":t,"exp":t+300,"jti":random()}),
        )?;
        return Ok(Json(
            json!({"access_token":jwt,"token_type":"Bearer","expires_in":300,"scope":scope}),
        ));
    }
    let (kind, raw) = match f.grant_type.as_str() {
        "authorization_code" => ("code", &f.code),
        "refresh_token" => ("refresh", &f.refresh_token),
        _ => return Err(Error("unsupported_grant_type")),
    };
    let mut tx = p.db.begin().await?;
    let user:Identity=sqlx::query_as("WITH used AS (DELETE FROM native_grants WHERE hash=$1 AND client=$2 AND kind=$3 AND deadline>$4 RETURNING sid,data)
 SELECT sub,username,email,verified,sid,started,deadline,acr,data FROM used JOIN native_sessions USING(sid) JOIN native_users USING(sub) WHERE enabled AND deadline>$4 FOR SHARE OF native_sessions,native_users")
 .bind(hash(raw)).bind(id).bind(kind).bind(t).fetch_optional(&mut *tx).await?.ok_or(Error("invalid_grant"))?;
    let q: Request =
        serde_json::from_value(user.data.clone()).map_err(|_| Error("server_error"))?;
    if kind == "code"
        && (!(43..=128).contains(&f.code_verifier.len())
            || !f
                .code_verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            || !equal(&q.code_challenge, &hash(&f.code_verifier))
            || q.redirect_uri != f.redirect_uri)
    {
        return Err(Error("invalid_grant"));
    }
    if kind == "refresh" && f.scope.as_ref().is_some_and(|s| *s != q.scope) {
        return Err(Error("invalid_scope"));
    }
    let exp = user.deadline.min(t + 300);
    let mut base = json!({"iss":p.issuer,"sub":user.sub,"aud":id,"azp":id,"sid":user.sid,"auth_time":user.started,"acr":user.acr,"iat":t,"exp":exp,"typ":"ID","jti":random()});
    let mut access = base.clone();
    access["typ"] = json!("Bearer");
    access["jti"] = json!(random());
    let mut scope = q.scope;
    if client.admin {
        check(user.acr == "2")?;
        access["aud"] = json!("maggot-admin-api");
        if !scope.split_whitespace().any(|v| v == "iam.admin") {
            scope.push_str(" iam.admin")
        }
    }
    access["scope"] = json!(scope);
    if let Some(nonce) = q.nonce {
        base["nonce"] = json!(nonce)
    }
    if id == "maggot-web" {
        base["iam_session_expires_at"] = json!(user.deadline)
    }
    let id_token = sign(
        &p,
        profile(
            base,
            &scope,
            &user.username,
            user.email.as_deref(),
            user.verified,
        ),
    )?;
    let access_token = sign(&p, access)?;
    let refresh = random();
    sqlx::query("INSERT INTO native_grants VALUES($1,'refresh',$2,$3,$4,$5)")
        .bind(hash(&refresh))
        .bind(id)
        .bind(user.sid)
        .bind(user.data)
        .bind(user.deadline)
        .execute(&mut *tx)
        .await?;
    if client.backchannel.is_some() {
        sqlx::query("INSERT INTO native_parties VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(user.sid)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(Json(
        json!({"access_token":access_token,"id_token":id_token,"token_type":"Bearer","expires_in":exp-t,"refresh_token":refresh,"refresh_expires_in":user.deadline-t,"scope":scope}),
    ))
}
pub async fn info(State(p): State<App>, h: HeaderMap) -> Result<Json<Value>> {
    let jwt = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(Error("invalid_token"))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.set_issuer(&[&p.issuer]);
    validation.set_audience(&p.clients.keys().map(String::as_str).collect::<Vec<_>>());
    let v = jsonwebtoken::decode::<Value>(jwt, &p.verify, &validation)
        .map_err(|_| Error("invalid_token"))?
        .claims;
    let sid: Uuid = serde_json::from_value(v["sid"].clone()).map_err(|_| Error("invalid_token"))?;
    if v["typ"] != "Bearer" {
        return Err(Error("invalid_token"));
    }
    let (name,email,verified):(String,Option<String>,bool)=sqlx::query_as("SELECT username,email,verified FROM native_sessions JOIN native_users USING(sub) WHERE sid=$1 AND sub=$2 AND deadline>$3 AND enabled").bind(sid).bind(v["sub"].as_str()).bind(now()).fetch_optional(&p.db).await?.ok_or(Error("invalid_token"))?;
    Ok(Json(profile(
        json!({"sub":v["sub"]}),
        v["scope"].as_str().unwrap_or(""),
        &name,
        email.as_deref(),
        verified,
    )))
}
