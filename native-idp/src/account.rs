use super::*;
use browser::{cookie, page, set};
pub fn routes() -> Router<App> {
    Router::new().route(
        "/account/account-security/signing-in",
        get(manage).post(remove),
    )
}
async fn manage(State(p): State<App>, h: HeaderMap) -> Result<Response> {
    let row:Option<(bool,bool)>=sqlx::query_as("SELECT otp IS NOT NULL,require_otp FROM native_sessions JOIN native_users USING(sub) WHERE enabled AND hash=$1 AND deadline>$2")
 .bind(hash(&cookie(&h,"native_sso"))).bind(now()).fetch_optional(&p.db).await?;
    match row{
 None=>Ok(Redirect::to("/login").into_response()),
 Some((false,_))=>Ok(Html("<meta charset=utf-8><p>未绑定验证器</p><a href='/security/totp'>添加验证器</a>").into_response()),
 Some((true,true))=>Ok(Html("<meta charset=utf-8><p>此账号要求双因素验证</p><a href='/security/totp'>更换验证器</a>").into_response()),
 Some((true,false))=>{
 let csrf=random();
 Ok(set(page("移除验证器",&format!(r#"<input name="csrf" type="hidden" value="{csrf}">"#),
 r#"<p>移除后将结束当前单点登录会话。</p><a href="/security/totp">更换验证器</a><input type="password" name="password" placeholder="当前密码" required><input name="otp" placeholder="当前动态码" required>"#),"native_remove",&csrf,300))
 }
 }
}
#[derive(Deserialize)]
struct Remove {
    password: String,
    otp: String,
    csrf: String,
}
async fn remove(State(p): State<App>, h: HeaderMap, Form(f): Form<Remove>) -> Result<Response> {
    check(
        h.get("origin").and_then(|s| s.to_str().ok()) == p.issuer.strip_suffix(REALM)
            && f.csrf.len() == 43
            && equal(&f.csrf, &cookie(&h, "native_remove")),
    )?;
    let session = hash(&cookie(&h, "native_sso"));
    let (sub,encoded,key):(String,String,Vec<u8>)=sqlx::query_as("SELECT sub,password_hash,otp FROM native_sessions JOIN native_users USING(sub) WHERE hash=$1 AND deadline>$2 AND enabled AND NOT require_otp AND otp IS NOT NULL").bind(&session).bind(now()).fetch_optional(&p.db).await?.ok_or(Error("access_denied"))?;
    credentials::throttle(&p, &format!("remove:{sub}"), 5).await?;
    let verified = credentials::password(&p, f.password, Some(encoded)).await?;
    let step = now() / 30;
    check(equal(
        &credentials::otp(&p.vault.open(&sub, &key)?, step),
        &f.otp,
    ))?;
    let mut tx = p.db.begin().await?;
    check(sqlx::query("UPDATE native_users SET otp=NULL,last_step=-1 WHERE sub=$1 AND enabled AND password_hash=$2 AND otp=$3 AND last_step<$4 AND NOT require_otp AND EXISTS(SELECT 1 FROM native_sessions WHERE hash=$5 AND deadline>$6 AND sub=$1)")
 .bind(&sub).bind(verified).bind(key).bind(step).bind(&session).bind(now()).execute(&mut *tx).await?.rows_affected()==1)?;
    sqlx::query("DELETE FROM native_sessions WHERE sub=$1")
        .bind(sub)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(set(
        set(
            Redirect::to("/login").into_response(),
            "native_remove",
            "",
            0,
        ),
        "native_sso",
        "",
        0,
    ))
}
