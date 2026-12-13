use super::*;
use browser::{cookie, set};
pub fn routes() -> Router<App> {
    Router::new().route(
        "/account/account-security/signing-in",
        get(manage).post(remove),
    )
}
async fn manage(State(p): State<App>, h: HeaderMap) -> Result<Response> {
    let row:Option<(bool,bool)>=sqlx::query_as("SELECT otp IS NOT NULL,require_otp FROM native_sessions JOIN native_users USING(sub) WHERE enabled AND hash=$1 AND deadline>$2")
 .bind(hash(&cookie(&h,"native_sso"))).bind(now()).fetch_optional(&p.db).await?;
    let back = r#"<p class="switch"><a href="/">返回账号中心</a></p>"#;
    match row {
        None => Ok(Redirect::to("/login").into_response()),
        Some((false, _)) => Ok(ui::shell(
            "双因素验证",
            "尚未绑定验证器。",
            &format!(r#"<p><a href="/security/totp">添加验证器</a></p>{back}"#),
        )),
        Some((true, true)) => Ok(ui::shell(
            "双因素验证",
            "此账号要求使用双因素验证。",
            &format!(r#"<p><a href="/security/totp">更换验证器</a></p>{back}"#),
        )),
        Some((true, false)) => Ok(confirm_form(false, "").0),
    }
}
fn confirm_form(otp: bool, error: &str) -> (Response, String) {
    let csrf = random();
    let (fields, description, submit) = if otp {
        (
            ui::pin("otp"),
            "输入当前验证器的动态码。移除后需要重新登录。",
            "确认移除",
        )
    } else {
        (
            ui::pass("password", "当前密码", false),
            "移除验证器前，请先确认账号密码。",
            "继续",
        )
    };
    let fields = format!(r#"<input type="hidden" name="csrf" value="{csrf}">{fields}"#);
    (
        set(
            ui::form(
                "移除验证器",
                description,
                &fields,
                submit,
                r#"<a href="/security/totp">更换验证器</a> · <a href="/">取消</a>"#,
                error,
            ),
            "native_remove",
            &csrf,
            300,
        ),
        csrf,
    )
}
#[derive(Deserialize, Default)]
#[serde(default)]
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
    let (sub,verified,key):(String,String,Vec<u8>)=sqlx::query_as("SELECT sub,password_hash,otp FROM native_sessions JOIN native_users USING(sub) WHERE hash=$1 AND deadline>$2 AND enabled AND NOT require_otp AND otp IS NOT NULL").bind(&session).bind(now()).fetch_optional(&p.db).await?.ok_or(Error("access_denied"))?;
    let fingerprint = hash(&json!([session, sub, verified, key]).to_string());
    let step = now() / 30;
    let retry = if !f.password.is_empty() {
        credentials::throttle(&p, &format!("remove:{sub}"), 5).await?;
        if credentials::password(&p, f.password, Some(verified.clone()))
            .await
            .is_err()
        {
            return Ok(confirm_form(false, "无法验证当前密码，请重试。").0);
        }
        Some(("", now() + 300))
    } else {
        let deadline:i64=sqlx::query_scalar("DELETE FROM native_flows WHERE hash=$1 AND binding=$2 AND deadline>$3 RETURNING deadline").bind(hash(&format!("remove/{}",f.csrf))).bind(&fingerprint).bind(now()).fetch_optional(&p.db).await?.ok_or(Error("invalid_request"))?;
        credentials::throttle(&p, &format!("otp:{sub}"), 5).await?;
        if equal(&credentials::otp(&p.vault.open(&sub, &key)?, step), &f.otp) {
            None
        } else {
            Some(("动态码不正确，请重试。", deadline))
        }
    };
    if let Some((message, deadline)) = retry {
        let (response, csrf) = confirm_form(true, message);
        sqlx::query("INSERT INTO native_flows VALUES($1,$2,'null'::jsonb,$3)")
            .bind(hash(&format!("remove/{csrf}")))
            .bind(fingerprint)
            .bind(deadline)
            .execute(&p.db)
            .await?;
        return Ok(response);
    }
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
