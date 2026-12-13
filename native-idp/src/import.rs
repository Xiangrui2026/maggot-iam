use super::*;
use anyhow::{Context, ensure};
use base64::engine::general_purpose::STANDARD_NO_PAD;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    id: String,
    username: String,
    first_name: Option<String>,
    last_name: Option<String>,
    #[serde(default)]
    attributes: Value,
    enabled: bool,
    email: Option<String>,
    email_verified: bool,
    created_timestamp: i64,
    #[serde(default)]
    required_actions: Vec<String>,
    credentials: Vec<Credential>,
    federation_link: Option<String>,
    service_account_client_id: Option<String>,
    #[serde(default)]
    federated_identities: Vec<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Credential {
    #[serde(rename = "type")]
    kind: String,
    credential_data: String,
    secret_data: String,
    #[serde(default)]
    temporary: bool,
}
fn password(meta: &Value, secret: &Value) -> anyhow::Result<String> {
    let a = &meta["additionalParameters"];
    ensure!(
        meta["algorithm"] == "argon2"
            && meta["hashIterations"] == 5
            && a["type"] == json!(["id"])
            && a["version"] == json!(["1.3"])
            && a["hashLength"] == json!(["32"])
            && a["parallelism"] == json!(["1"])
            && a["memory"] == json!(["7168"]),
        "unsupported password policy"
    );
    let salt = STANDARD.decode(secret["salt"].as_str().context("salt missing")?)?;
    let digest = STANDARD.decode(secret["value"].as_str().context("hash missing")?)?;
    ensure!((8..=48).contains(&salt.len()) && digest.len() == 32);
    let phc = format!(
        "$argon2id$v=19$m=7168,t=5,p=1${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(digest)
    );
    ensure!(argon2::PasswordHash::new(&phc).is_ok());
    Ok(phc)
}
fn otp(meta: &Value, secret: &Value) -> anyhow::Result<Vec<u8>> {
    ensure!(
        meta["subType"] == "totp"
            && meta["algorithm"] == "HmacSHA1"
            && meta["period"] == 30
            && meta["digits"] == 6,
        "unsupported OTP policy"
    );
    let s = secret["value"].as_str().context("OTP missing")?;
    let v = match &meta["secretEncoding"] {
        Value::Null => s.as_bytes().to_vec(),
        Value::String(v) if v == "BASE32" => {
            data_encoding::BASE32_NOPAD.decode(s.trim_end_matches('=').as_bytes())?
        }
        _ => anyhow::bail!("unsupported OTP encoding"),
    };
    ensure!((16..=128).contains(&v.len()));
    Ok(v)
}
// Pre-filtered, realm-specific test export only. A single unsupported record aborts the batch.
pub async fn load(db: &PgPool, vault: &vault::Vault, bytes: &[u8]) -> anyhow::Result<usize> {
    let records: Vec<Record> =
        serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid fixture format"))?;
    let count = records.len();
    ensure!(count > 0);
    let mut tx = db.begin().await?;
    sqlx::query("LOCK TABLE native_users IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    ensure!(
        sqlx::query_scalar::<_, bool>("SELECT NOT EXISTS(SELECT 1 FROM native_users)")
            .fetch_one(&mut *tx)
            .await?,
        "rehearsal database already populated"
    );
    for r in records {
        ensure!(
            r.service_account_client_id.is_none()
                && r.federation_link.is_none()
                && r.federated_identities.is_empty()
        );
        ensure!(
            !r.id.is_empty()
                && !r.username.is_empty()
                && !r.username.contains('@')
                && r.id.len() <= 255
                && r.username.len() <= 255
        );
        ensure!(
            r.required_actions.iter().all(|v| v == "CONFIGURE_TOTP"),
            "unknown required action"
        );
        let mut phc = None;
        let mut key = None;
        for c in r.credentials {
            ensure!(!c.temporary);
            let meta: Value = serde_json::from_str(&c.credential_data)
                .map_err(|_| anyhow::anyhow!("invalid metadata"))?;
            let secret: Value = serde_json::from_str(&c.secret_data)
                .map_err(|_| anyhow::anyhow!("invalid credential"))?;
            match c.kind.as_str() {
                "password" if phc.is_none() => phc = Some(password(&meta, &secret)?),
                "otp" if key.is_none() => {
                    key = Some(
                        vault
                            .seal(&r.id, &otp(&meta, &secret)?)
                            .map_err(|_| anyhow::anyhow!("OTP protection failed"))?,
                    )
                }
                _ => anyhow::bail!("unsupported credential set"),
            }
        }
        sqlx::query("INSERT INTO native_users(sub,username,email,verified,enabled,password_hash,otp,created,require_otp,first_name,last_name,attributes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)").bind(r.id).bind(r.username).bind(r.email).bind(r.email_verified).bind(r.enabled).bind(phc.context("missing password")?).bind(key).bind(r.created_timestamp).bind(!r.required_actions.is_empty()).bind(r.first_name).bind(r.last_name).bind(r.attributes).execute(&mut *tx).await.map_err(|_|anyhow::anyhow!("fixture insert failed"))?;
    }
    tx.commit().await?;
    Ok(count)
}
