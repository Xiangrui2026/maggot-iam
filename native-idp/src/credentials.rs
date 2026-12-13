use super::*;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use hmac::{Hmac, Mac};
pub fn otp(key: &[u8], step: i64) -> String {
    let mut h = Hmac::<sha1::Sha1>::new_from_slice(key).expect("HMAC key");
    h.update(&step.to_be_bytes());
    let bytes = h.finalize().into_bytes();
    let offset = (bytes[19] & 15) as usize;
    let n = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fffffff;
    format!("{:06}", n % 1_000_000)
}
pub async fn password(p: &App, plain: String, encoded: Option<String>) -> Result<String> {
    check(!plain.is_empty() && plain.len() <= 1024)?;
    let permit = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        p.workers.clone().acquire_owned(),
    )
    .await
    .map_err(|_| Error("slow_down"))?
    .map_err(|_| Error("slow_down"))?;
    tokio::task::spawn_blocking(move || {
        let _guard = permit;
        let argon = Argon2::default();
        match encoded {
            Some(s) => {
                let h = PasswordHash::new(&s).map_err(|_| Error("access_denied"))?;
                argon
                    .verify_password(plain.as_bytes(), &h)
                    .map_err(|_| Error("access_denied"))?;
                Ok(s)
            }
            None => {
                check(plain.chars().count() >= 12)?;
                argon
                    .hash_password(plain.as_bytes(), &SaltString::generate(&mut OsRng))
                    .map(|v| v.to_string())
                    .map_err(|_| Error("server_error"))
            }
        }
    })
    .await
    .map_err(|_| Error("server_error"))?
}
pub async fn throttle(p: &App, key: &str, max: i32) -> Result<()> {
    let count:i32=sqlx::query_scalar("INSERT INTO native_limits AS l VALUES($1,1,$2+60) ON CONFLICT(name) DO UPDATE SET total=CASE WHEN l.deadline<=$2 THEN 1 ELSE l.total+1 END,deadline=CASE WHEN l.deadline<=$2 THEN $2+60 ELSE l.deadline END RETURNING total")
 .bind(hash(key)).bind(now()).fetch_one(&p.db).await?;
    if count > max {
        return Err(Error("slow_down"));
    }
    Ok(())
}
