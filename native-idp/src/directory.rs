use super::*;
use axum::extract::Path;
pub const READ: &str = "maggot-iam-directory";
pub const WRITE: &str = "maggot-iam-sync";
pub const AUD: &str = "native-directory";
pub fn routes() -> Router<App> {
    Router::new()
        .route("/identity/admin/realms/maggot-iam/users", get(users))
        .route(
            "/identity/admin/realms/maggot-iam/users/{sub}",
            axum::routing::put(update),
        )
        .route(
            "/identity/admin/realms/maggot-iam/users/{sub}/logout",
            post(logout),
        )
}
fn authorize(p: &App, h: &HeaderMap, id: &str) -> Result<()> {
    let raw = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(Error("invalid_token"))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[&p.issuer]);
    validation.set_audience(&[AUD]);
    validation.leeway = 0;
    let v = jsonwebtoken::decode::<Value>(raw, &p.verify, &validation)
        .map_err(|_| Error("invalid_token"))?
        .claims;
    let sub = p
        .clients
        .get(id)
        .and_then(|c| c.service_sub.as_deref())
        .ok_or(Error("invalid_token"))?;
    if v["typ"] != "Bearer" || v["azp"] != id || v["sub"] != sub || v["aud"] != AUD {
        return Err(Error("invalid_token"));
    }
    Ok(())
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Page {
    first: u32,
    max: Option<u16>,
    created_after: i64,
}
async fn users(
    State(p): State<App>,
    h: HeaderMap,
    Query(q): Query<Page>,
) -> Result<Json<Vec<Value>>> {
    authorize(&p, &h, READ)?;
    let rows=sqlx::query_scalar("SELECT jsonb_build_object('id',sub,'username',username,'enabled',enabled,'createdTimestamp',created) FROM native_users WHERE created >= $1 ORDER BY created,sub LIMIT $2 OFFSET $3")
 .bind(q.created_after).bind(i64::from(q.max.unwrap_or(100).min(500))).bind(i64::from(q.first)).fetch_all(&p.db).await?;
    Ok(Json(rows))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    enabled: bool,
}
async fn update(
    State(p): State<App>,
    h: HeaderMap,
    Path(sub): Path<String>,
    Json(v): Json<Update>,
) -> Result<StatusCode> {
    authorize(&p, &h, WRITE)?;
    let mut tx = p.db.begin().await?;
    check(
        sqlx::query("UPDATE native_users SET enabled=$1 WHERE sub=$2")
            .bind(v.enabled)
            .bind(&sub)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 1,
    )?;
    if !v.enabled {
        sqlx::query("DELETE FROM native_sessions WHERE sub=$1")
            .bind(sub)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn logout(State(p): State<App>, h: HeaderMap, Path(sub): Path<String>) -> Result<StatusCode> {
    authorize(&p, &h, WRITE)?;
    sqlx::query("DELETE FROM native_sessions WHERE sub=$1")
        .bind(sub)
        .execute(&p.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
