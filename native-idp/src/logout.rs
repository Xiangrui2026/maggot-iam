use super::*;
use sqlx::postgres::PgListener;
use std::time::Duration;
pub async fn run(p: App) {
    let Ok(http) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
    else {
        eprintln!("logout delivery unavailable");
        return;
    };
    loop {
        if listen(&p, &http).await.is_err() {
            eprintln!("logout delivery interrupted, retrying");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}
async fn listen(p: &App, http: &reqwest::Client) -> Result<()> {
    let mut listener = PgListener::connect_with(&p.db).await?;
    listener.listen("native_logout").await?;
    loop {
        while deliver(p, http).await? {}
        if let Ok(event) = tokio::time::timeout(Duration::from_secs(30), listener.recv()).await {
            event?;
        }
    }
}
// Lease a single event, releasing the DB connection before the network call.
pub async fn deliver(p: &App, http: &reqwest::Client) -> Result<bool> {
    let event:Option<(i64,Uuid,String,String)>=sqlx::query_as("UPDATE native_logout SET due=$1+30,attempts=attempts+1 WHERE id=(SELECT id FROM native_logout WHERE due<=$1 AND attempts<20 ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id,sid,sub,client")
 .bind(now()).fetch_optional(&p.db).await?;
    let Some((id, sid, sub, client)) = event else {
        return Ok(false);
    };
    let endpoint = p
        .clients
        .get(&client)
        .and_then(|v| v.backchannel.as_deref())
        .ok_or(Error("server_error"))?;
    let token = tokens::sign(
        p,
        json!({"iss":p.issuer,"aud":client,"iat":now(),"exp":now()+120,"jti":random(),"sid":sid,"sub":sub,"events":{"http://schemas.openid.net/event/backchannel-logout":{}}}),
    )?;
    if http
        .post(endpoint)
        .form(&[("logout_token", token)])
        .send()
        .await
        .is_ok_and(|v| v.status().is_success())
    {
        sqlx::query("DELETE FROM native_logout WHERE id=$1")
            .bind(id)
            .execute(&p.db)
            .await?;
    } else {
        eprintln!("logout delivery failed for event {id}");
    }
    Ok(true)
}
