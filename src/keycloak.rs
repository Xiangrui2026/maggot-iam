use std::{env, time::Duration};

use anyhow::{Context, Result, ensure};
use reqwest::{Client, Url, redirect};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

pub mod directory;

pub struct AccountSync {
    issuer: String,
    token_url: Url,
    users_url: Url,
    client_id: String,
    secret: String,
    client: Client,
}

#[derive(sqlx::FromRow)]
struct AccountEvent {
    id: i64,
    subject: String,
    enabled: bool,
    attempts: i32,
}

#[derive(Deserialize)]
struct ServiceToken {
    access_token: String,
}

impl AccountSync {
    pub fn from_env(issuer: &str) -> Result<Option<Self>> {
        let client_id = env::var("IAM_KEYCLOAK_SYNC_CLIENT_ID").ok();
        let secret = env::var("IAM_KEYCLOAK_SYNC_CLIENT_SECRET").ok();
        match (client_id, secret) {
            (None, None) => Ok(None),
            (Some(client_id), Some(secret)) if !client_id.is_empty() && !secret.is_empty() => {
                let keycloak_issuer = issuer.trim_end_matches('/');
                let (origin, realm) = keycloak_issuer
                    .rsplit_once("/realms/")
                    .context("Account sync requires a Keycloak realm issuer")?;
                ensure!(
                    crate::model::slug(realm).is_ok(),
                    "Keycloak account sync requires a lowercase realm identifier"
                );
                let client = Client::builder()
                    .redirect(redirect::Policy::none())
                    .timeout(Duration::from_secs(3))
                    .build()?;
                Ok(Some(Self {
                    issuer: issuer.into(),
                    client,
                    client_id,
                    secret,
                    token_url: Url::parse(&format!(
                        "{keycloak_issuer}/protocol/openid-connect/token"
                    ))?,
                    users_url: Url::parse(&format!("{origin}/admin/realms/{realm}/users"))?,
                }))
            }
            _ => anyhow::bail!("Configure both Keycloak account sync credentials"),
        }
    }

    pub async fn run(self, db: PgPool) {
        loop {
            match self.process_one(&db).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(%error, "Keycloak account sync database operation failed")
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn process_one(&self, db: &PgPool) -> Result<bool> {
        let mut tx = db.begin().await?;
        let next: Option<AccountEvent> = sqlx::query_as(
            "SELECT event.id, event.subject, event.enabled, event.attempts FROM keycloak_account_events event
              WHERE event.issuer = $1 AND event.processed_at IS NULL AND event.available_at <= now()
                AND NOT EXISTS (SELECT 1 FROM keycloak_account_events earlier
                    WHERE earlier.issuer = event.issuer AND earlier.subject = event.subject
                      AND earlier.id < event.id AND earlier.processed_at IS NULL)
              ORDER BY event.id LIMIT 1 FOR UPDATE SKIP LOCKED",
        ).bind(&self.issuer).fetch_optional(&mut *tx).await?;
        let Some(event) = next else {
            tx.commit().await?;
            return Ok(false);
        };
        // Keep the outbox row locked while applying it so replicas cannot reorder account changes.
        match self.apply(&event).await {
            Ok(()) => {
                sqlx::query("UPDATE keycloak_account_events SET processed_at = clock_timestamp() WHERE id = $1")
                    .bind(event.id).execute(&mut *tx).await?;
            }
            Err(error) => {
                let retry_in = 5 * (1 << event.attempts.min(6));
                tracing::warn!(event_id = event.id, retry_in, %error, "Keycloak account sync will retry");
                sqlx::query("UPDATE keycloak_account_events SET attempts = LEAST(attempts, 1000) + 1,
                         available_at = clock_timestamp() + make_interval(secs => $2::integer) WHERE id = $1")
                    .bind(event.id).bind(retry_in).execute(&mut *tx).await?;
            }
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn apply(&self, event: &AccountEvent) -> Result<()> {
        let response = self
            .client
            .post(self.token_url.clone())
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", &self.secret),
            ])
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "Keycloak token request returned {}",
            response.status()
        );
        let token: ServiceToken = response.json().await?;
        let mut user_url = self.users_url.clone();
        ensure!(
            !matches!(event.subject.as_str(), "." | ".."),
            "Invalid Keycloak user ID"
        );
        user_url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("Invalid Keycloak Admin API URL"))?
            .push(&event.subject);
        let response = self
            .client
            .put(user_url.clone())
            .bearer_auth(&token.access_token)
            .json(&serde_json::json!({ "enabled": event.enabled }))
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "Keycloak user update returned {}",
            response.status()
        );
        if !event.enabled {
            user_url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("Invalid Keycloak Admin API URL"))?
                .push("logout");
            let response = self
                .client
                .post(user_url)
                .bearer_auth(&token.access_token)
                .send()
                .await?;
            ensure!(
                response.status().is_success(),
                "Keycloak logout returned {}",
                response.status()
            );
        }
        Ok(())
    }
}

pub async fn enqueue(
    conn: &mut PgConnection,
    issuer: &str,
    principal: Uuid,
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO keycloak_account_events (issuer, subject, enabled)
                 SELECT link.issuer, link.subject, $3 FROM identity_links link JOIN principals principal ON principal.id = link.principal_id
                 WHERE link.issuer = $1 AND principal.id = $2 AND principal.kind = 'user'")
        .bind(issuer).bind(principal).bind(enabled).execute(conn).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Json, Router,
        extract::Path,
        http::{HeaderMap, StatusCode},
        routing::{post, put},
    };
    use serde_json::{Value, json};
    use tokio::sync::Mutex;

    use super::*;

    #[sqlx::test(migrations = "./migrations")]
    #[ignore = "requires an isolated PostgreSQL server via DATABASE_URL"]
    async fn keycloak_sync_policy_flow(db: PgPool) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let user_calls = calls.clone();
        let logout_calls = calls.clone();
        let stub =
            Router::new()
                .route(
                    "/token",
                    post(|| async { Json(json!({"access_token": "fixture-token"})) }),
                )
                .route(
                    "/users/{id}",
                    put(
                        move |Path(id): Path<String>,
                              headers: HeaderMap,
                              Json(body): Json<Value>| async move {
                            assert_eq!(id, "account");
                            assert_eq!(headers["authorization"], "Bearer fixture-token");
                            let mut calls = user_calls.lock().await;
                            let first = calls.is_empty();
                            calls.push(if body["enabled"].as_bool().unwrap() {
                                "enable"
                            } else {
                                "disable"
                            });
                            if first {
                                StatusCode::SERVICE_UNAVAILABLE
                            } else {
                                StatusCode::NO_CONTENT
                            }
                        },
                    ),
                )
                .route(
                    "/users/{id}/logout",
                    post(move || async move {
                        logout_calls.lock().await.push("logout");
                        StatusCode::NO_CONTENT
                    }),
                );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async { axum::serve(listener, stub).await.unwrap() });
        let sync = AccountSync {
            issuer: "https://issuer.test/realms/maggot-iam".into(),
            token_url: base.join("/token").unwrap(),
            users_url: base.join("/users").unwrap(),
            client_id: "fixture".into(),
            secret: "fixture-secret".into(),
            client: Client::new(),
        };
        let principal = Uuid::new_v4();
        let mut conn = db.acquire().await.unwrap();
        sqlx::query("INSERT INTO principals (id, kind) VALUES ($1, 'user')")
            .bind(principal)
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO identity_links (issuer, subject, principal_id) VALUES ($1, 'account', $2)",
        )
        .bind(&sync.issuer)
        .bind(principal)
        .execute(&mut *conn)
        .await
        .unwrap();
        enqueue(&mut conn, &sync.issuer, principal, false)
            .await
            .unwrap();
        enqueue(&mut conn, &sync.issuer, principal, true)
            .await
            .unwrap();
        drop(conn);

        assert!(sync.process_one(&db).await.unwrap());
        assert!(!sync.process_one(&db).await.unwrap());
        sqlx::query("UPDATE keycloak_account_events SET available_at = now() WHERE attempts > 0")
            .execute(&db)
            .await
            .unwrap();
        assert!(sync.process_one(&db).await.unwrap());
        assert!(sync.process_one(&db).await.unwrap());
        assert!(!sync.process_one(&db).await.unwrap());
        assert_eq!(
            calls.lock().await.as_slice(),
            ["disable", "disable", "logout", "enable"]
        );
        server.abort();
    }
}
