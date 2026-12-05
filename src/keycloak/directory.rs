use std::{env, time::Duration};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use reqwest::{Client, Url, redirect};
use serde::Deserialize;
use sqlx::PgPool;

use super::ServiceToken;

const CLIENT_ID: &str = "maggot-iam-directory";
const PAGE_SIZE: usize = 100;

pub struct Directory {
    issuer: String,
    token_url: Url,
    users_url: Url,
    forwarded_host: String,
    secret: String,
    client: Client,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    id: String,
    username: String,
    enabled: bool,
    created_timestamp: Option<i64>,
    service_account_client_id: Option<String>,
}

impl Directory {
    pub fn from_env(issuer: &str) -> Result<Option<Self>> {
        let base = env::var("IAM_KEYCLOAK_DIRECTORY_ADMIN_BASE").ok();
        let secret = env::var("IAM_KEYCLOAK_DIRECTORY_SECRET").ok();
        let (base, secret) = match (base, secret) {
            (None, None) => return Ok(None),
            (Some(base), Some(secret)) if !secret.is_empty() => (base, secret),
            _ => anyhow::bail!("Configure both Keycloak directory settings"),
        };
        let issuer_url = Url::parse(issuer)?;
        let realm = issuer
            .trim_end_matches('/')
            .rsplit_once("/realms/")
            .map(|(_, realm)| realm)
            .context("Account directory requires a Keycloak realm issuer")?;
        ensure!(crate::model::slug(realm).is_ok(), "Invalid Keycloak realm");
        let base = Url::parse(&base)?;
        ensure!(
            matches!(base.scheme(), "http" | "https")
                && base.host_str().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "Invalid internal Keycloak directory URL"
        );
        let host = &issuer_url[url::Position::BeforeHost..url::Position::AfterPort];
        let (token_url, users_url) = (
            Url::parse(&format!(
                "{}/protocol/openid-connect/token",
                issuer.trim_end_matches('/')
            ))?,
            Url::parse(&format!(
                "{}/admin/realms/{realm}/users",
                base.as_str().trim_end_matches('/')
            ))?,
        );
        Ok(Some(Self {
            issuer: issuer.into(),
            token_url,
            users_url,
            forwarded_host: host.into(),
            secret,
            client: Client::builder()
                .redirect(redirect::Policy::none())
                .timeout(Duration::from_secs(8))
                .build()?,
        }))
    }

    pub async fn run(self, db: PgPool) {
        let mut last_success = None;
        let mut last_full = None;
        loop {
            let started = Utc::now();
            let full = last_full.is_none_or(|last| started - last >= chrono::Duration::minutes(10));
            let since = last_success.filter(|_| !full).map(|last: DateTime<Utc>| {
                (last - chrono::Duration::minutes(2)).timestamp_millis()
            });
            match self.refresh(&db, since).await {
                Ok(()) => {
                    last_success = Some(started);
                    if full {
                        last_full = Some(started);
                    }
                }
                Err(error) => tracing::warn!(%error, "Keycloak account directory refresh failed"),
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }

    async fn refresh(&self, db: &PgPool, since: Option<i64>) -> Result<()> {
        let ServiceToken { access_token } = self
            .client
            .post(self.token_url.clone())
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", CLIENT_ID),
                ("client_secret", &self.secret),
            ])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut offset = 0usize;
        loop {
            let mut url = self.users_url.clone();
            url.query_pairs_mut()
                .append_pair("first", &offset.to_string())
                .append_pair("max", &PAGE_SIZE.to_string())
                .append_pair("briefRepresentation", "true")
                // The Keycloak search endpoint excludes OAuth service accounts, including dated searches.
                .append_pair("search", "");
            if let Some(since) = since {
                url.query_pairs_mut()
                    .append_pair("createdAfter", &since.to_string());
            }
            let users: Vec<User> = self
                .client
                .get(url)
                .header("X-Forwarded-Proto", self.token_url.scheme())
                .header("X-Forwarded-Host", &self.forwarded_host)
                .header(
                    "X-Forwarded-Port",
                    self.token_url
                        .port_or_known_default()
                        .unwrap_or(443)
                        .to_string(),
                )
                .bearer_auth(&access_token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let finished = users.len() < PAGE_SIZE;
            self.import(db, users).await?;
            if finished {
                return Ok(());
            }
            offset += PAGE_SIZE;
        }
    }

    async fn import(&self, db: &PgPool, users: Vec<User>) -> Result<()> {
        let users: Vec<_> = users
            .into_iter()
            .filter(|user| {
                user.service_account_client_id.is_none()
                    && crate::model::text(&user.id, 255).is_ok()
                    && crate::model::text(&user.username, 255).is_ok()
            })
            .map(|user| {
                serde_json::json!({
                    "subject": user.id,
                    "name": user.username,
                    "enabled": user.enabled,
                    "created_at": user.created_timestamp.and_then(DateTime::from_timestamp_millis),
                })
            })
            .collect();
        if users.is_empty() {
            return Ok(());
        }
        let mut tx = crate::authz::write_transaction(db).await?;
        sqlx::query(include_str!("../../sql/import_directory_users.sql"))
            .bind(&self.issuer)
            .bind(serde_json::Value::Array(users))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = "./migrations")]
    #[ignore = "requires an isolated PostgreSQL server via DATABASE_URL"]
    async fn directory_policy_flow(db: PgPool) {
        let issuer = "http://127.0.0.1/realms/fixture";
        let directory = Directory {
            issuer: issuer.into(),
            token_url: Url::parse(issuer).unwrap(),
            users_url: Url::parse(issuer).unwrap(),
            forwarded_host: "127.0.0.1".into(),
            secret: String::new(),
            client: Client::new(),
        };
        let entry = |username: &str| User {
            id: "registered-only".into(),
            username: username.into(),
            enabled: true,
            created_timestamp: Some(1_790_000_000_123),
            service_account_client_id: None,
        };
        directory
            .import(&db, vec![entry("before-login")])
            .await
            .unwrap();
        let principal: (uuid::Uuid, String, bool, DateTime<Utc>) = sqlx::query_as(
            "SELECT p.id, p.display_name, p.enabled, p.created_at FROM principals p
              JOIN identity_links l ON l.principal_id = p.id WHERE l.issuer = $1 AND l.subject = 'registered-only'",
        ).bind(issuer).fetch_one(&db).await.unwrap();
        assert_eq!(principal.1, "before-login");
        assert!(principal.2);
        assert_eq!(principal.3.timestamp_millis(), 1_790_000_000_123);
        sqlx::query("UPDATE principals SET enabled = false WHERE id = $1")
            .bind(principal.0)
            .execute(&db)
            .await
            .unwrap();
        directory.import(&db, vec![entry("renamed")]).await.unwrap();
        let after: (uuid::Uuid, String, bool) =
            sqlx::query_as("SELECT id, display_name, enabled FROM principals")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(after, (principal.0, "renamed".into(), false));
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM principals")
                .fetch_one(&db)
                .await
                .unwrap(),
            1
        );
    }
}
