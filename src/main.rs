mod admin;
mod auth;
mod authz;
mod http;
mod keycloak;
mod model;
mod web;

#[cfg(test)]
mod verification;

use std::{env, net::SocketAddr, time::Duration};

use anyhow::{Context, Result, bail};
use axum::{Router, extract::DefaultBodyLimit, routing::get};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tracing_subscriber::EnvFilter;

#[derive(Clone)]
struct AppState {
    db: PgPool,
    oidc: auth::OidcVerifier,
    admin_audience: String,
    admin_client: String,
    admin_acr: String,
    query_audience: String,
    web: Option<web::Config>,
    sync_accounts: bool,
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/health/live", get(|| async { "ok" }))
        .route("/health/ready", get(http::ready))
        .merge(authz::routes())
        .merge(admin::routes())
        .merge(web::routes())
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let args: Vec<_> = env::args().skip(1).collect();
    if !matches!(args.as_slice(), [] | [_, _])
        || (args.len() == 2 && args[0] != "bootstrap-platform-admin")
    {
        bail!("usage: maggot-iam [bootstrap-platform-admin <oidc-subject>]");
    }

    let issuer = env::var("IAM_OIDC_ISSUER").context("IAM_OIDC_ISSUER is required")?;
    let database_url = env::var("DATABASE_URL").context("DATABASE_URL is required")?;
    let db = PgPoolOptions::new()
        .max_connections(12)
        .acquire_timeout(Duration::from_secs(3))
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET statement_timeout = '5s'")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&database_url)
        .await
        .context("could not connect to IAM database")?;
    sqlx::migrate!().run(&db).await?;

    let allow_loopback = env::var("IAM_ALLOW_LOOPBACK_HTTP").as_deref() == Ok("1");
    let oidc = auth::OidcVerifier::new(issuer, allow_loopback)?;
    if let [_, subject] = args.as_slice() {
        admin::bootstrap(&db, oidc.issuer(), subject).await?;
        tracing::info!("platform administrator recorded");
        return Ok(());
    }

    let keycloak = keycloak::AccountSync::from_env(oidc.issuer())?;
    let directory = keycloak::directory::Directory::from_env(oidc.issuer())?;
    let state = AppState {
        db,
        oidc,
        admin_audience: setting("IAM_ADMIN_AUDIENCE", "maggot-admin-api"),
        admin_client: setting("IAM_ADMIN_CLIENT_ID", "maggot-admin"),
        admin_acr: setting("IAM_ADMIN_ACR", "2"),
        query_audience: setting("IAM_QUERY_AUDIENCE", "maggot-authz-api"),
        web: web::Config::from_env(allow_loopback)?,
        sync_accounts: keycloak.is_some(),
    };
    if state.admin_audience == state.query_audience {
        bail!("administration and authorization queries require distinct audiences");
    }

    let address: SocketAddr = setting("IAM_LISTEN", "127.0.0.1:3000").parse()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    let sync_task = keycloak.map(|sync| tokio::spawn(sync.run(state.db.clone())));
    let directory_task = directory.map(|directory| tokio::spawn(directory.run(state.db.clone())));
    tracing::info!(address = %listener.local_addr()?, "Maggot IAM listening");
    let result = axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    for task in [sync_task, directory_task].into_iter().flatten() {
        task.abort();
        let _ = task.await;
    }
    result.map_err(Into::into)
}

fn setting(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.into())
}
