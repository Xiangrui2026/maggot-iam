use axum::{
    Json, Router,
    extract::{FromRequestParts, State},
    http::{StatusCode, request::Parts},
    routing::{post, put},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, Postgres, Transaction, types::Json as SqlJson};
use uuid::Uuid;

use crate::{
    AppState,
    auth::Actor,
    http::{ApiError, ApiJson},
    model::{Identity, ORGANIZATION, Scope, permission_app, slug},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/authorization/check", post(check))
        .route("/v1/authorization/batch-check", post(batch_check))
        .route("/v1/authorization/scopes", put(change_scope))
}

struct QueryActor(Actor);

impl FromRequestParts<AppState> for QueryActor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        state
            .oidc
            .authenticate(&parts.headers, &state.query_audience)
            .await
            .map(Self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Check {
    subject: Identity,
    org_id: String,
    permission: String,
    target: Scope,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BatchCheck {
    subject: Identity,
    org_id: String,
    checks: Vec<CheckItem>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckItem {
    permission: String,
    target: Scope,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Decision {
    allowed: bool,
    decision_id: Uuid,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScopeChange {
    org_id: String,
    scope: Scope,
    archived: bool,
}

async fn check(
    State(state): State<AppState>,
    QueryActor(actor): QueryActor,
    ApiJson(input): ApiJson<Check>,
) -> Result<([(&'static str, &'static str); 1], Json<Decision>), ApiError> {
    let item = CheckItem {
        permission: input.permission,
        target: input.target,
    };
    let mut decisions = evaluate(&state, &actor, &input.subject, &input.org_id, &[item]).await?;
    let decision = decisions.pop().ok_or(ApiError::Internal)?;
    Ok(([("cache-control", "no-store")], Json(decision)))
}

async fn batch_check(
    State(state): State<AppState>,
    QueryActor(actor): QueryActor,
    ApiJson(input): ApiJson<BatchCheck>,
) -> Result<([(&'static str, &'static str); 1], Json<Vec<Decision>>), ApiError> {
    if !(1..=50).contains(&input.checks.len()) {
        return Err(ApiError::BadRequest("Expected 1 to 50 checks"));
    }
    let decisions = evaluate(&state, &actor, &input.subject, &input.org_id, &input.checks).await?;
    Ok(([("cache-control", "no-store")], Json(decisions)))
}

async fn evaluate(
    state: &AppState,
    actor: &Actor,
    subject: &Identity,
    org: &str,
    checks: &[CheckItem],
) -> Result<Vec<Decision>, ApiError> {
    if !actor.has_scope("authz.check") {
        return Err(ApiError::Forbidden);
    }
    subject.validate()?;
    slug(org)?;
    for item in checks {
        permission_app(&item.permission)?;
        item.target.validate()?;
    }

    let results: Vec<(Option<String>, bool, bool)> =
        sqlx::query_as(include_str!("../sql/check_permissions.sql"))
            .bind(&actor.identity.issuer)
            .bind(&actor.client_id)
            .bind(&actor.identity.subject)
            .bind(org)
            .bind(&subject.issuer)
            .bind(&subject.subject)
            .bind(SqlJson(checks))
            .fetch_all(&state.db)
            .await?;
    if results.iter().any(|(_, allowed_client, _)| !allowed_client) {
        return Err(ApiError::Forbidden);
    }
    Ok(results.into_iter().zip(checks).map(|((app, _, allowed), check)| {
        let decision_id = Uuid::new_v4();
        tracing::debug!(%decision_id, org, app = app.as_deref(), permission = %check.permission, allowed, "authorization decision");
        Decision { allowed, decision_id }
    }).collect())
}

async fn query_application(
    conn: &mut PgConnection,
    actor: &Actor,
    org: &str,
) -> Result<String, ApiError> {
    sqlx::query_scalar::<_, Option<String>>("SELECT iam_query_application($1, $2, $3, $4)")
        .bind(&actor.identity.issuer)
        .bind(&actor.client_id)
        .bind(&actor.identity.subject)
        .bind(org)
        .fetch_one(conn)
        .await?
        .ok_or(ApiError::Forbidden)
}

async fn change_scope(
    State(state): State<AppState>,
    QueryActor(actor): QueryActor,
    ApiJson(input): ApiJson<ScopeChange>,
) -> Result<StatusCode, ApiError> {
    if !actor.has_scope("authz.scopes.write") {
        return Err(ApiError::Forbidden);
    }
    slug(&input.org_id)?;
    let mut tx = write_transaction(&state.db).await?;
    let app = query_application(&mut tx, &actor, &input.org_id).await?;
    set_scope(&mut tx, &input.org_id, &app, &input.scope, input.archived).await?;
    audit(
        &mut tx,
        &actor.identity,
        "set_scope",
        serde_json::json!({
            "orgId": input.org_id, "appId": app, "scope": input.scope, "archived": input.archived,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn set_scope(
    conn: &mut PgConnection,
    org: &str,
    app: &str,
    scope: &Scope,
    archived: bool,
) -> Result<(), ApiError> {
    scope.validate()?;
    if scope.kind == ORGANIZATION {
        return Err(ApiError::BadRequest(
            "Organization scopes are managed with the application enrollment",
        ));
    }
    let existing: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
        "SELECT archived_at FROM application_scopes WHERE org_id = $1 AND app_id = $2 AND kind = $3 AND ref = $4",
    )
    .bind(org).bind(app).bind(&scope.kind).bind(scope.reference()).fetch_optional(&mut *conn).await?;
    match (existing, archived) {
        (Some(Some(_)), false) => Err(ApiError::Conflict("An archived scope cannot be reused")),
        (Some(None), true) => {
            sqlx::query("UPDATE application_scopes SET archived_at = now() WHERE org_id = $1 AND app_id = $2 AND kind = $3 AND ref = $4")
                .bind(org).bind(app).bind(&scope.kind).bind(scope.reference()).execute(conn).await?;
            Ok(())
        }
        (None, true) => Err(ApiError::NotFound),
        (None, false) => {
            sqlx::query("INSERT INTO application_scopes (org_id, app_id, kind, ref) VALUES ($1, $2, $3, $4)")
                .bind(org).bind(app).bind(&scope.kind).bind(scope.reference()).execute(conn).await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

pub async fn write_transaction(db: &PgPool) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
    let mut tx = db.begin().await?;
    // Serialize policy mutations so checked delegations cannot change before commit.
    sqlx::query("SELECT pg_advisory_xact_lock(817026812640969637::bigint)")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub async fn audit(
    conn: &mut PgConnection,
    actor: &Identity,
    action: &str,
    details: serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO audit_events (actor_issuer, actor_subject, action, details) VALUES ($1, $2, $3, $4)")
        .bind(&actor.issuer).bind(&actor.subject).bind(action).bind(SqlJson(details))
        .execute(conn).await?;
    Ok(())
}
