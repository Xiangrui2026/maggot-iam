mod abac;
mod policies;
mod provisioning;

use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query, State},
    http::{StatusCode, request::Parts},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    AppState,
    auth::Actor,
    authz::{audit, set_scope, write_transaction},
    http::{ApiError, ApiJson},
    model::{Identity, Scope, slug, text},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/commands", post(command))
        .route("/v1/admin/audit", get(audit_log))
        .route(
            "/v1/admin/principals/{id}/bindings",
            get(principal_bindings),
        )
}

struct AdminActor(Actor);

impl FromRequestParts<AppState> for AdminActor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let actor = state
            .oidc
            .authenticate(&parts.headers, &state.admin_audience)
            .await?;
        if actor.client_id != state.admin_client
            || actor.acr.as_deref() != Some(&state.admin_acr)
            || !actor.has_scope("iam.admin")
        {
            return Err(ApiError::Forbidden);
        }
        Ok(Self(actor))
    }
}

struct Operator {
    platform: bool,
    principal_id: Option<Uuid>,
}

impl Operator {
    async fn load(conn: &mut PgConnection, actor: &Identity) -> Result<Self, ApiError> {
        let principal: Option<(Uuid, String, bool)> = sqlx::query_as(
            "SELECT p.id, p.kind, p.enabled FROM identity_links link JOIN principals p ON p.id = link.principal_id
              WHERE link.issuer = $1 AND link.subject = $2",
        ).bind(&actor.issuer).bind(&actor.subject).fetch_optional(&mut *conn).await?;
        if principal
            .as_ref()
            .is_some_and(|(_, kind, enabled)| kind != "user" || !enabled)
        {
            return Err(ApiError::Forbidden);
        }
        let platform = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM platform_admins WHERE issuer = $1 AND subject = $2)",
        )
        .bind(&actor.issuer)
        .bind(&actor.subject)
        .fetch_one(conn)
        .await?;
        Ok(Self {
            platform,
            principal_id: principal.map(|(id, _, _)| id),
        })
    }

    fn require_platform(&self) -> Result<(), ApiError> {
        if self.platform {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PrincipalKind {
    User,
    Service,
}

impl PrincipalKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Service => "service",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PermissionSpec {
    key: String,
    target_types: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TemplateSpec {
    key: String,
    permissions: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RoleRef {
    key: String,
    version: i32,
}

impl RoleRef {
    fn validate(&self) -> Result<(), ApiError> {
        slug(&self.key)?;
        if self.version < 1 {
            return Err(ApiError::BadRequest("Role version must be positive"));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BindingSpec {
    id: Uuid,
    org_id: String,
    app_id: String,
    principal_id: Uuid,
    role: RoleRef,
    scope: Scope,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "operation",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Command {
    RegisterApplication {
        app_id: String,
        name: String,
    },
    PublishManifest {
        app_id: String,
        version: i32,
        scope_types: Vec<String>,
        permissions: Vec<PermissionSpec>,
        #[serde(default)]
        role_templates: Vec<TemplateSpec>,
    },
    SetApplicationMaintainer {
        app_id: String,
        principal_id: Uuid,
        enabled: bool,
    },
    PutOrganization {
        org_id: String,
        name: String,
        enabled: bool,
    },
    SetOrganizationApplication {
        org_id: String,
        app_id: String,
        enabled: bool,
    },
    RegisterPrincipal {
        id: Uuid,
        kind: PrincipalKind,
        identity: Identity,
    },
    LinkIdentity {
        principal_id: Uuid,
        identity: Identity,
    },
    SetPrincipalEnabled {
        principal_id: Uuid,
        enabled: bool,
    },
    SetMember {
        org_id: String,
        principal_id: Uuid,
        enabled: bool,
    },
    SetScope {
        org_id: Option<String>,
        app_id: String,
        scope: Scope,
        archived: bool,
    },
    PublishRole {
        org_id: String,
        app_id: String,
        role: RoleRef,
        name: String,
        permissions: Vec<String>,
    },
    InstantiateRole {
        org_id: String,
        app_id: String,
        role: RoleRef,
        name: String,
        template_key: String,
        manifest_version: i32,
    },
    SetDelegation {
        org_id: String,
        app_id: String,
        principal_id: Uuid,
        role: RoleRef,
        scope: Scope,
        enabled: bool,
    },
    PutBinding {
        binding: BindingSpec,
    },
    RevokeBinding {
        org_id: String,
        app_id: String,
        binding_id: Uuid,
    },
    PutQueryClient {
        app_id: String,
        client_id: String,
        subject: String,
        organizations: Option<Vec<String>>,
        enabled: bool,
    },
    PutAttribute {
        app_id: String,
        source: abac::Source,
        key: String,
        value_type: abac::ValueType,
    },
    PutSubjectAttribute {
        app_id: String,
        principal_id: Uuid,
        key: String,
        value: Value,
    },
    PutPolicy {
        app_id: String,
        key: String,
        permission: String,
        enabled: bool,
        conditions: Vec<abac::Condition>,
    },
    SetPolicyEnabled {
        app_id: String,
        key: String,
        enabled: bool,
    },
}

async fn command(
    State(state): State<AppState>,
    AdminActor(actor): AdminActor,
    ApiJson(input): ApiJson<Command>,
) -> Result<StatusCode, ApiError> {
    apply_command(&state, &actor.identity, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn browser_command(
    state: &AppState,
    identity: &Identity,
    input: Value,
) -> Result<(), ApiError> {
    let input = serde_json::from_value(input)
        .map_err(|_| ApiError::BadRequest("Invalid management command"))?;
    apply_command(state, identity, input).await
}

async fn apply_command(
    state: &AppState,
    identity: &Identity,
    input: Command,
) -> Result<(), ApiError> {
    let details = serde_json::to_value(&input).map_err(|_| ApiError::Internal)?;
    let action = details["operation"]
        .as_str()
        .ok_or(ApiError::Internal)?
        .to_owned();
    let mut tx = write_transaction(&state.db).await?;
    let outcome = match Operator::load(&mut tx, identity).await {
        Ok(operator) => execute(&mut tx, &operator, state, input).await,
        Err(error) => Err(error),
    };
    if let Err(error) = outcome {
        tx.rollback().await?;
        if matches!(error, ApiError::Forbidden) {
            let details = serde_json::json!({"operation": action});
            if let Ok(mut conn) = state.db.acquire().await {
                let _ = audit(&mut conn, identity, "admin_denied", details).await;
            }
        }
        return Err(error);
    }

    audit(&mut tx, identity, &action, details).await?;
    tx.commit().await?;
    Ok(())
}

async fn execute(
    conn: &mut PgConnection,
    operator: &Operator,
    state: &AppState,
    command: Command,
) -> Result<(), ApiError> {
    match command {
        Command::PublishManifest {
            app_id,
            version,
            scope_types,
            permissions,
            role_templates,
        } => {
            policies::publish_manifest(
                conn,
                operator,
                &app_id,
                version,
                &scope_types,
                &permissions,
                &role_templates,
            )
            .await
        }
        Command::PutBinding { binding } => policies::put_binding(conn, operator, &binding).await,
        Command::RevokeBinding {
            org_id,
            app_id,
            binding_id,
        } => policies::revoke_binding(conn, operator, &org_id, &app_id, binding_id).await,
        _ => {
            operator.require_platform()?;
            execute_platform(conn, state, command).await
        }
    }
}

async fn execute_platform(
    conn: &mut PgConnection,
    state: &AppState,
    command: Command,
) -> Result<(), ApiError> {
    use Command::*;
    match command {
        RegisterApplication { app_id, name } => {
            provisioning::register_app(conn, &app_id, &name).await
        }
        SetApplicationMaintainer {
            app_id,
            principal_id,
            enabled,
        } => provisioning::set_maintainer(conn, &app_id, principal_id, enabled).await,
        PutOrganization {
            org_id,
            name,
            enabled,
        } => provisioning::put_org(conn, &org_id, &name, enabled).await,
        SetOrganizationApplication {
            org_id,
            app_id,
            enabled,
        } => provisioning::set_org_app(conn, &org_id, &app_id, enabled).await,
        RegisterPrincipal { id, kind, identity } => {
            provisioning::register_principal(conn, id, &kind, &identity).await
        }
        LinkIdentity {
            principal_id,
            identity,
        } => provisioning::link_identity(conn, principal_id, &identity).await,
        SetPrincipalEnabled {
            principal_id,
            enabled,
        } => {
            let changed = provisioning::set_principal(conn, principal_id, enabled).await?;
            if changed && state.sync_accounts {
                crate::keycloak::enqueue(conn, state.oidc.issuer(), principal_id, enabled).await?;
            }
            Ok(())
        }
        SetMember {
            org_id,
            principal_id,
            enabled,
        } => provisioning::set_member(conn, &org_id, principal_id, enabled).await,
        SetScope {
            org_id,
            app_id,
            scope,
            archived,
        } => {
            slug(&app_id)?;
            if let Some(org_id) = org_id {
                slug(&org_id)?;
                set_scope(conn, &org_id, &app_id, &scope, archived).await
            } else {
                crate::authz::set_abac_scope(conn, &app_id, &scope, archived).await
            }
        }
        PublishRole {
            org_id,
            app_id,
            role,
            name,
            permissions,
        } => policies::publish_role(conn, &org_id, &app_id, &role, &name, &permissions).await,
        InstantiateRole {
            org_id,
            app_id,
            role,
            name,
            template_key,
            manifest_version,
        } => {
            policies::instantiate_role(
                conn,
                &org_id,
                &app_id,
                &role,
                &name,
                &template_key,
                manifest_version,
            )
            .await
        }
        SetDelegation {
            org_id,
            app_id,
            principal_id,
            role,
            scope,
            enabled,
        } => {
            policies::set_delegation(conn, &org_id, &app_id, principal_id, &role, &scope, enabled)
                .await
        }
        PutQueryClient {
            app_id,
            client_id,
            subject,
            organizations,
            enabled,
        } => {
            provisioning::put_query_client(
                conn,
                state.oidc.issuer(),
                &app_id,
                &client_id,
                &subject,
                organizations.as_deref(),
                enabled,
            )
            .await
        }
        PutAttribute {
            app_id,
            source,
            key,
            value_type,
        } => abac::put_attribute(conn, &app_id, source, &key, value_type).await,
        PutSubjectAttribute {
            app_id,
            principal_id,
            key,
            value,
        } => abac::put_subject_attribute(conn, &app_id, principal_id, &key, value).await,
        PutPolicy {
            app_id,
            key,
            permission,
            enabled,
            conditions,
        } => abac::put_policy(conn, &app_id, &key, &permission, enabled, &conditions).await,
        SetPolicyEnabled {
            app_id,
            key,
            enabled,
        } => abac::set_policy_enabled(conn, &app_id, &key, enabled).await,
        PublishManifest { .. } | PutBinding { .. } | RevokeBinding { .. } => {
            Err(ApiError::Internal)
        }
    }
}

pub async fn bootstrap(db: &PgPool, issuer: &str, subject: &str) -> anyhow::Result<()> {
    anyhow::ensure!(text(subject, 255).is_ok(), "invalid OIDC subject");
    let mut tx = write_transaction(db).await?;
    let result = sqlx::query(
        "INSERT INTO platform_admins (issuer, subject) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(issuer)
    .bind(subject)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 0 {
        let actor = Identity {
            issuer: "local:bootstrap".into(),
            subject: "database-operator".into(),
        };
        audit(
            &mut tx,
            &actor,
            "bootstrap_platform_admin",
            serde_json::json!({"issuer": issuer, "subject": subject}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditQuery {
    before: Option<i64>,
    limit: Option<i64>,
    org_id: Option<String>,
    app_id: Option<String>,
}

async fn audit_log(
    State(state): State<AppState>,
    AdminActor(actor): AdminActor,
    Query(query): Query<AuditQuery>,
) -> Result<([(&'static str, &'static str); 1], Json<Vec<Value>>), ApiError> {
    let mut tx = read_transaction(&state.db, &actor.identity).await?;
    let entries = sqlx::query_scalar(
        "SELECT jsonb_build_object('id', id, 'occurredAt', occurred_at, 'actorIssuer', actor_issuer,
                 'actorSubject', actor_subject, 'action', action, 'details', details)
           FROM audit_events WHERE ($1::bigint IS NULL OR id < $1)
            AND ($2::text IS NULL OR COALESCE(details->>'orgId', details->'binding'->>'orgId') = $2)
            AND ($3::text IS NULL OR COALESCE(details->>'appId', details->'binding'->>'appId') = $3)
           ORDER BY id DESC LIMIT $4",
    ).bind(query.before).bind(query.org_id).bind(query.app_id).bind(query.limit.unwrap_or(50).clamp(1, 100))
        .fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(([("cache-control", "no-store")], Json(entries)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BindingQuery {
    org_id: String,
    app_id: String,
    after: Option<Uuid>,
}

async fn principal_bindings(
    State(state): State<AppState>,
    AdminActor(actor): AdminActor,
    Path(id): Path<Uuid>,
    Query(query): Query<BindingQuery>,
) -> Result<([(&'static str, &'static str); 1], Json<Vec<Value>>), ApiError> {
    slug(&query.org_id)?;
    slug(&query.app_id)?;
    let mut tx = read_transaction(&state.db, &actor.identity).await?;
    let entries = sqlx::query_scalar(
        "SELECT jsonb_build_object('id', id, 'role', jsonb_build_object('key', role_key, 'version', role_version),
                 'scope', jsonb_strip_nulls(jsonb_build_object('type', scope_kind, 'id', NULLIF(scope_ref, ''))),
                 'createdAt', created_at, 'expiresAt', expires_at, 'revokedAt', revoked_at)
           FROM role_bindings WHERE principal_id = $1 AND org_id = $2 AND app_id = $3
            AND ($4::uuid IS NULL OR id > $4) ORDER BY id LIMIT 100",
    ).bind(id).bind(query.org_id).bind(query.app_id).bind(query.after).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(([("cache-control", "no-store")], Json(entries)))
}

async fn read_transaction<'a>(
    db: &'a PgPool,
    actor: &Identity,
) -> Result<sqlx::Transaction<'a, sqlx::Postgres>, ApiError> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    Operator::load(&mut tx, actor).await?.require_platform()?;
    Ok(tx)
}

pub async fn browser_is_admin(db: &PgPool, identity: &Identity) -> Result<bool, ApiError> {
    let mut conn = db.acquire().await?;
    Ok(Operator::load(&mut conn, identity).await?.platform)
}

pub async fn browser_dashboard(db: &PgPool, identity: &Identity) -> Result<Value, ApiError> {
    let mut tx = read_transaction(db, identity).await?;
    let dashboard = sqlx::query_scalar(include_str!("../sql/admin_dashboard.sql"))
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(dashboard)
}
