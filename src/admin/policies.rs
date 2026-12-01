use std::collections::HashSet;

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, types::Json};
use uuid::Uuid;

use super::{BindingSpec, Operator, PermissionSpec, RoleRef, TemplateSpec};
use crate::{
    http::ApiError,
    model::{ORGANIZATION, Scope, permission_app, slug, text},
};

pub async fn publish_manifest(
    conn: &mut PgConnection,
    operator: &Operator,
    app: &str,
    version: i32,
    scope_types: &[String],
    permissions: &[PermissionSpec],
    templates: &[TemplateSpec],
) -> Result<(), ApiError> {
    slug(app)?;
    if !operator.platform {
        let maintained: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM application_maintainers WHERE app_id = $1 AND principal_id = $2)",
        ).bind(app).bind(operator.principal_id.ok_or(ApiError::Forbidden)?).fetch_one(&mut *conn).await?;
        if !maintained {
            return Err(ApiError::Forbidden);
        }
    }
    if version < 1 || scope_types.len() > 20 || permissions.len() > 200 || templates.len() > 50 {
        return Err(ApiError::BadRequest(
            "Manifest exceeds the scope, permission, or template limit",
        ));
    }
    let updated = sqlx::query(
        "UPDATE applications SET manifest_version = $2 WHERE id = $1 AND manifest_version = $2 - 1",
    )
    .bind(app)
    .bind(version)
    .execute(&mut *conn)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::Conflict(
            "Manifest version must follow the current application version",
        ));
    }
    for kind in scope_types {
        slug(kind)?;
        if kind == ORGANIZATION {
            return Err(ApiError::BadRequest(
                "The organization scope type is implicit",
            ));
        }
    }
    sqlx::query("INSERT INTO scope_types (app_id, kind) SELECT $1, kind FROM UNNEST($2::text[]) AS kind ON CONFLICT DO NOTHING")
        .bind(app).bind(scope_types).execute(&mut *conn).await?;

    let mut seen = HashSet::new();
    for permission in permissions {
        if permission_app(&permission.key)? != app || !seen.insert(&permission.key) {
            return Err(ApiError::BadRequest(
                "Manifest permission keys must be unique and belong to the application",
            ));
        }
        let mut targets = permission.target_types.clone();
        for kind in &targets {
            slug(kind)?;
        }
        targets.sort();
        targets.dedup();
        if !(1..=21).contains(&targets.len()) {
            return Err(ApiError::BadRequest(
                "Each permission requires 1 to 21 target types",
            ));
        }
        let inserted = sqlx::query(
            "INSERT INTO permissions (app_id, key) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(app)
        .bind(&permission.key)
        .execute(&mut *conn)
        .await?;
        if inserted.rows_affected() == 0 {
            let previous: Vec<String> = sqlx::query_scalar(
                "SELECT scope_kind FROM permission_targets WHERE app_id = $1 AND permission_key = $2 ORDER BY scope_kind COLLATE \"C\"",
            ).bind(app).bind(&permission.key).fetch_all(&mut *conn).await?;
            if previous != targets {
                return Err(ApiError::Conflict(
                    "Create a new permission key when its target types change",
                ));
            }
        } else {
            sqlx::query(
                "INSERT INTO permission_targets (app_id, permission_key, scope_kind)
                         SELECT $1, $2, kind FROM UNNEST($3::text[]) AS kind",
            )
            .bind(app)
            .bind(&permission.key)
            .bind(&targets)
            .execute(&mut *conn)
            .await?;
        }
    }

    let mut seen = HashSet::new();
    for template in templates {
        slug(&template.key)?;
        if !seen.insert(&template.key) {
            return Err(ApiError::BadRequest("Role template keys must be unique"));
        }
        validate_permissions(conn, app, &template.permissions).await?;
        sqlx::query("INSERT INTO role_templates (app_id, key, manifest_version, permissions) VALUES ($1, $2, $3, $4)")
            .bind(app).bind(&template.key).bind(version).bind(Json(&template.permissions)).execute(&mut *conn).await?;
    }
    Ok(())
}

async fn validate_permissions(
    conn: &mut PgConnection,
    app: &str,
    permissions: &[String],
) -> Result<(), ApiError> {
    if !(1..=200).contains(&permissions.len()) {
        return Err(ApiError::BadRequest("Roles require 1 to 200 permissions"));
    }
    let mut distinct = HashSet::new();
    for permission in permissions {
        if permission_app(permission)? != app || !distinct.insert(permission) {
            return Err(ApiError::BadRequest(
                "Role permissions must be unique and belong to the application",
            ));
        }
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM permissions WHERE app_id = $1 AND key = ANY($2::text[])",
    )
    .bind(app)
    .bind(permissions)
    .fetch_one(conn)
    .await?;
    if count != permissions.len() as i64 {
        return Err(ApiError::Conflict(
            "Publish all permissions before referencing them in a role",
        ));
    }
    Ok(())
}

pub async fn publish_role(
    conn: &mut PgConnection,
    org: &str,
    app: &str,
    role: &RoleRef,
    name: &str,
    permissions: &[String],
) -> Result<(), ApiError> {
    slug(org)?;
    slug(app)?;
    role.validate()?;
    text(name, 128)?;
    validate_permissions(conn, app, permissions).await?;
    let previous: i32 = sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM role_versions WHERE org_id = $1 AND app_id = $2 AND key = $3")
        .bind(org).bind(app).bind(&role.key).fetch_one(&mut *conn).await?;
    if previous.checked_add(1) != Some(role.version) {
        return Err(ApiError::Conflict(
            "Role version must follow the current version",
        ));
    }
    sqlx::query("INSERT INTO role_versions (org_id, app_id, key, version, name) VALUES ($1, $2, $3, $4, $5)")
        .bind(org).bind(app).bind(&role.key).bind(role.version).bind(name).execute(&mut *conn).await?;
    sqlx::query(
        "INSERT INTO role_permissions (org_id, app_id, role_key, role_version, permission_key)
                 SELECT $1, $2, $3, $4, permission FROM UNNEST($5::text[]) AS permission",
    )
    .bind(org)
    .bind(app)
    .bind(&role.key)
    .bind(role.version)
    .bind(permissions)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn instantiate_role(
    conn: &mut PgConnection,
    org: &str,
    app: &str,
    role: &RoleRef,
    name: &str,
    template: &str,
    version: i32,
) -> Result<(), ApiError> {
    slug(app)?;
    slug(template)?;
    let permissions: Json<Vec<String>> = sqlx::query_scalar(
        "SELECT permissions FROM role_templates WHERE app_id = $1 AND key = $2 AND manifest_version = $3",
    ).bind(app).bind(template).bind(version).fetch_optional(&mut *conn).await?.ok_or(ApiError::NotFound)?;
    publish_role(conn, org, app, role, name, &permissions.0).await
}

pub async fn set_delegation(
    conn: &mut PgConnection,
    org: &str,
    app: &str,
    principal: Uuid,
    role: &RoleRef,
    scope: &Scope,
    enabled: bool,
) -> Result<(), ApiError> {
    slug(org)?;
    slug(app)?;
    role.validate()?;
    scope.validate()?;
    if enabled {
        validate_grant_target(conn, org, app, principal, role, scope, true).await?;
        sqlx::query("INSERT INTO admin_delegations (org_id, app_id, principal_id, role_key, role_version, scope_kind, scope_ref)
                     VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING")
            .bind(org).bind(app).bind(principal).bind(&role.key).bind(role.version).bind(&scope.kind).bind(scope.reference())
            .execute(conn).await?;
    } else {
        sqlx::query("DELETE FROM admin_delegations WHERE org_id = $1 AND app_id = $2 AND principal_id = $3
                      AND role_key = $4 AND role_version = $5 AND scope_kind = $6 AND scope_ref = $7")
            .bind(org).bind(app).bind(principal).bind(&role.key).bind(role.version).bind(&scope.kind).bind(scope.reference())
            .execute(conn).await?;
    }
    Ok(())
}

async fn validate_grant_target(
    conn: &mut PgConnection,
    org: &str,
    app: &str,
    principal: Uuid,
    role: &RoleRef,
    scope: &Scope,
    user_only: bool,
) -> Result<(), ApiError> {
    let valid: bool = sqlx::query_scalar(include_str!("../../sql/validate_grant.sql"))
        .bind(org)
        .bind(app)
        .bind(principal)
        .bind(&role.key)
        .bind(role.version)
        .bind(&scope.kind)
        .bind(scope.reference())
        .bind(user_only)
        .fetch_one(conn)
        .await?;
    if valid {
        Ok(())
    } else {
        Err(ApiError::Conflict(
            "The member, role, or target scope is unavailable or incompatible",
        ))
    }
}

async fn check_delegation(
    conn: &mut PgConnection,
    operator: &Operator,
    org: &str,
    app: &str,
    role: &RoleRef,
    scope: &Scope,
) -> Result<(), ApiError> {
    if operator.platform {
        return Ok(());
    }
    let principal = operator.principal_id.ok_or(ApiError::Forbidden)?;
    let allowed: bool = sqlx::query_scalar(include_str!("../../sql/check_delegation.sql"))
        .bind(org)
        .bind(app)
        .bind(principal)
        .bind(&role.key)
        .bind(role.version)
        .bind(&scope.kind)
        .bind(scope.reference())
        .fetch_one(conn)
        .await?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

#[derive(sqlx::FromRow)]
struct GrantRow {
    principal_id: Uuid,
    role_key: String,
    role_version: i32,
    scope_kind: String,
    scope_ref: String,
    expires_at: Option<DateTime<Utc>>,
}

async fn find_binding(
    conn: &mut PgConnection,
    org: &str,
    app: &str,
    id: Uuid,
) -> Result<Option<GrantRow>, sqlx::Error> {
    sqlx::query_as("SELECT principal_id, role_key, role_version, scope_kind, scope_ref, expires_at FROM role_bindings
                     WHERE org_id = $1 AND app_id = $2 AND id = $3")
        .bind(org).bind(app).bind(id).fetch_optional(conn).await
}

pub async fn put_binding(
    conn: &mut PgConnection,
    operator: &Operator,
    grant: &BindingSpec,
) -> Result<(), ApiError> {
    let org = &grant.org_id;
    let app = &grant.app_id;
    slug(org)?;
    slug(app)?;
    grant.role.validate()?;
    grant.scope.validate()?;
    if !operator.platform && operator.principal_id == Some(grant.principal_id) {
        return Err(ApiError::Forbidden);
    }
    check_delegation(conn, operator, org, app, &grant.role, &grant.scope).await?;
    if let Some(existing) = find_binding(conn, org, app, grant.id).await? {
        let same = existing.principal_id == grant.principal_id
            && existing.role_key == grant.role.key
            && existing.role_version == grant.role.version
            && existing.scope_kind == grant.scope.kind
            && existing.scope_ref == grant.scope.reference()
            && existing.expires_at.map(|time| time.timestamp_micros())
                == grant.expires_at.map(|time| time.timestamp_micros());
        return if same {
            Ok(())
        } else {
            Err(ApiError::Conflict(
                "Binding ID was already used for another grant",
            ))
        };
    }
    validate_grant_target(
        conn,
        org,
        app,
        grant.principal_id,
        &grant.role,
        &grant.scope,
        false,
    )
    .await?;
    let result = sqlx::query("INSERT INTO role_bindings (id, org_id, app_id, principal_id, role_key, role_version, scope_kind, scope_ref, expires_at)
                              SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9 WHERE $9::timestamptz IS NULL OR $9 > now()")
        .bind(grant.id).bind(org).bind(app).bind(grant.principal_id).bind(&grant.role.key).bind(grant.role.version)
        .bind(&grant.scope.kind).bind(grant.scope.reference()).bind(grant.expires_at).execute(conn).await?;
    if result.rows_affected() == 0 {
        Err(ApiError::BadRequest("Binding expiry must be in the future"))
    } else {
        Ok(())
    }
}

pub async fn revoke_binding(
    conn: &mut PgConnection,
    operator: &Operator,
    org: &str,
    app: &str,
    id: Uuid,
) -> Result<(), ApiError> {
    slug(org)?;
    slug(app)?;
    let binding = find_binding(conn, org, app, id)
        .await?
        .ok_or(if operator.platform {
            ApiError::NotFound
        } else {
            ApiError::Forbidden
        })?;
    let role = RoleRef {
        key: binding.role_key,
        version: binding.role_version,
    };
    let scope = Scope {
        kind: binding.scope_kind,
        id: (!binding.scope_ref.is_empty()).then_some(binding.scope_ref),
    };
    check_delegation(conn, operator, org, app, &role, &scope).await?;
    sqlx::query("UPDATE role_bindings SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}
