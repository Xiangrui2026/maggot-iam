use sqlx::PgConnection;
use uuid::Uuid;

use super::PrincipalKind;
use crate::{
    http::ApiError,
    model::{Identity, ORGANIZATION, slug, text},
};

pub async fn register_app(conn: &mut PgConnection, app: &str, name: &str) -> Result<(), ApiError> {
    slug(app)?;
    text(name, 128)?;
    sqlx::query("INSERT INTO applications (id, name) VALUES ($1, $2)")
        .bind(app)
        .bind(name)
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO scope_types (app_id, kind) VALUES ($1, $2), ($1, 'application')")
        .bind(app)
        .bind(ORGANIZATION)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn set_maintainer(
    conn: &mut PgConnection,
    app: &str,
    principal: Uuid,
    enabled: bool,
) -> Result<(), ApiError> {
    slug(app)?;
    if enabled {
        let eligible: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM principals WHERE id = $1 AND enabled AND kind = 'user')",
        )
        .bind(principal)
        .fetch_one(&mut *conn)
        .await?;
        if !eligible {
            return Err(ApiError::Conflict(
                "An active user is required for management delegation",
            ));
        }
        sqlx::query("INSERT INTO application_maintainers (app_id, principal_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(app).bind(principal).execute(conn).await?;
    } else {
        sqlx::query("DELETE FROM application_maintainers WHERE app_id = $1 AND principal_id = $2")
            .bind(app)
            .bind(principal)
            .execute(conn)
            .await?;
    }
    Ok(())
}

pub async fn put_org(
    conn: &mut PgConnection,
    org: &str,
    name: &str,
    enabled: bool,
) -> Result<(), ApiError> {
    slug(org)?;
    text(name, 128)?;
    sqlx::query(
        "INSERT INTO organizations (id, name, enabled) VALUES ($1, $2, $3)
                 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, enabled = EXCLUDED.enabled",
    )
    .bind(org)
    .bind(name)
    .bind(enabled)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn set_org_app(
    conn: &mut PgConnection,
    org: &str,
    app: &str,
    enabled: bool,
) -> Result<(), ApiError> {
    slug(org)?;
    slug(app)?;
    sqlx::query(
        "INSERT INTO organization_apps (org_id, app_id, enabled) VALUES ($1, $2, $3)
                 ON CONFLICT (org_id, app_id) DO UPDATE SET enabled = EXCLUDED.enabled",
    )
    .bind(org)
    .bind(app)
    .bind(enabled)
    .execute(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO application_scopes (org_id, app_id, kind, ref) VALUES ($1, $2, 'organization', '') ON CONFLICT DO NOTHING")
        .bind(org).bind(app).execute(conn).await?;
    Ok(())
}

pub async fn register_principal(
    conn: &mut PgConnection,
    id: Uuid,
    kind: &PrincipalKind,
    identity: &Identity,
) -> Result<(), ApiError> {
    identity.validate()?;
    sqlx::query("INSERT INTO principals (id, kind) VALUES ($1, $2)")
        .bind(id)
        .bind(kind.as_str())
        .execute(&mut *conn)
        .await?;
    link_identity(conn, id, identity).await
}

pub async fn link_identity(
    conn: &mut PgConnection,
    id: Uuid,
    identity: &Identity,
) -> Result<(), ApiError> {
    identity.validate()?;
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT principal_id FROM identity_links WHERE issuer = $1 AND subject = $2",
    )
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(existing) = existing {
        return if existing == id {
            Ok(())
        } else {
            Err(ApiError::Conflict(
                "Identity is already linked to another principal",
            ))
        };
    }
    sqlx::query("INSERT INTO identity_links (issuer, subject, principal_id) VALUES ($1, $2, $3)")
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn set_principal(
    conn: &mut PgConnection,
    principal: Uuid,
    enabled: bool,
) -> Result<bool, ApiError> {
    let current: bool = sqlx::query_scalar("SELECT enabled FROM principals WHERE id = $1")
        .bind(principal)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(ApiError::NotFound)?;
    if current == enabled {
        return Ok(false);
    }
    sqlx::query("UPDATE principals SET enabled = $2 WHERE id = $1")
        .bind(principal)
        .bind(enabled)
        .execute(&mut *conn)
        .await?;
    if !enabled {
        sqlx::query("DELETE FROM browser_sessions session USING identity_links link
                     WHERE link.principal_id = $1 AND session.issuer = link.issuer AND session.subject = link.subject")
            .bind(principal).execute(conn).await?;
    }
    Ok(true)
}

pub async fn set_member(
    conn: &mut PgConnection,
    org: &str,
    principal: Uuid,
    enabled: bool,
) -> Result<(), ApiError> {
    slug(org)?;
    sqlx::query(
        "INSERT INTO memberships (org_id, principal_id, enabled) VALUES ($1, $2, $3)
                 ON CONFLICT (org_id, principal_id) DO UPDATE SET enabled = EXCLUDED.enabled",
    )
    .bind(org)
    .bind(principal)
    .bind(enabled)
    .execute(&mut *conn)
    .await?;
    if !enabled {
        sqlx::query("UPDATE role_bindings SET revoked_at = now() WHERE org_id = $1 AND principal_id = $2 AND revoked_at IS NULL")
            .bind(org).bind(principal).execute(&mut *conn).await?;
        sqlx::query("DELETE FROM admin_delegations WHERE org_id = $1 AND principal_id = $2")
            .bind(org)
            .bind(principal)
            .execute(conn)
            .await?;
    }
    Ok(())
}

pub async fn put_query_client(
    conn: &mut PgConnection,
    issuer: &str,
    app: &str,
    client: &str,
    subject: &str,
    orgs: Option<&[String]>,
    enabled: bool,
) -> Result<(), ApiError> {
    slug(app)?;
    text(client, 255)?;
    text(subject, 255)?;
    let uses_abac = orgs.is_none();
    let orgs = orgs.unwrap_or_default();
    if orgs.len() > 500 || (!uses_abac && enabled && orgs.is_empty()) {
        return Err(ApiError::BadRequest(
            "Register 1 to 500 organizations for an enabled query client",
        ));
    }
    for org in orgs {
        slug(org)?;
    }
    let result = sqlx::query(
        "INSERT INTO query_clients (issuer, client_id, subject, app_id, enabled, uses_abac) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (issuer, client_id) DO UPDATE SET enabled = EXCLUDED.enabled, uses_abac = EXCLUDED.uses_abac
           WHERE query_clients.subject = EXCLUDED.subject AND query_clients.app_id = EXCLUDED.app_id",
    ).bind(issuer).bind(client).bind(subject).bind(app).bind(enabled).bind(uses_abac).execute(&mut *conn).await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::Conflict(
            "The client already belongs to a different subject or application",
        ));
    }
    sqlx::query("DELETE FROM query_organizations WHERE issuer = $1 AND client_id = $2")
        .bind(issuer)
        .bind(client)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO query_organizations (issuer, client_id, app_id, org_id)
                 SELECT $1, $2, $3, org FROM UNNEST($4::text[]) AS org ON CONFLICT DO NOTHING",
    )
    .bind(issuer)
    .bind(client)
    .bind(app)
    .bind(orgs)
    .execute(conn)
    .await?;
    Ok(())
}
