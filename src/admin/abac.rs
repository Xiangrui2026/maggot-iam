use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, types::Json};
use uuid::Uuid;

use crate::{
    http::ApiError,
    model::{permission_app, slug, text},
};

#[derive(Copy, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    Subject,
    Resource,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "subject",
            Self::Resource => "resource",
        }
    }
}

#[derive(Copy, Clone, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub(super) enum ValueType {
    String,
    Boolean,
    Number,
    StringSet,
}

impl ValueType {
    fn accepts(self, value: &Value) -> bool {
        match self {
            Self::String => valid_string(value),
            Self::Boolean => value.is_boolean(),
            Self::Number => value.is_number(),
            Self::StringSet => value
                .as_array()
                .is_some_and(|items| items.len() <= 64 && items.iter().all(valid_string)),
        }
    }
}

fn valid_string(value: &Value) -> bool {
    value.as_str().is_some_and(|value| text(value, 255).is_ok())
}

#[derive(Copy, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    Exists,
    Eq,
    Contains,
    Gte,
    Lte,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Condition {
    source: Source,
    key: String,
    op: Op,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
}

pub(super) async fn put_attribute(
    conn: &mut PgConnection,
    app: &str,
    source: Source,
    key: &str,
    value_type: ValueType,
) -> Result<(), ApiError> {
    slug(app)?;
    slug(key)?;
    let result = sqlx::query(
        "INSERT INTO attribute_definitions (app_id, source, key, value_type) VALUES ($1, $2, $3, $4)
         ON CONFLICT (app_id, source, key) DO UPDATE SET value_type = EXCLUDED.value_type
         WHERE attribute_definitions.value_type = EXCLUDED.value_type",
    ).bind(app).bind(source.as_str()).bind(key).bind(value_type).execute(conn).await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::Conflict(
            "Attribute type is immutable; use a new key",
        ));
    }
    Ok(())
}

async fn attribute_type(
    conn: &mut PgConnection,
    app: &str,
    source: Source,
    key: &str,
) -> Result<ValueType, ApiError> {
    sqlx::query_scalar("SELECT value_type FROM attribute_definitions WHERE app_id = $1 AND source = $2 AND key = $3")
        .bind(app).bind(source.as_str()).bind(key).fetch_optional(conn).await?
        .ok_or(ApiError::BadRequest("Register the attribute in this application first"))
}

pub(super) async fn put_subject_attribute(
    conn: &mut PgConnection,
    app: &str,
    principal: Uuid,
    key: &str,
    value: Value,
) -> Result<(), ApiError> {
    slug(app)?;
    slug(key)?;
    if value.is_null() {
        sqlx::query(
            "DELETE FROM subject_attributes WHERE app_id = $1 AND principal_id = $2 AND key = $3",
        )
        .bind(app)
        .bind(principal)
        .bind(key)
        .execute(conn)
        .await?;
        return Ok(());
    }
    if !attribute_type(conn, app, Source::Subject, key)
        .await?
        .accepts(&value)
    {
        return Err(ApiError::BadRequest(
            "Attribute value does not match its declared type",
        ));
    }
    sqlx::query(
        "INSERT INTO subject_attributes (app_id, principal_id, key, value) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (app_id, principal_id, key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(app)
    .bind(principal)
    .bind(key)
    .bind(Json(value))
    .execute(conn)
    .await?;
    Ok(())
}

pub(super) async fn put_policy(
    conn: &mut PgConnection,
    app: &str,
    key: &str,
    permission: &str,
    enabled: bool,
    conditions: &[Condition],
) -> Result<(), ApiError> {
    slug(key)?;
    if permission_app(permission)? != app || !(1..=16).contains(&conditions.len()) {
        return Err(ApiError::BadRequest(
            "Expected a permission in this application and 1 to 16 conditions",
        ));
    }
    for condition in conditions {
        slug(&condition.key)?;
        let kind = attribute_type(conn, app, condition.source, &condition.key).await?;
        let valid = match (condition.op, kind, condition.value.as_ref()) {
            (Op::Exists, _, None) => true,
            (Op::Eq, ValueType::String | ValueType::Boolean | ValueType::Number, Some(value)) => {
                kind.accepts(value)
            }
            (Op::Contains, ValueType::StringSet, Some(value)) => valid_string(value),
            (Op::Gte | Op::Lte, ValueType::Number, Some(value)) => value.is_number(),
            _ => false,
        };
        if !valid {
            return Err(ApiError::BadRequest(
                "Policy comparison or value does not match its attribute type",
            ));
        }
    }
    sqlx::query("INSERT INTO access_policies (app_id, key, permission, enabled, conditions) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (app_id, key) DO UPDATE SET permission = EXCLUDED.permission, enabled = EXCLUDED.enabled, conditions = EXCLUDED.conditions")
        .bind(app).bind(key).bind(permission).bind(enabled).bind(Json(conditions)).execute(conn).await?;
    Ok(())
}

pub(super) async fn set_policy_enabled(
    conn: &mut PgConnection,
    app: &str,
    key: &str,
    enabled: bool,
) -> Result<(), ApiError> {
    slug(app)?;
    slug(key)?;
    let result =
        sqlx::query("UPDATE access_policies SET enabled = $3 WHERE app_id = $1 AND key = $2")
            .bind(app)
            .bind(key)
            .bind(enabled)
            .execute(conn)
            .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(())
}
