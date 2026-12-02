use serde::{Deserialize, Serialize};

use crate::http::ApiError;

pub const ORGANIZATION: &str = "organization";
pub const APPLICATION: &str = "application";

pub fn slug(value: &str) -> Result<(), ApiError> {
    let mut chars = value.bytes();
    if value.len() <= 63
        && chars
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-' || ch == b'_')
    {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "Expected a lowercase identifier of at most 63 characters",
        ))
    }
}

pub fn text(value: &str, max: usize) -> Result<(), ApiError> {
    if value.is_empty()
        || value.len() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest("Invalid text value"));
    }
    Ok(())
}

pub fn permission_app(value: &str) -> Result<&str, ApiError> {
    let (app, name) = value.split_once(':').ok_or(ApiError::BadRequest(
        "Expected an application-qualified permission",
    ))?;
    slug(app)?;
    if name.len() > 128 || !name.split('.').all(|segment| slug(segment).is_ok()) {
        return Err(ApiError::BadRequest("Invalid permission name"));
    }
    Ok(app)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
}

impl Identity {
    pub fn validate(&self) -> Result<(), ApiError> {
        text(&self.issuer, 512)?;
        text(&self.subject, 255)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl Scope {
    pub fn validate(&self) -> Result<(), ApiError> {
        slug(&self.kind)?;
        match (self.kind.as_str(), self.id.as_deref()) {
            (ORGANIZATION | APPLICATION, None) => Ok(()),
            (kind, Some(id)) if kind != ORGANIZATION && kind != APPLICATION => text(id, 255),
            _ => Err(ApiError::BadRequest("Only resource scopes require an id")),
        }
    }

    pub fn reference(&self) -> &str {
        self.id.as_deref().unwrap_or_default()
    }
}
