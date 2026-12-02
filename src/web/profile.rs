use std::io::Cursor;

use axum::{
    Form, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use image::{ImageFormat, ImageReader, Limits};
use serde::Deserialize;
use sqlx::FromRow;
use tokio::sync::Semaphore;

use super::{Session, config, escape, redirect, secure, session, verify_csrf};
use crate::{AppState, http::ApiError, model::text};

const MAX_UPLOAD: usize = 1024 * 1024;
static AVATAR_DECODERS: Semaphore = Semaphore::const_new(1);

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/account/profile", post(update_profile))
        .route(
            "/account/avatar",
            get(avatar)
                .delete(remove_avatar)
                .merge(post(upload_avatar).layer(DefaultBodyLimit::max(MAX_UPLOAD))),
        )
        .route(
            "/assets/account.js",
            get(|| async {
                super::asset(
                    "text/javascript; charset=utf-8",
                    include_str!("../../web/account.js"),
                )
            }),
        )
}

#[derive(Default, FromRow)]
struct Profile {
    display_name: String,
    bio: String,
    has_avatar: bool,
}

pub(super) async fn account_page(state: &AppState, account: &Session) -> Result<String, ApiError> {
    let profile: Profile = sqlx::query_as("SELECT display_name, bio, avatar_png IS NOT NULL AS has_avatar FROM account_profiles WHERE principal_id = $1")
        .bind(account.principal_id).fetch_optional(&state.db).await?.unwrap_or_default();
    let username = account
        .name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or("已登录");
    let heading = if profile.display_name.is_empty() {
        username
    } else {
        &profile.display_name
    };
    let avatar = if profile.has_avatar {
        "<img src=\"/account/avatar\" alt=\"\" width=\"80\" height=\"80\">"
    } else {
        ""
    };
    let security = if config(state)?.keycloak_totp {
        let console = escape(&format!(
            "{}/account/",
            state.oidc.issuer().trim_end_matches('/')
        ));
        format!(
            r#"<section class="card profile-section"><h2>登录与安全</h2><div class="security-links">
          <a class="button secondary" href="/security/password">修改密码</a>
          <a class="button secondary" href="/security/email">设置邮箱</a>
          <a class="button secondary" href="/security/totp">添加验证器</a>
          <a class="button secondary" href="{console}account-security/signing-in">管理双因素验证</a>
        </div></section>"#
        )
    } else {
        String::new()
    };
    let slots = [
        ("csrf", account.csrf.clone()),
        ("heading", escape(heading)),
        ("username", escape(username)),
        ("display_name", escape(&profile.display_name)),
        ("bio", escape(&profile.bio)),
        ("avatar", avatar.into()),
        (
            "avatar_hidden",
            if profile.has_avatar { "" } else { "hidden" }.into(),
        ),
        ("security", security),
    ];
    let mut page = String::new();
    let mut remainder = include_str!("../../web/account.html");
    while let Some((before, slot)) = remainder.split_once("{{") {
        let (name, after) = slot
            .split_once("}}")
            .expect("closed account template placeholder");
        page.push_str(before);
        page.push_str(
            &slots
                .iter()
                .find(|(key, _)| *key == name)
                .expect("known account template placeholder")
                .1,
        );
        remainder = after;
    }
    page.push_str(remainder);
    Ok(page)
}

#[derive(Deserialize)]
struct ProfileForm {
    csrf: String,
    display_name: String,
    bio: String,
}

async fn update_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(input): Form<ProfileForm>,
) -> Result<Response, ApiError> {
    let account = session(&state, &headers)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    verify_csrf(&account, Some(&input.csrf))?;
    let display_name = input.display_name.trim();
    let bio = input.bio.trim();
    if !display_name.is_empty() {
        text(display_name, 120)?;
    }
    if bio.len() > 1500
        || bio
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(ApiError::BadRequest("Invalid profile bio"));
    }
    let result = sqlx::query("INSERT INTO account_profiles (principal_id, display_name, bio)
        SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM browser_sessions WHERE id_hash = $4 AND expires_at > now())
        ON CONFLICT (principal_id) DO UPDATE SET display_name = EXCLUDED.display_name, bio = EXCLUDED.bio")
        .bind(account.principal_id).bind(display_name).bind(bio).bind(account.hash).execute(&state.db).await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::Unauthorized);
    }
    Ok(redirect("/"))
}

async fn avatar(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let account = session(&state, &headers)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let png: Option<Vec<u8>> = sqlx::query_scalar("SELECT avatar_png FROM account_profiles WHERE principal_id = $1 AND avatar_png IS NOT NULL")
        .bind(account.principal_id).fetch_optional(&state.db).await?;
    Ok(secure(
        (
            [("content-type", "image/png")],
            png.ok_or(ApiError::NotFound)?,
        )
            .into_response(),
    ))
}

async fn upload_avatar(
    State(state): State<AppState>,
    request: Request,
) -> Result<StatusCode, Response> {
    let account = avatar_editor(&state, request.headers())
        .await
        .map_err(ApiError::into_response)?;
    let bytes = Bytes::from_request(request, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    save_avatar(&state, account, bytes)
        .await
        .map_err(ApiError::into_response)
}

async fn save_avatar(
    state: &AppState,
    account: Session,
    bytes: Bytes,
) -> Result<StatusCode, ApiError> {
    let permit = AVATAR_DECODERS
        .try_acquire()
        .map_err(|_| ApiError::Unavailable)?;
    let png = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        normalize_avatar(&bytes)
    })
    .await
    .map_err(|_| ApiError::Internal)??;
    let result = sqlx::query("INSERT INTO account_profiles (principal_id, avatar_png)
        SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM browser_sessions WHERE id_hash = $3 AND expires_at > now())
        ON CONFLICT (principal_id) DO UPDATE SET avatar_png = EXCLUDED.avatar_png")
        .bind(account.principal_id).bind(png).bind(account.hash).execute(&state.db).await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::Unauthorized);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let account = avatar_editor(&state, &headers).await?;
    sqlx::query(
        "UPDATE account_profiles SET avatar_png = NULL WHERE principal_id = $1
        AND EXISTS (SELECT 1 FROM browser_sessions WHERE id_hash = $2 AND expires_at > now())",
    )
    .bind(account.principal_id)
    .bind(account.hash)
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn avatar_editor(state: &AppState, headers: &HeaderMap) -> Result<Session, ApiError> {
    let account = session(state, headers)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    verify_csrf(
        &account,
        headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok()),
    )?;
    Ok(account)
}

fn normalize_avatar(input: &[u8]) -> Result<Vec<u8>, ApiError> {
    let invalid =
        |_| ApiError::BadRequest("Use a valid PNG, JPEG or WebP image up to 2048 × 2048 pixels");
    let mut reader = ImageReader::new(Cursor::new(input))
        .with_guessed_format()
        .map_err(|_| ApiError::BadRequest("Could not identify image format"))?;
    if !matches!(
        reader.format(),
        Some(ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP)
    ) {
        return Err(ApiError::BadRequest("Use PNG, JPEG or WebP"));
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(24 * 1024 * 1024);
    reader.limits(limits);
    let source = reader.decode().map_err(invalid)?;
    let side = source.width().min(source.height());
    let square = source.crop_imm(
        (source.width() - side) / 2,
        (source.height() - side) / 2,
        side,
        side,
    );
    let small = if side > 192 {
        square.thumbnail(192, 192)
    } else {
        square
    }
    .into_rgba8();
    let mut output = Cursor::new(Vec::new());
    small
        .write_to(&mut output, ImageFormat::Png)
        .map_err(|_| ApiError::Internal)?;
    Ok(output.into_inner())
}
