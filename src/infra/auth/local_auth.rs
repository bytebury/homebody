//! Self-hosted authentication helpers:
//! - 1-click single-use QR phone pairing tokens (5-minute TTL, inline SVG QR)

use crate::domain::user::User;
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qrcode::QrCode;
use qrcode::render::svg;
use rand::RngExt;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

pub const PAIR_TOKEN_TTL_MINUTES: i64 = 5;

#[derive(Debug, Clone)]
pub struct DevicePairInfo {
    pub pair_url: String,
    pub qr_svg: String,
    pub expires_minutes: i64,
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn random_pair_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    format!("hbp_{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub async fn create_pair_token(
    db: &PgPool,
    user_id: PrimaryKey,
    base_url: &str,
) -> Result<DevicePairInfo> {
    let _ =
        sqlx::query!("DELETE FROM device_pair_tokens WHERE expires_at < NOW() OR consumed = TRUE")
            .execute(db)
            .await;

    let raw_token = random_pair_token();
    let token_hash = sha256_hex(&raw_token);
    let expires_at = Utc::now() + chrono::Duration::minutes(PAIR_TOKEN_TTL_MINUTES);

    sqlx::query!(
        r#"
        INSERT INTO device_pair_tokens (token_hash, user_id, expires_at)
        VALUES ($1, $2, $3)
        "#,
        token_hash,
        user_id,
        expires_at,
    )
    .execute(db)
    .await?;

    let pair_url = format!(
        "{}/auth/pair?token={raw_token}",
        base_url.trim_end_matches('/')
    );
    let code = QrCode::new(pair_url.as_bytes())
        .map_err(|e| AppError::Internal(format!("QR code generation failed: {e}")))?;
    let qr_svg = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .dark_color(svg::Color("#0a0a0d"))
        .light_color(svg::Color("#f3f3f6"))
        .build();

    Ok(DevicePairInfo {
        pair_url,
        qr_svg,
        expires_minutes: PAIR_TOKEN_TTL_MINUTES,
    })
}

pub async fn consume_pair_token(db: &PgPool, raw_token: &str) -> Result<User> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "This pairing link is invalid or expired. Generate a fresh QR code on your home server."
                .into(),
        ));
    }
    let token_hash = sha256_hex(trimmed);
    let user_id = sqlx::query_scalar!(
        r#"
        UPDATE device_pair_tokens
        SET consumed = TRUE
        WHERE token_hash = $1
          AND consumed = FALSE
          AND expires_at > NOW()
        RETURNING user_id
        "#,
        token_hash
    )
    .fetch_optional(db)
    .await?
    .ok_or_else(|| {
        AppError::BadRequest(
            "This pairing QR code has expired or was already used. Click Pair Phone again on your computer."
                .into(),
        )
    })?;

    let user = User::find_by_id(db, user_id).await?;
    if user.locked {
        return Err(AppError::Forbidden("This account is locked.".into()));
    }
    Ok(user)
}
