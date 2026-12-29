//! Pure-Rust Web Push notifications (RFC 8291 `aes128gcm` + RFC 8292 VAPID ES256).
//!
//! Smart defaults: on first startup, Homebody automatically generates a P-256
//! VAPID keypair and stores the private key encrypted at rest in
//! `push_vapid_keys` — zero manual key setup required. Operators may still
//! supply `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` via environment variables.

use crate::domain::push_subscription::PushSubscription;
use crate::infra::db::{DbPool, SharedDatabase};
use crate::infra::encryption;
use crate::prelude::*;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand::RngExt;
use sha2::Sha256;
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

#[derive(Clone)]
struct VapidKeys {
    /// Uncompressed 65-byte P-256 public key encoded as base64url (no padding).
    public_key_b64: String,
    /// Raw 32-byte P-256 secret scalar bytes.
    private_bytes: [u8; 32],
    /// VAPID `sub` claim (`mailto:...` or `https://...`).
    subject: String,
}

static VAPID: OnceLock<VapidKeys> = OnceLock::new();

fn vapid_subject() -> String {
    env::var("VAPID_SUBJECT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "mailto:alerts@homebody.local".to_string())
}

fn generate_vapid_keypair() -> ([u8; 32], String) {
    let mut raw = [0u8; 32];
    loop {
        rand::rng().fill(&mut raw);
        if let Ok(secret) = SecretKey::from_slice(&raw) {
            let public_bytes = secret.public_key().to_encoded_point(false);
            let public_b64 = URL_SAFE_NO_PAD.encode(public_bytes.as_bytes());
            return (raw, public_b64);
        }
    }
}

fn decode_private_bytes(b64: &str) -> Result<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|_| AppError::Internal("Invalid VAPID private key encoding".to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| AppError::Internal("VAPID private key must be 32 bytes".to_string()))?;
    // Validate it's a valid P-256 scalar
    SecretKey::from_slice(&arr)
        .map_err(|_| AppError::Internal("Invalid P-256 VAPID scalar".to_string()))?;
    Ok(arr)
}

/// Initializes the process-wide VAPID keypair from env vars or `push_vapid_keys`.
pub async fn init(db: &DbPool) {
    let subject = vapid_subject();

    if let (Ok(pub_env), Ok(priv_env)) =
        (env::var("VAPID_PUBLIC_KEY"), env::var("VAPID_PRIVATE_KEY"))
        && !pub_env.trim().is_empty()
        && !priv_env.trim().is_empty()
    {
        let private_bytes =
            decode_private_bytes(&priv_env).expect("VAPID_PRIVATE_KEY must be base64url 32 bytes");
        let _ = VAPID.set(VapidKeys {
            public_key_b64: pub_env.trim().to_string(),
            private_bytes,
            subject,
        });
        return;
    }

    let keys = load_or_create_db_vapid(db, subject).await;
    let _ = VAPID.set(keys);
}

async fn load_or_create_db_vapid(db: &DbPool, subject: String) -> VapidKeys {
    if let Some(row) =
        sqlx::query!("SELECT public_key, private_key FROM push_vapid_keys WHERE id = 1")
            .fetch_optional(db)
            .await
            .expect("Failed to read push_vapid_keys")
    {
        let priv_b64 =
            encryption::decrypt(&row.private_key).expect("Failed to decrypt VAPID private key");
        let private_bytes =
            decode_private_bytes(&priv_b64).expect("Stored VAPID private key is invalid");
        return VapidKeys {
            public_key_b64: row.public_key,
            private_bytes,
            subject,
        };
    }

    let (raw_priv, pub_b64) = generate_vapid_keypair();
    let priv_b64 = URL_SAFE_NO_PAD.encode(raw_priv);
    let enc_priv = encryption::encrypt(&priv_b64).expect("Failed to encrypt VAPID private key");

    sqlx::query!(
        "INSERT INTO push_vapid_keys (id, public_key, private_key) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING",
        pub_b64,
        enc_priv,
    )
    .execute(db)
    .await
    .expect("Failed to persist VAPID keys");

    let row = sqlx::query!("SELECT public_key, private_key FROM push_vapid_keys WHERE id = 1")
        .fetch_one(db)
        .await
        .expect("Failed to reload VAPID keys");
    let stored_priv_b64 =
        encryption::decrypt(&row.private_key).expect("Failed to decrypt stored VAPID private key");
    let private_bytes =
        decode_private_bytes(&stored_priv_b64).expect("Reloaded VAPID private key is invalid");

    VapidKeys {
        public_key_b64: row.public_key,
        private_bytes,
        subject,
    }
}

fn vapid_keys() -> &'static VapidKeys {
    VAPID.get_or_init(|| {
        #[cfg(test)]
        {
            let (private_bytes, public_key_b64) = generate_vapid_keypair();
            VapidKeys {
                public_key_b64,
                private_bytes,
                subject: "mailto:test@homebody.local".to_string(),
            }
        }
        #[cfg(not(test))]
        {
            panic!("infra::push::init must be called at startup before using Web Push")
        }
    })
}

/// Public VAPID key (base64url-unpadded uncompressed P-256 point) handed to the
/// browser's `PushManager.subscribe({ applicationServerKey })`.
pub fn public_vapid_key() -> &'static str {
    &vapid_keys().public_key_b64
}

#[derive(Debug, Clone, Serialize)]
pub struct PushMessage {
    pub title: String,
    pub body: String,
    pub url: String,
    pub tag: String,
    #[serde(skip_serializing)]
    pub urgency: &'static str,
}

impl PushMessage {
    pub fn info(
        title: impl Into<String>,
        body: impl Into<String>,
        url: impl Into<String>,
        tag: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            url: url.into(),
            tag: tag.into(),
            urgency: "normal",
        }
    }

    pub fn alert(
        title: impl Into<String>,
        body: impl Into<String>,
        url: impl Into<String>,
        tag: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            url: url.into(),
            tag: tag.into(),
            urgency: "high",
        }
    }
}

/// Fires a Web Push notification to all subscribed devices for `user_id` in the
/// background without blocking the HTTP request.
pub fn notify_user_background(db: SharedDatabase, user_id: PrimaryKey, message: PushMessage) {
    tokio::spawn(async move {
        if let Err(err) = send_to_user(db.as_ref(), user_id, &message).await {
            tracing::warn!(user_id, error = %err, "background web push delivery failed");
        }
    });
}

#[derive(Debug, Default)]
pub struct PushDeliveryReport {
    pub attempted: usize,
    pub delivered: usize,
    pub pruned: usize,
    pub failed: usize,
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn clamp_push_message(message: &PushMessage) -> PushMessage {
    // Keep serialized JSON well under RFC 8188 single-record `rs = 4096`
    // (leaving headroom for JSON escaping + 0x02 delimiter + 16-byte GCM tag).
    PushMessage {
        title: truncate_utf8_bytes(&message.title, 256),
        body: truncate_utf8_bytes(&message.body, 1500),
        url: truncate_utf8_bytes(&message.url, 512),
        tag: truncate_utf8_bytes(&message.tag, 128),
        urgency: message.urgency,
    }
}

/// Sends a Web Push notification to every subscribed device for `user_id` and
/// automatically prunes subscriptions that return `404` or `410`.
pub async fn send_to_user(
    db: &DbPool,
    user_id: PrimaryKey,
    message: &PushMessage,
) -> Result<PushDeliveryReport> {
    let subs = PushSubscription::list_for_user(db, user_id).await?;
    let mut report = PushDeliveryReport {
        attempted: subs.len(),
        ..Default::default()
    };
    if subs.is_empty() {
        return Ok(report);
    }

    let clamped = clamp_push_message(message);
    let payload_json = serde_json::to_vec(&clamped)
        .map_err(|e| AppError::Internal(format!("Failed to serialize push payload: {e}")))?;
    let keys = vapid_keys();

    for sub in subs {
        match send_single(keys, &sub, &payload_json, message.urgency).await {
            Ok(SendOutcome::Delivered) => {
                report.delivered += 1;
                let _ = PushSubscription::mark_used(db, sub.id).await;
            }
            Ok(SendOutcome::Gone) => {
                report.pruned += 1;
                let _ = PushSubscription::delete_by_id(db, sub.id).await;
            }
            Err(err) => {
                report.failed += 1;
                tracing::warn!(
                    subscription_id = sub.id,
                    error = %err,
                    "web push delivery to device failed"
                );
            }
        }
    }

    Ok(report)
}

enum SendOutcome {
    Delivered,
    Gone,
}

async fn send_single(
    keys: &VapidKeys,
    sub: &PushSubscription,
    plaintext: &[u8],
    urgency: &str,
) -> Result<SendOutcome> {
    crate::infra::plugins::hooks::validate_webhook_url(&sub.endpoint)?;
    let auth_header = build_vapid_authorization(keys, &sub.endpoint)?;
    let encrypted_body = encrypt_aes128gcm(plaintext, &sub.p256dh, &sub.auth)?;

    let response = crate::infra::plugins::hooks::public_http_client()
        .post(&sub.endpoint)
        .timeout(Duration::from_secs(10))
        .header("User-Agent", "homebody-webpush/0.1")
        .header("Authorization", auth_header)
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header("TTL", "86400")
        .header("Urgency", urgency)
        .body(encrypted_body)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Push relay request error: {e}")))?;

    let status = response.status();
    if status.is_success() {
        Ok(SendOutcome::Delivered)
    } else if status.as_u16() == 404 || status.as_u16() == 410 {
        Ok(SendOutcome::Gone)
    } else {
        Err(AppError::Internal(format!(
            "Push relay rejected message with HTTP {}",
            status.as_u16()
        )))
    }
}

/// Builds an RFC 8292 `Authorization: vapid t=<jwt>, k=<pub>` header signed with ES256.
fn build_vapid_authorization(keys: &VapidKeys, endpoint: &str) -> Result<String> {
    let parsed = Url::parse(endpoint)
        .map_err(|_| AppError::BadRequest("Invalid push endpoint URL".to_string()))?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(AppError::BadRequest(
            "Push endpoint must have a valid HTTPS origin".to_string(),
        ));
    }

    let exp = (Utc::now() + chrono::Duration::hours(12)).timestamp();
    let header_json = serde_json::json!({ "typ": "JWT", "alg": "ES256" });
    let claims_json = serde_json::json!({
        "aud": origin,
        "exp": exp,
        "sub": keys.subject,
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(header_json.to_string().as_bytes());
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{claims_b64}");

    let signing_key = SigningKey::from_slice(&keys.private_bytes)
        .map_err(|_| AppError::Internal("Invalid VAPID signing key".to_string()))?;
    let sig: Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());

    let jwt = format!("{signing_input}.{sig_b64}");
    Ok(format!("vapid t={jwt}, k={}", keys.public_key_b64))
}

/// Encrypts `plaintext` according to RFC 8291 (`aes128gcm` Web Push content encoding).
fn encrypt_aes128gcm(plaintext: &[u8], ua_public_b64: &str, auth_b64: &str) -> Result<Vec<u8>> {
    let ua_pub_bytes = URL_SAFE_NO_PAD
        .decode(ua_public_b64.trim())
        .map_err(|_| AppError::BadRequest("Invalid subscriber p256dh key".to_string()))?;
    let auth_bytes = URL_SAFE_NO_PAD
        .decode(auth_b64.trim())
        .map_err(|_| AppError::BadRequest("Invalid subscriber auth secret".to_string()))?;

    let ua_public = PublicKey::from_sec1_bytes(&ua_pub_bytes)
        .map_err(|_| AppError::BadRequest("Invalid P-256 subscriber public key".to_string()))?;
    let ua_uncompressed = ua_public.to_encoded_point(false);

    // Ephemeral application-server ECDH keypair + 16-byte random salt
    let mut ephem_bytes = [0u8; 32];
    let as_secret = loop {
        rand::rng().fill(&mut ephem_bytes);
        if let Ok(sk) = SecretKey::from_slice(&ephem_bytes) {
            break sk;
        }
    };
    let as_public_point = as_secret.public_key().to_encoded_point(false);
    let as_public_bytes = as_public_point.as_bytes();
    debug_assert_eq!(as_public_bytes.len(), 65);

    let shared_secret =
        p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua_public.as_affine());

    let mut salt = [0u8; 16];
    rand::rng().fill(&mut salt);

    encrypt_aes128gcm_with_inputs(
        plaintext,
        shared_secret.raw_secret_bytes().as_ref(),
        ua_uncompressed.as_bytes(),
        as_public_bytes,
        &auth_bytes,
        &salt,
    )
}

fn encrypt_aes128gcm_with_inputs(
    plaintext: &[u8],
    ecdh_secret: &[u8],
    ua_public: &[u8],
    as_public: &[u8],
    auth_secret: &[u8],
    salt: &[u8; 16],
) -> Result<Vec<u8>> {
    // Step 1: Derive 32-byte IKM via HKDF-SHA256(salt = auth_secret, ikm = ecdh_secret)
    let mut key_info = Vec::with_capacity(14 + ua_public.len() + as_public.len());
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(ua_public);
    key_info.extend_from_slice(as_public);

    let prk_key = Hkdf::<Sha256>::new(Some(auth_secret), ecdh_secret);
    let mut ikm = [0u8; 32];
    prk_key
        .expand(&key_info, &mut ikm)
        .map_err(|_| AppError::Internal("HKDF IKM derivation failed".to_string()))?;

    // Step 2: Derive 16-byte CEK and 12-byte Nonce via HKDF-SHA256(salt = salt, ikm = ikm)
    let prk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .map_err(|_| AppError::Internal("HKDF CEK derivation failed".to_string()))?;
    let mut nonce_bytes = [0u8; 12];
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce_bytes)
        .map_err(|_| AppError::Internal("HKDF nonce derivation failed".to_string()))?;

    // Step 3: Append RFC 8188 final-record padding delimiter 0x02
    let mut padded = Vec::with_capacity(plaintext.len() + 1);
    padded.extend_from_slice(plaintext);
    padded.push(0x02);

    let cipher = Aes128Gcm::new_from_slice(&cek)
        .map_err(|_| AppError::Internal("AES-128-GCM key error".to_string()))?;
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, padded.as_ref())
        .map_err(|_| AppError::Internal("AES-128-GCM encryption failed".to_string()))?;

    // Step 4: RFC 8188 aes128gcm header: salt(16) || rs(4) || idlen(1) || keyid(65) || ciphertext
    let record_size: u32 = 4096;
    let mut body = Vec::with_capacity(16 + 4 + 1 + as_public.len() + ciphertext.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&record_size.to_be_bytes());
    body.push(as_public.len() as u8);
    body.extend_from_slice(as_public);
    body.extend_from_slice(&ciphertext);

    Ok(body)
}

// Suppress unused import warning on EphemeralSecret if only SecretKey is used
#[allow(dead_code)]
fn _touch_ecdh(_: Option<EphemeralSecret>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn vapid_jwt_signature_verifies_against_public_key() {
        let (private_bytes, public_key_b64) = generate_vapid_keypair();
        let keys = VapidKeys {
            public_key_b64: public_key_b64.clone(),
            private_bytes,
            subject: "mailto:ops@homebody.local".to_string(),
        };

        let header =
            build_vapid_authorization(&keys, "https://fcm.googleapis.com/fcm/send/abc123").unwrap();
        assert!(header.starts_with("vapid t="));
        assert!(header.ends_with(&format!(", k={public_key_b64}")));

        let jwt = header
            .strip_prefix("vapid t=")
            .unwrap()
            .split(", k=")
            .next()
            .unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let pub_bytes = URL_SAFE_NO_PAD.decode(&public_key_b64).unwrap();
        let verifying = VerifyingKey::from_sec1_bytes(&pub_bytes).unwrap();
        verifying.verify(signing_input.as_bytes(), &sig).unwrap();

        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["aud"], "https://fcm.googleapis.com");
        assert_eq!(claims["sub"], "mailto:ops@homebody.local");
    }

    #[test]
    fn rfc8291_aes128gcm_payload_round_trips_for_subscriber() {
        // Generate a simulated mobile browser subscription keypair + 16-byte auth secret
        let (ua_priv_bytes, ua_pub_b64) = generate_vapid_keypair();
        let ua_secret = SecretKey::from_slice(&ua_priv_bytes).unwrap();
        let ua_pub_point = ua_secret.public_key().to_encoded_point(false);

        let auth_secret = [0x42u8; 16];
        let auth_b64 = URL_SAFE_NO_PAD.encode(auth_secret);

        let plaintext = br#"{"title":"Homebody","body":"Deploy succeeded"}"#;
        let body = encrypt_aes128gcm(plaintext, &ua_pub_b64, &auth_b64).unwrap();

        // Parse RFC 8188 header
        assert!(body.len() > 86);
        let salt: [u8; 16] = body[0..16].try_into().unwrap();
        let rs = u32::from_be_bytes(body[16..20].try_into().unwrap());
        assert_eq!(rs, 4096);
        let idlen = body[20] as usize;
        assert_eq!(idlen, 65);
        let as_pub_bytes = &body[21..21 + idlen];
        let ciphertext = &body[21 + idlen..];

        // Subscriber decrypts with its own private key
        let as_public = PublicKey::from_sec1_bytes(as_pub_bytes).unwrap();
        let shared =
            p256::ecdh::diffie_hellman(ua_secret.to_nonzero_scalar(), as_public.as_affine());

        let mut key_info = Vec::new();
        key_info.extend_from_slice(b"WebPush: info\0");
        key_info.extend_from_slice(ua_pub_point.as_bytes());
        key_info.extend_from_slice(as_pub_bytes);

        let prk_key = Hkdf::<Sha256>::new(Some(&auth_secret), shared.raw_secret_bytes().as_ref());
        let mut ikm = [0u8; 32];
        prk_key.expand(&key_info, &mut ikm).unwrap();

        let prk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut cek = [0u8; 16];
        prk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
            .unwrap();
        let mut nonce = [0u8; 12];
        prk.expand(b"Content-Encoding: nonce\0", &mut nonce)
            .unwrap();

        let cipher = Aes128Gcm::new_from_slice(&cek).unwrap();
        let nonce_val = Nonce::from(nonce);
        let decrypted = cipher.decrypt(&nonce_val, ciphertext).unwrap();
        assert_eq!(decrypted.last(), Some(&0x02));
        assert_eq!(&decrypted[..decrypted.len() - 1], plaintext);
    }
}
