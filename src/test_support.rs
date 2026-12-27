//! Helpers for the database tests (`#[sqlx::test]`). Each of those tests gets
//! its own fresh database with every migration applied, so they run in
//! parallel and never see each other's rows.

use crate::domain::user::{AuthProvider, CreateUser, Role, User};
use crate::infra::db::DbPool;
use crate::infra::images::Images;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

/// A verified email account with `role`, signed in from `ip`.
pub async fn insert_user(db: &DbPool, email: &str, role: Role, ip: &str) -> User {
    User::create(
        db,
        &CreateUser {
            country_id: None,
            region_id: None,
            city_id: None,
            email: email.to_string(),
            first_name: "Test".to_string(),
            last_name: Some("User".to_string()),
            full_name: "Test User".to_string(),
            image_url: String::new(),
            role,
            verified: true,
            auth_provider: AuthProvider::Email,
            locked: false,
            last_known_ip: ip.to_string(),
        },
    )
    .await
    .expect("insert test user")
}

/// A Bytebury stand-in on a local port: Uploader keeps files in memory and
/// Images hands back the bytes it was given (an "image" is 2000 × 1000, with
/// no transparency, unless its bytes start with `not an image`). It remembers
/// each request about a stored file, e.g. `("POST", "<id>")`,
/// `("GET", "<id>?w=24")` (a resize), `("GET", "<id>")` (the file itself) or
/// `("DELETE", "<id>")`.
///
/// One server for the whole run, so tests running in parallel each upload
/// bytes of their own and read back only the requests for those
/// (`requests_for`).
pub struct FakeBytebury {
    base_url: String,
    state: Arc<Mutex<FakeState>>,
}

#[derive(Default)]
struct FakeState {
    base_url: String,
    /// Every file by id, kept after a delete so its requests stay findable.
    files: HashMap<i64, Vec<u8>>,
    deleted: HashSet<i64>,
    requests: Vec<(i64, String, String)>,
}

type Shared = State<Arc<Mutex<FakeState>>>;

const NOT_AN_IMAGE: &[u8] = b"not an image";

impl FakeBytebury {
    pub fn get() -> &'static Self {
        static FAKE: OnceLock<FakeBytebury> = OnceLock::new();
        FAKE.get_or_init(|| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let state = Arc::new(Mutex::new(FakeState {
                base_url: base_url.clone(),
                ..FakeState::default()
            }));
            let app = Self::router(state.clone());
            // Its own runtime: each `#[sqlx::test]` has one that ends with it.
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                        axum::serve(listener, app).await.unwrap()
                    })
            });
            Self { base_url, state }
        })
    }

    fn router(state: Arc<Mutex<FakeState>>) -> axum::Router {
        let refuse = |status: StatusCode| {
            (status, Json(serde_json::json!({"error": "refused"}))).into_response()
        };
        let info = move |Json(body): Json<serde_json::Value>| async move {
            let bytes = BASE64
                .decode(body["image"]["base64"].as_str().unwrap_or_default())
                .unwrap_or_default();
            if bytes.starts_with(NOT_AN_IMAGE) {
                return refuse(StatusCode::BAD_REQUEST);
            }
            Json(serde_json::json!({
                "format": "png", "mime_type": "image/png", "width": 2000, "height": 1000,
                "has_alpha": false, "color": "rgb8", "size_bytes": bytes.len(),
            }))
            .into_response()
        };
        let transform = move |State(state): Shared, Json(body): Json<serde_json::Value>| async move {
            let mut state = state.lock().unwrap();
            let image = &body["image"];
            let (bytes, (width, height)) = match image["url"].as_str() {
                Some(url) => {
                    let id: i64 = url.rsplit('/').next().unwrap().parse().unwrap();
                    let mut query = vec![];
                    let op = &body["operations"][0];
                    for (key, name) in [("width", "w"), ("height", "h"), ("fit", "fit")] {
                        if let Some(value) = op.get(key).filter(|v| *v != "contain") {
                            query.push(format!(
                                "{name}={}",
                                value.as_str().map_or(value.to_string(), str::to_string)
                            ));
                        }
                    }
                    state
                        .requests
                        .push((id, "GET".into(), format!("{id}?{}", query.join("&"))));
                    (state.files[&id].clone(), (1600, 800))
                }
                None => (
                    BASE64.decode(image["base64"].as_str().unwrap()).unwrap(),
                    (2000, 1000),
                ),
            };
            let op = &body["operations"][0];
            let (w, h) = match (op["width"].as_u64(), op["height"].as_u64()) {
                (Some(w), Some(h)) => (w, h),
                (Some(w), None) => (w, height * w / width),
                (None, Some(h)) => (width * h / height, h),
                (None, None) => (width, height),
            };
            let format = body["format"].as_str().unwrap();
            Json(serde_json::json!({
                "format": format, "mime_type": format!("image/{format}"), "width": w, "height": h,
                "size_bytes": bytes.len(), "data": BASE64.encode(&bytes),
            }))
        };
        let prepare = move |Json(body): Json<serde_json::Value>| async move {
            let bytes = BASE64
                .decode(body["image"]["base64"].as_str().unwrap())
                .unwrap();
            let max_side = body["max_side"].as_u64().unwrap_or(512);
            let max_bytes = body["max_bytes"].as_u64().unwrap_or(1024 * 1024) as usize;
            let format = body["format"].as_str().unwrap_or("jpeg");
            let out = if bytes.len() > max_bytes {
                bytes[..max_bytes].to_vec()
            } else {
                bytes
            };
            Json(serde_json::json!({
                "format": format,
                "mime_type": format!("image/{format}"),
                "width": max_side,
                "height": max_side / 2,
                "size_bytes": out.len(),
                "data": BASE64.encode(&out),
            }))
        };
        let upload = |State(state): Shared, body: Bytes| async move {
            let mut state = state.lock().unwrap();
            let id = state.files.len() as i64 + 1;
            let size = body.len() as i64;
            state.files.insert(id, body.to_vec());
            state.requests.push((id, "POST".into(), id.to_string()));
            let url = format!("{}/raw/{id}", state.base_url);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": id,
                    "name": format!("file-{id}.bin"),
                    "content_type": "application/octet-stream",
                    "size_bytes": size,
                    "public_url": null,
                    "expires_at": null,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                    "has_thumbnail": false,
                    "url": url,
                    "url_expires_at": "2026-01-01T01:00:00Z",
                })),
            )
        };
        let link = move |State(state): Shared, Path(id): Path<i64>| async move {
            let state = state.lock().unwrap();
            let Some(bytes) = state.files.get(&id) else {
                return refuse(StatusCode::NOT_FOUND);
            };
            if state.deleted.contains(&id) {
                return refuse(StatusCode::NOT_FOUND);
            }
            Json(serde_json::json!({
                "id": id,
                "name": format!("file-{id}.bin"),
                "content_type": "application/octet-stream",
                "size_bytes": bytes.len() as i64,
                "public_url": null,
                "expires_at": null,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "has_thumbnail": false,
                "url": format!("{}/raw/{id}", state.base_url),
                "url_expires_at": "2026-01-01T01:00:00Z",
            }))
            .into_response()
        };
        let delete = move |State(state): Shared, Path(id): Path<i64>| async move {
            let mut state = state.lock().unwrap();
            state.requests.push((id, "DELETE".into(), id.to_string()));
            if !state.deleted.insert(id) {
                return refuse(StatusCode::NOT_FOUND);
            }
            let size = state.files.get(&id).map_or(0, |b| b.len() as i64);
            Json(serde_json::json!({
                "id": id,
                "name": format!("file-{id}.bin"),
                "content_type": "application/octet-stream",
                "size_bytes": size,
                "public_url": null,
                "expires_at": null,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "has_thumbnail": false,
            }))
            .into_response()
        };
        let raw = |State(state): Shared, Path(id): Path<i64>| async move {
            let mut state = state.lock().unwrap();
            state.requests.push((id, "GET".into(), id.to_string()));
            state.files[&id].clone()
        };
        axum::Router::new()
            .route("/images/v1/images/info", post(info))
            .route("/images/v1/images/transform", post(transform))
            .route("/images/v1/images/prepare", post(prepare))
            .route("/uploader/v1/files", post(upload))
            .route("/uploader/v1/files/{id}", get(link).delete(delete))
            .route("/raw/{id}", get(raw))
            // Pooled connections would outlive the test runtime that opened
            // them, so the client opens a new one for every request.
            .layer(axum::middleware::map_response(
                |mut response: Response| async move {
                    let close = HeaderValue::from_static("close");
                    response.headers_mut().insert(header::CONNECTION, close);
                    response
                },
            ))
            .with_state(state)
    }

    /// `Images` for a test's database, talking to this fake.
    pub fn images(&self, db: &DbPool) -> Images {
        Images::for_tests(Arc::new(db.clone()), self.base_url.clone())
    }

    /// The requests about the files stored from `bytes`, in order.
    pub fn requests_for(&self, bytes: &[u8]) -> Vec<(String, String)> {
        let state = self.state.lock().unwrap();
        state
            .requests
            .iter()
            .filter(|(id, _, _)| state.files.get(id).is_some_and(|b| b == bytes))
            .map(|(_, method, target)| (method.clone(), target.clone()))
            .collect()
    }

    /// The ids `requests_for(bytes)` deleted, in order.
    pub fn deleted(&self, bytes: &[u8]) -> Vec<String> {
        self.requests_for(bytes)
            .into_iter()
            .filter(|(method, _)| method == "DELETE")
            .map(|(_, id)| id)
            .collect()
    }
}
