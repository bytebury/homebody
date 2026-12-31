use crate::config::Credentials;
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_TYPE};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub struct HomebodyClient {
    http: Client,
    stream_http: Client,
    creds: Credentials,
}

pub struct DumpStreamResult {
    pub target: String,
    pub bytes: u64,
}

impl HomebodyClient {
    pub fn new(creds: Credentials) -> Result<Self, String> {
        let ua = format!("homebody-cli/{}", env!("CARGO_PKG_VERSION"));
        let http = Client::builder()
            .timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(&ua)
            .build()
            .map_err(|e| format!("Failed initializing HTTP client: {e}"))?;
        let stream_http = Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(&ua)
            .build()
            .map_err(|e| format!("Failed initializing streaming HTTP client: {e}"))?;
        Ok(Self {
            http,
            stream_http,
            creds,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.creds.url
    }

    fn mcp_url(&self) -> String {
        format!("{}/mcp", self.creds.url)
    }

    /// Sends a raw JSON-RPC 2.0 payload to `/mcp` and returns the raw JSON body
    /// (or `None` on HTTP 202 Accepted for notifications).
    pub async fn raw_mcp_rpc(&self, payload: &Value) -> Result<Option<Value>, String> {
        let resp = self
            .http
            .post(self.mcp_url())
            .header(AUTHORIZATION, format!("Bearer {}", self.creds.token))
            .header(CONTENT_TYPE, "application/json")
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("Request to {} failed: {e}", self.mcp_url()))?;

        let status = resp.status();
        if status == reqwest::StatusCode::ACCEPTED {
            return Ok(None);
        }

        let text = resp
            .text()
            .await
            .map_err(|e| format!("Failed reading response body: {e}"))?;
        if !status.is_success() {
            if let Ok(v) = serde_json::from_str::<Value>(&text)
                && let Some(msg) = v.pointer("/error/message").and_then(Value::as_str)
            {
                return Err(format!("HTTP {}: {msg}", status.as_u16()));
            }
            return Err(format!("HTTP {}: {}", status.as_u16(), text.trim()));
        }

        let parsed: Value = serde_json::from_str(&text)
            .map_err(|e| format!("Server returned invalid JSON: {e}"))?;
        Ok(Some(parsed))
    }

    pub async fn initialize(&self) -> Result<Value, String> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {
                    "name": "homebody-cli",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }
        });
        let resp = self
            .raw_mcp_rpc(&payload)
            .await?
            .ok_or_else(|| "Empty initialize response from server.".to_string())?;
        if let Some(msg) = resp.pointer("/error/message").and_then(Value::as_str) {
            return Err(msg.to_string());
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Calls an MCP tool and parses its JSON text payload (or returns raw string Value).
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments,
            }
        });
        let resp = self
            .raw_mcp_rpc(&payload)
            .await?
            .ok_or_else(|| format!("Empty response from tool `{name}`."))?;

        if let Some(msg) = resp.pointer("/error/message").and_then(Value::as_str) {
            return Err(msg.to_string());
        }

        let result = resp.get("result").cloned().unwrap_or(Value::Null);
        let text = result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("");
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(if text.is_empty() {
                format!("Tool `{name}` returned an error.")
            } else {
                text.to_string()
            });
        }

        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            Ok(parsed)
        } else {
            Ok(Value::String(text.to_string()))
        }
    }

    pub async fn dump_database_to(
        &self,
        service_id: i32,
        gzip: bool,
        output: Option<&str>,
    ) -> Result<DumpStreamResult, String> {
        use std::io::Write;

        let fmt = if gzip { "gz" } else { "sql" };
        let url = format!(
            "{}/api/cli/services/{service_id}/database/dump?format={fmt}",
            self.creds.url
        );
        let mut resp = self
            .stream_http
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.creds.token))
            .send()
            .await
            .map_err(|e| format!("Failed downloading dump from {url}: {e}"))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!(
                "Dump failed (HTTP {}): {}",
                status.as_u16(),
                body.trim()
            ));
        }

        let default_filename = resp
            .headers()
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_filename_from_disposition)
            .unwrap_or_else(|| format!("service-{service_id}.{fmt}"));

        let mut total_bytes: u64 = 0;
        if output == Some("-") {
            let mut stdout = std::io::stdout().lock();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| format!("Failed reading dump stream: {e}"))?
            {
                stdout
                    .write_all(&chunk)
                    .map_err(|e| format!("Failed writing dump to stdout: {e}"))?;
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            }
            Ok(DumpStreamResult {
                target: "-".to_string(),
                bytes: total_bytes,
            })
        } else {
            let target = output.unwrap_or(&default_filename).to_string();
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let mut file = open_opts
                .open(&target)
                .map_err(|e| format!("Failed creating {target}: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| format!("Failed reading dump stream: {e}"))?
            {
                file.write_all(&chunk)
                    .map_err(|e| format!("Failed writing {target}: {e}"))?;
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            }
            Ok(DumpStreamResult {
                target,
                bytes: total_bytes,
            })
        }
    }
}

fn parse_filename_from_disposition(header: &str) -> Option<String> {
    let marker = "filename=\"";
    let start = header.find(marker)? + marker.len();
    let rest = &header[start..];
    let end = rest.find('"')?;
    let raw = rest[..end].trim();
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('\0')
        || raw == "."
        || raw == ".."
    {
        return None;
    }
    let basename = std::path::Path::new(raw).file_name()?.to_str()?;
    (!basename.is_empty() && basename == raw).then(|| basename.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_disposition_filename() {
        assert_eq!(
            parse_filename_from_disposition("attachment; filename=\"app-db-20261228.sql.gz\""),
            Some("app-db-20261228.sql.gz".to_string())
        );
        assert_eq!(parse_filename_from_disposition("inline"), None);
        assert_eq!(
            parse_filename_from_disposition("attachment; filename=\"../../.bashrc\""),
            None
        );
        assert_eq!(
            parse_filename_from_disposition("attachment; filename=\"dir/file.sql\""),
            None
        );
        assert_eq!(
            parse_filename_from_disposition("attachment; filename=\"..\\evil.sql\""),
            None
        );
    }
}
