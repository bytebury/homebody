use crate::config::Credentials;
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_TYPE};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub struct HomebodyClient {
    http: Client,
    creds: Credentials,
}

pub struct DumpDownload {
    pub filename: String,
    pub bytes: Vec<u8>,
}

impl HomebodyClient {
    pub fn new(creds: Credentials) -> Result<Self, String> {
        let http = Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(format!("homebody-cli/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("Failed initializing HTTP client: {e}"))?;
        Ok(Self { http, creds })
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

    pub async fn dump_database(&self, service_id: i32, gzip: bool) -> Result<DumpDownload, String> {
        let fmt = if gzip { "gz" } else { "sql" };
        let url = format!(
            "{}/api/cli/services/{service_id}/database/dump?format={fmt}",
            self.creds.url
        );
        let resp = self
            .http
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

        let filename = resp
            .headers()
            .get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_filename_from_disposition)
            .unwrap_or_else(|| format!("service-{service_id}.{fmt}"));

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed reading dump stream: {e}"))?
            .to_vec();

        Ok(DumpDownload { filename, bytes })
    }
}

fn parse_filename_from_disposition(header: &str) -> Option<String> {
    let marker = "filename=\"";
    let start = header.find(marker)? + marker.len();
    let rest = &header[start..];
    let end = rest.find('"')?;
    let name = rest[..end].trim();
    (!name.is_empty()).then(|| name.to_string())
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
    }
}
