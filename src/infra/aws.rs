//! Pure-Rust AWS SigV4 client for Homebody Cloud automation:
//! - Short-lived ECR pull tokens (`ecr:GetAuthorizationToken`, cached 6h) so
//!   Fleet compute nodes pull private ECR images without `aws` CLI or IMDS.
//! - One-click idempotent AWS Cloud Provisioner (ECR + IAM CodeBuild role +
//!   CodeBuild project + zero-inbound Security Group + Ubuntu 24.04 Launch
//!   Template + EC2 Auto Scaling Group + CPU scaling policy).
//! - Live AWS Auto Scaling inspection & capacity scaling right from `/admin/cloud`.

use crate::infra::docker::RegistryPullAuth;
use crate::prelude::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

pub const ALLOWED_EC2_INSTANCE_TYPES: &[&str] = &[
    "t3.medium",
    "t3.large",
    "t3.xlarge",
    "m7i-flex.large",
    "m7i-flex.xlarge",
    "c7i.large",
    "c7i.xlarge",
];

const UBUNTU_2404_AMI_SSM_PARAM: &str =
    "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id";

#[derive(Debug, Clone)]
pub struct AwsCredentials {
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl AwsCredentials {
    pub fn is_complete(&self) -> bool {
        !self.region.trim().is_empty()
            && !self.access_key_id.trim().is_empty()
            && !self.secret_access_key.trim().is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct AwsSigV4Headers {
    pub amz_date: String,
    pub payload_hash: String,
    pub authorization: String,
}

#[derive(Debug, Clone)]
pub struct AwsAsgStatus {
    pub asg_name: String,
    pub desired_capacity: i32,
    pub min_size: i32,
    pub max_size: i32,
    pub running_instances: usize,
    pub healthy_instances: usize,
}

#[derive(Debug, Clone)]
pub struct ProvisionAwsInput {
    pub creds: AwsCredentials,
    pub server_url: String,
    pub enroll_token: String,
    pub region_tag: String,
    pub ecr_repo_name: String,
    pub codebuild_project_name: String,
    pub asg_name: String,
    pub instance_type: String,
    pub min_nodes: i32,
    pub max_nodes: i32,
    pub strict_isolation: bool,
}

#[derive(Debug, Clone)]
pub struct ProvisionAwsReport {
    pub account_id: String,
    pub ecr_repo_uri: String,
    pub codebuild_project: String,
    pub asg_name: String,
    pub steps: Vec<String>,
}

struct CachedEcrAuth {
    auth: RegistryPullAuth,
    fetched_at: Instant,
}

static ECR_TOKEN_CACHE: LazyLock<Mutex<HashMap<String, CachedEcrAuth>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static AWS_HTTP_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("AWS HTTP client")
});

/// Clears cached short-lived ECR pull credentials (called when disconnecting AWS).
pub fn clear_ecr_token_cache() {
    ECR_TOKEN_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

static LAST_AUTOSCALE_AT: LazyLock<Mutex<Option<Instant>>> = LazyLock::new(|| Mutex::new(None));

const AUTOSCALE_COOLDOWN: Duration = Duration::from_secs(300);
const AUTOSCALE_MIN_FREE_RAM_MIB: i64 = 1024;

/// Decides whether the Fleet headroom auto-scaler may safely request `+1` EC2
/// node. Never scales out when:
/// - 0 Fleet nodes have enrolled yet (prevents runaway loops when EC2 instances
///   cannot reach a local/private control plane URL)
/// - fewer Fleet nodes are online than `desired_capacity` (waits for booting or
///   un-enrolled EC2 instances instead of stacking extra scale-out calls)
/// - any online schedulable node still has >= 1 GiB free RAM headroom
/// - `desired_capacity` is already at or above `max_size` (or 0 / paused)
fn should_autoscale_fleet_out(
    online_fleet_nodes: usize,
    any_node_has_headroom: bool,
    asg: &AwsAsgStatus,
) -> bool {
    if any_node_has_headroom {
        return false;
    }
    if online_fleet_nodes == 0 || asg.desired_capacity <= 0 {
        return false;
    }
    if online_fleet_nodes < asg.desired_capacity as usize {
        return false;
    }
    if asg.running_instances < asg.desired_capacity as usize {
        return false;
    }
    asg.desired_capacity < asg.max_size
}

/// Checks Fleet headroom every 60s when AWS auto-scaling is enabled in Cloud
/// Compute mode. If every online compute node has dropped below 1 GiB free RAM
/// (or hit its container cap) and all desired EC2 nodes are already enrolled,
/// automatically requests `+1` EC2 compute node with a 5-min cooldown.
pub async fn maybe_autoscale_fleet(db: &sqlx::PgPool) {
    let caps = crate::infra::capabilities::current();
    if !caps.cloud_compute_enabled {
        return;
    }
    let Ok(Some(cfg)) = crate::infra::capabilities::load_db_config(db).await else {
        return;
    };
    if !cfg.aws_auto_scale_enabled || !cfg.is_aws_connected() || cfg.aws_asg_name.trim().is_empty()
    {
        return;
    }
    {
        let last = LAST_AUTOSCALE_AT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ts) = *last
            && ts.elapsed() < AUTOSCALE_COOLDOWN
        {
            return;
        }
    }

    let Ok(nodes) = crate::domain::fleet::FleetNode::list_all(db).await else {
        return;
    };
    let online_nodes: Vec<_> = nodes.iter().filter(|n| n.is_online()).collect();
    if online_nodes.is_empty() {
        // Never scale out blindly when zero Fleet nodes have enrolled yet;
        // otherwise unreachable/local control planes would runaway-scale to max.
        return;
    }
    let schedulable_with_headroom = online_nodes.iter().any(|n| {
        n.is_schedulable(
            AUTOSCALE_MIN_FREE_RAM_MIB,
            caps.require_strict_compute_nodes,
        )
    });
    if schedulable_with_headroom {
        return;
    }

    let creds = AwsCredentials {
        region: cfg.aws_region.clone(),
        access_key_id: cfg.aws_access_key_id.clone(),
        secret_access_key: cfg.aws_secret_access_key.clone(),
    };
    let Ok(Some(asg)) = describe_asg(&creds, &cfg.aws_asg_name).await else {
        return;
    };
    let online_aws_count = online_nodes
        .iter()
        .filter(|n| n.provider.eq_ignore_ascii_case("aws"))
        .count();
    if !should_autoscale_fleet_out(online_aws_count, schedulable_with_headroom, &asg) {
        return;
    }
    let next = (asg.desired_capacity + 1).min(asg.max_size);
    if set_asg_desired_capacity(&creds, &cfg.aws_asg_name, next)
        .await
        .is_ok()
    {
        *LAST_AUTOSCALE_AT.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        tracing::info!(
            asg_name = %cfg.aws_asg_name,
            previous_desired = asg.desired_capacity,
            new_desired = next,
            "auto-scaled AWS Fleet compute group due to low headroom"
        );
    }
}

pub fn validate_aws_region(region: &str) -> Result<()> {
    let r = region.trim();
    if r.is_empty()
        || r.len() > 32
        || !r
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || !r.contains('-')
    {
        return Err(AppError::BadRequest(
            "AWS region must look like 'us-east-2' or 'eu-central-1'.".into(),
        ));
    }
    Ok(())
}

pub fn validate_ec2_instance_type(raw: &str) -> Result<String> {
    let clean = raw.trim();
    if ALLOWED_EC2_INSTANCE_TYPES.contains(&clean) {
        Ok(clean.to_string())
    } else {
        Err(AppError::BadRequest(format!(
            "Unsupported EC2 instance type '{clean}'."
        )))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_lower(&h.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// RFC 3986 percent-encoding required for AWS Query API form bodies.
pub fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub fn encode_form_params(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Signs an AWS JSON-RPC POST request (`application/x-amz-json-1.1` with
/// `X-Amz-Target`) using AWS Signature Version 4.
pub fn sign_aws_json_v4(
    creds: &AwsCredentials,
    service: &str,
    host: &str,
    amz_target: &str,
    body: &[u8],
    now: DateTime<Utc>,
) -> AwsSigV4Headers {
    let region = creds.region.trim();
    let access_key = creds.access_key_id.trim();
    let secret_key = creds.secret_access_key.trim();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body);
    let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target";
    let canonical_headers = format!(
        "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-target:{amz_target}\n"
    );
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    AwsSigV4Headers {
        amz_date,
        payload_hash,
        authorization,
    }
}

/// Signs an AWS Query POST request (`application/x-www-form-urlencoded`) for
/// STS, IAM, EC2, and Auto Scaling using AWS Signature Version 4.
pub fn sign_aws_query_v4(
    service: &str,
    region: &str,
    host: &str,
    body: &[u8],
    access_key: &str,
    secret_key: &str,
    now: DateTime<Utc>,
) -> AwsSigV4Headers {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body);
    let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date";
    let canonical_headers = format!(
        "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    AwsSigV4Headers {
        amz_date,
        payload_hash,
        authorization,
    }
}

fn http_client() -> Result<&'static Client> {
    Ok(&AWS_HTTP_CLIENT)
}

async fn aws_json_rpc(
    client: &Client,
    creds: &AwsCredentials,
    service: &str,
    host_prefix: &str,
    target_prefix: &str,
    action: &str,
    payload: &Value,
) -> std::result::Result<Value, (String, String)> {
    let region = creds.region.trim();
    let host = format!("{host_prefix}.{region}.amazonaws.com");
    let url = format!("https://{host}/");
    let target = format!("{target_prefix}.{action}");
    let body = serde_json::to_vec(payload).map_err(|e| ("SerializeError".into(), e.to_string()))?;
    let sig = sign_aws_json_v4(creds, service, &host, &target, &body, Utc::now());

    let resp = client
        .post(&url)
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("Host", &host)
        .header("X-Amz-Date", &sig.amz_date)
        .header("X-Amz-Content-Sha256", &sig.payload_hash)
        .header("X-Amz-Target", &target)
        .header("Authorization", &sig.authorization)
        .body(body)
        .send()
        .await
        .map_err(|e| ("NetworkError".into(), e.without_url().to_string()))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let parsed = serde_json::from_str::<Value>(&text).ok();
        let code = parsed
            .as_ref()
            .and_then(|v| v.get("__type").and_then(|t| t.as_str()))
            .map(|s| s.rsplit('#').next().unwrap_or(s).to_string())
            .unwrap_or_else(|| format!("HTTP{}", status.as_u16()));
        let msg = parsed
            .as_ref()
            .and_then(|v| {
                v.get("message")
                    .or_else(|| v.get("Message"))
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err((code, msg));
    }
    serde_json::from_str::<Value>(&text).map_err(|e| {
        (
            "InvalidJson".into(),
            format!("Invalid JSON from {action}: {e}"),
        )
    })
}

#[derive(Clone, Copy)]
enum AwsQueryService {
    Sts,
    Iam,
    Ec2,
    AutoScaling,
}

async fn aws_query_xml(
    client: &Client,
    creds: &AwsCredentials,
    query_service: AwsQueryService,
    action: &str,
    extra_params: &[(&str, &str)],
) -> std::result::Result<String, (String, String)> {
    let region = creds.region.trim();
    let (service, signing_region, host, version) = match query_service {
        AwsQueryService::Sts => (
            "sts",
            region.to_string(),
            format!("sts.{region}.amazonaws.com"),
            "2011-06-15",
        ),
        AwsQueryService::Iam => (
            "iam",
            "us-east-1".to_string(),
            "iam.amazonaws.com".to_string(),
            "2010-05-08",
        ),
        AwsQueryService::Ec2 => (
            "ec2",
            region.to_string(),
            format!("ec2.{region}.amazonaws.com"),
            "2016-11-15",
        ),
        AwsQueryService::AutoScaling => (
            "autoscaling",
            region.to_string(),
            format!("autoscaling.{region}.amazonaws.com"),
            "2011-01-01",
        ),
    };
    let mut params = Vec::with_capacity(extra_params.len() + 2);
    params.push(("Action", action));
    params.push(("Version", version));
    params.extend_from_slice(extra_params);
    let body = encode_form_params(&params);
    let sig = sign_aws_query_v4(
        service,
        &signing_region,
        &host,
        body.as_bytes(),
        creds.access_key_id.trim(),
        creds.secret_access_key.trim(),
        Utc::now(),
    );

    let url = format!("https://{host}/");
    let resp = client
        .post(&url)
        .header(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .header("Host", &host)
        .header("X-Amz-Date", &sig.amz_date)
        .header("X-Amz-Content-Sha256", &sig.payload_hash)
        .header("Authorization", &sig.authorization)
        .body(body)
        .send()
        .await
        .map_err(|e| ("NetworkError".into(), e.without_url().to_string()))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let code = xml_tag(&text, "Code").unwrap_or_else(|| format!("HTTP{}", status.as_u16()));
        let msg = xml_tag(&text, "Message").unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err((code, msg));
    }
    Ok(text)
}

/// Extracts the inner text of the first `<tag>...</tag>` occurrence in an AWS
/// XML response and unescapes standard XML entities.
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(xml_unescape(rest[..end].trim()))
}

/// Extracts all occurrences of `<tag>...</tag>` in an AWS XML response.
pub fn xml_all_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find(&open) {
        let after_open = &cursor[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        out.push(xml_unescape(after_open[..end].trim()));
        cursor = &after_open[end + close.len()..];
    }
    out
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Calls AWS ECR `GetAuthorizationToken` via pure-Rust SigV4 and caches the
/// decoded Docker pull credentials (`AWS` + short-lived password) for 6 hours
/// so Fleet compute nodes never need the `aws` CLI or IMDS access.
pub async fn get_ecr_pull_auth(
    creds: &AwsCredentials,
    ecr_host: &str,
    ecr_region: &str,
) -> Option<RegistryPullAuth> {
    if !creds.is_complete() {
        return None;
    }
    let cache_key = format!("{}@{}", creds.access_key_id.trim(), ecr_host);
    {
        let cache = ECR_TOKEN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.get(&cache_key)
            && entry.fetched_at.elapsed() < Duration::from_secs(6 * 3600)
        {
            return Some(entry.auth.clone());
        }
    }

    let scoped = AwsCredentials {
        region: ecr_region.trim().to_string(),
        access_key_id: creds.access_key_id.clone(),
        secret_access_key: creds.secret_access_key.clone(),
    };
    if validate_aws_region(&scoped.region).is_err() {
        return None;
    }
    let client = http_client().ok()?;
    let val = aws_json_rpc(
        client,
        &scoped,
        "ecr",
        "api.ecr",
        "AmazonEC2ContainerRegistry_V20150921",
        "GetAuthorizationToken",
        &json!({}),
    )
    .await
    .map_err(|(code, msg)| {
        tracing::warn!(
            ecr_host = %ecr_host,
            code = %code,
            error = %msg,
            "failed to mint ECR pull token via SigV4"
        );
    })
    .ok()?;

    let b64 = val
        .pointer("/authorizationData/0/authorizationToken")
        .and_then(|v| v.as_str())?;
    let decoded = String::from_utf8(BASE64.decode(b64.trim()).ok()?).ok()?;
    let (username, password) = decoded.split_once(':')?;
    if password.is_empty() {
        return None;
    }
    let auth = RegistryPullAuth {
        host: ecr_host.to_string(),
        username: username.to_string(),
        password: password.to_string(),
    };
    ECR_TOKEN_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            cache_key,
            CachedEcrAuth {
                auth: auth.clone(),
                fetched_at: Instant::now(),
            },
        );
    Some(auth)
}

/// Resolves stored AWS credentials from either Cloud Provider config (preferred)
/// or Homebody Builds config so ECR pull auth and AWS automation share one key.
pub async fn resolve_stored_credentials(db: &sqlx::PgPool) -> Option<AwsCredentials> {
    if let Ok(Some(cloud)) = crate::infra::capabilities::load_db_config(db).await
        && !cloud.aws_region.trim().is_empty()
        && !cloud.aws_access_key_id.trim().is_empty()
        && !cloud.aws_secret_access_key.trim().is_empty()
    {
        return Some(AwsCredentials {
            region: cloud.aws_region,
            access_key_id: cloud.aws_access_key_id,
            secret_access_key: cloud.aws_secret_access_key,
        });
    }
    if let Ok(builds) = crate::infra::builds::load_config(db).await
        && !builds.aws_region.trim().is_empty()
        && !builds.aws_access_key_id.trim().is_empty()
        && !builds.aws_secret_access_key.trim().is_empty()
    {
        return Some(AwsCredentials {
            region: builds.aws_region,
            access_key_id: builds.aws_access_key_id,
            secret_access_key: builds.aws_secret_access_key,
        });
    }
    None
}

/// Automatically resolves a short-lived ECR pull credential when `image` points
/// at `*.dkr.ecr.<region>.amazonaws.com/...` and AWS credentials are configured.
pub async fn resolve_ecr_pull_auth_for_image(
    db: &sqlx::PgPool,
    image: &str,
) -> Option<RegistryPullAuth> {
    let (host, region) = crate::infra::docker::parse_aws_ecr_host_and_region(image)?;
    let creds = resolve_stored_credentials(db).await?;
    get_ecr_pull_auth(&creds, &host, &region).await
}

/// Calls AWS STS `GetCallerIdentity` to verify credentials and retrieve the
/// 12-digit AWS account ID.
pub async fn sts_get_caller_identity(creds: &AwsCredentials) -> Result<String> {
    validate_aws_region(&creds.region)?;
    let client = http_client()?;
    let xml = aws_query_xml(
        client,
        creds,
        AwsQueryService::Sts,
        "GetCallerIdentity",
        &[],
    )
    .await
    .map_err(|(code, msg)| AppError::BadRequest(format!("AWS STS auth failed ({code}): {msg}")))?;
    xml_tag(&xml, "Account")
        .filter(|a| !a.is_empty())
        .ok_or_else(|| AppError::BadRequest("AWS STS did not return an account ID.".into()))
}

/// Fetches live capacity and instance counts for an AWS EC2 Auto Scaling Group.
pub async fn describe_asg(creds: &AwsCredentials, asg_name: &str) -> Result<Option<AwsAsgStatus>> {
    validate_aws_region(&creds.region)?;
    let name = asg_name.trim();
    if name.is_empty() {
        return Ok(None);
    }
    let client = http_client()?;
    let xml = aws_query_xml(
        client,
        creds,
        AwsQueryService::AutoScaling,
        "DescribeAutoScalingGroups",
        &[("AutoScalingGroupNames.member.1", name)],
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!("AWS Auto Scaling lookup failed ({code}): {msg}"))
    })?;
    parse_asg_status_xml(&xml)
}

pub fn parse_asg_status_xml(xml: &str) -> Result<Option<AwsAsgStatus>> {
    let Some(asg_name) = xml_tag(xml, "AutoScalingGroupName") else {
        return Ok(None);
    };
    let desired_capacity = xml_tag(xml, "DesiredCapacity")
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0);
    let min_size = xml_tag(xml, "MinSize")
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0);
    let max_size = xml_tag(xml, "MaxSize")
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0);
    let lifecycle_states = xml_all_tags(xml, "LifecycleState");
    let running_instances = lifecycle_states
        .iter()
        .filter(|s| matches!(s.as_str(), "InService" | "Pending" | "Pending:Wait"))
        .count();
    let health_states = xml_all_tags(xml, "HealthStatus");
    let healthy_instances = health_states
        .iter()
        .filter(|s| s.eq_ignore_ascii_case("Healthy"))
        .count();
    Ok(Some(AwsAsgStatus {
        asg_name,
        desired_capacity,
        min_size,
        max_size,
        running_instances,
        healthy_instances,
    }))
}

/// Updates the desired instance count of an AWS EC2 Auto Scaling Group.
/// When `desired == 0`, lowers `MinSize` to `0` at the same time via
/// `UpdateAutoScalingGroup` so AWS immediately terminates all running EC2
/// instances instead of rejecting the scale-down against `MinSize`.
pub async fn set_asg_desired_capacity(
    creds: &AwsCredentials,
    asg_name: &str,
    desired: i32,
) -> Result<()> {
    validate_aws_region(&creds.region)?;
    let name = asg_name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest(
            "Configure an AWS Auto Scaling Group name first.".into(),
        ));
    }
    let clamped = desired.clamp(0, 32);
    let client = http_client()?;
    let current_min = describe_asg(creds, name)
        .await
        .ok()
        .flatten()
        .map(|s| s.min_size)
        .unwrap_or(0);
    if clamped == 0 || clamped < current_min {
        let desired_str = clamped.to_string();
        aws_query_xml(
            client,
            creds,
            AwsQueryService::AutoScaling,
            "UpdateAutoScalingGroup",
            &[
                ("AutoScalingGroupName", name),
                ("MinSize", &desired_str),
                ("DesiredCapacity", &desired_str),
            ],
        )
        .await
        .map_err(|(code, msg)| {
            AppError::BadRequest(format!("AWS scale-down failed ({code}): {msg}"))
        })?;
        return Ok(());
    }

    let desired_str = clamped.to_string();
    aws_query_xml(
        client,
        creds,
        AwsQueryService::AutoScaling,
        "SetDesiredCapacity",
        &[
            ("AutoScalingGroupName", name),
            ("DesiredCapacity", &desired_str),
            ("HonorCooldown", "false"),
        ],
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!("AWS SetDesiredCapacity failed ({code}): {msg}"))
    })?;
    Ok(())
}

/// Scales the AWS EC2 Auto Scaling Group down to `MinSize=0, DesiredCapacity=0`
/// so AWS terminates all running EC2 compute instances immediately ($0/hr EC2
/// compute billing) while leaving zero-cost definitions (empty ASG, Launch
/// Template, CodeBuild project, ECR repo) intact for instant resume.
/// Returns `Ok(true)` if an ASG existed and was scaled to 0, `Ok(false)` if no
/// ASG was found.
pub async fn pause_asg(creds: &AwsCredentials, asg_name: &str) -> Result<bool> {
    if describe_asg(creds, asg_name).await?.is_none() {
        return Ok(false);
    }
    set_asg_desired_capacity(creds, asg_name, 0).await?;
    Ok(true)
}

/// Starts a rolling AWS Auto Scaling Instance Refresh so all running EC2 Fleet
/// nodes are cleanly replaced with fresh instances booted from the Launch Template.
pub async fn start_asg_instance_refresh(creds: &AwsCredentials, asg_name: &str) -> Result<()> {
    validate_aws_region(&creds.region)?;
    let name = asg_name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest(
            "Configure an AWS Auto Scaling Group name first.".into(),
        ));
    }
    let client = http_client()?;
    aws_query_xml(
        client,
        creds,
        AwsQueryService::AutoScaling,
        "StartInstanceRefresh",
        &[
            ("AutoScalingGroupName", name),
            ("Strategy", "Rolling"),
            ("Preferences.MinHealthyPercentage", "0"),
        ],
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!("AWS StartInstanceRefresh failed ({code}): {msg}"))
    })?;
    Ok(())
}

/// Best-effort termination of an AWS EC2 instance inside the Auto Scaling Group
/// when its Fleet node row is removed from Homebody. With
/// `ShouldDecrementDesiredCapacity=false`, AWS immediately terminates the old
/// instance and launches a fresh replacement node to match DesiredCapacity.
pub async fn terminate_asg_instance_for_deleted_node(db: &sqlx::PgPool, instance_id: &str) {
    let clean = instance_id.trim();
    if !clean.starts_with("i-")
        || clean.len() < 10
        || clean.len() > 32
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return;
    }
    let Ok(Some(cfg)) = crate::infra::capabilities::load_db_config(db).await else {
        return;
    };
    if !cfg.is_aws_connected() {
        return;
    }
    let creds = AwsCredentials {
        region: cfg.aws_region.clone(),
        access_key_id: cfg.aws_access_key_id.clone(),
        secret_access_key: cfg.aws_secret_access_key.clone(),
    };
    let Ok(client) = http_client() else {
        return;
    };
    match aws_query_xml(
        client,
        &creds,
        AwsQueryService::AutoScaling,
        "TerminateInstanceInAutoScalingGroup",
        &[
            ("InstanceId", clean),
            ("ShouldDecrementDesiredCapacity", "false"),
        ],
    )
    .await
    {
        Ok(_) => info!(
            instance_id = %clean,
            "terminated deleted AWS Fleet node in Auto Scaling Group for automatic replacement"
        ),
        Err((code, msg)) => warn!(
            instance_id = %clean,
            code = %code,
            error = %msg,
            "could not terminate deleted AWS Fleet node in Auto Scaling Group"
        ),
    }
}

/// Idempotently provisions or reconciles Homebody's complete AWS Cloud PaaS
/// infrastructure directly via AWS APIs (zero manual console clicking):
/// 1. Verifies credentials & AWS account via STS `GetCallerIdentity`
/// 2. Creates/reuses immutable ECR repo (`homebody/release`)
/// 3. Creates/reuses least-privilege CodeBuild IAM Role with `HomebodyECRPush`
/// 4. Creates/reuses serverless AWS CodeBuild project (`homebody-cloud-builder`)
/// 5. Looks up latest Ubuntu 24.04 AMI via SSM + Default VPC/Subnets
/// 6. Creates/reuses zero-inbound Security Group (`homebody-fleet-sg`)
/// 7. Creates/updates EC2 Launch Template (`homebody-fleet-lt`) pre-wired to
///    Homebody Fleet Auto-Enrollment (`HOMEBODY_SERVER_URL` + `hb_enroll_...`)
/// 8. Creates/updates EC2 Auto Scaling Group (`homebody-fleet-asg`) + 65% CPU policy
pub async fn provision_aws_infrastructure(input: &ProvisionAwsInput) -> Result<ProvisionAwsReport> {
    validate_aws_region(&input.creds.region)?;
    let instance_type = validate_ec2_instance_type(&input.instance_type)?;
    let clean_server = input.server_url.trim().trim_end_matches('/');
    if !clean_server.starts_with("https://") {
        return Err(AppError::BadRequest(
            "Public Control Plane URL must start with https:// so AWS EC2 servers can reach Homebody."
                .into(),
        ));
    }
    if clean_server.contains("127.0.0.1") || clean_server.contains("localhost") {
        return Err(AppError::BadRequest(
            "AWS EC2 servers cannot connect to localhost/127.0.0.1. Enter your public HTTPS URL (e.g. https://homebody.cloud)."
                .into(),
        ));
    }

    let region = input.creds.region.trim();
    let ecr_repo = if input.ecr_repo_name.trim().is_empty() {
        "homebody/release"
    } else {
        input.ecr_repo_name.trim()
    };
    let cb_project = if input.codebuild_project_name.trim().is_empty() {
        "homebody-cloud-builder"
    } else {
        input.codebuild_project_name.trim()
    };
    let asg_name = if input.asg_name.trim().is_empty() {
        "homebody-fleet-asg"
    } else {
        input.asg_name.trim()
    };
    let min_nodes = input.min_nodes.clamp(0, 32);
    let max_nodes = input.max_nodes.clamp(min_nodes.max(1), 32);

    let client = http_client()?;
    let mut steps = Vec::new();

    // 1. Verify AWS credentials & get account ID
    let account_id = sts_get_caller_identity(&input.creds).await?;
    steps.push(format!("Verified AWS account {account_id} in {region}"));

    // 2. Ensure immutable ECR repository exists
    let (ecr_repo_uri, ecr_repo_arn) =
        ensure_ecr_repository(client, &input.creds, ecr_repo).await?;
    steps.push(format!("ECR repository ready: {ecr_repo_uri}"));

    // 3. Ensure CodeBuild IAM service role + least-privilege ECR push policy
    let cb_role_name = format!("homebody-cb-role-{region}");
    let cb_role_arn = ensure_codebuild_role(
        client,
        &input.creds,
        &cb_role_name,
        &account_id,
        region,
        cb_project,
        &ecr_repo_arn,
    )
    .await?;
    steps.push(format!("CodeBuild IAM role ready: {cb_role_name}"));

    // 4. Ensure AWS CodeBuild project exists
    ensure_codebuild_project(client, &input.creds, cb_project, &cb_role_arn).await?;
    steps.push(format!("AWS CodeBuild project ready: {cb_project}"));

    // 5. Resolve latest Ubuntu 24.04 AMI ID via SSM
    let ami_id = resolve_ubuntu_ami(client, &input.creds).await?;
    steps.push(format!("Resolved Ubuntu 24.04 AMI: {ami_id}"));

    // 6. Find default VPC + public subnets
    let (vpc_id, subnet_ids) = find_default_vpc_and_subnets(client, &input.creds).await?;
    steps.push(format!(
        "Using AWS VPC {vpc_id} ({} subnets)",
        subnet_ids.len()
    ));

    // 7. Ensure zero-inbound Security Group exists
    let sg_name = "homebody-fleet-compute-sg";
    let sg_id = ensure_zero_inbound_sg(client, &input.creds, &vpc_id, sg_name).await?;
    steps.push(format!("Zero-inbound Security Group ready: {sg_id}"));

    // 8. Ensure EC2 Launch Template exists with Homebody Auto-Enrollment User Data
    let lt_name = "homebody-fleet-compute-lt";
    let strict = if input.strict_isolation {
        "true"
    } else {
        "false"
    };
    let user_data_sh = format!(
        "#!/bin/sh\nset -eu\nexport HOMEBODY_SERVER_URL='{}'\nexport HOMEBODY_ENROLL_TOKEN='{}'\nexport HOMEBODY_NODE_REGION='{}'\nexport HOMEBODY_STRICT_ISOLATION={strict}\ncurl -fsSL --retry 5 --retry-delay 5 '{}/api/fleet/agent.sh' | sh\n",
        clean_server.replace('\'', "'\\''"),
        input.enroll_token.replace('\'', "'\\''"),
        input.region_tag.trim().replace('\'', "'\\''"),
        clean_server.replace('\'', "'\\''"),
    );
    let user_data_b64 = BASE64.encode(user_data_sh.as_bytes());
    let lt_id = ensure_launch_template(
        client,
        &input.creds,
        lt_name,
        &ami_id,
        &instance_type,
        &sg_id,
        &user_data_b64,
    )
    .await?;
    steps.push(format!(
        "EC2 Launch Template ready: {lt_name} ({lt_id}, {instance_type})"
    ));

    // 9. Ensure Auto Scaling Group + 65% CPU Target Tracking policy
    ensure_auto_scaling_group(
        client,
        &input.creds,
        asg_name,
        &lt_id,
        &subnet_ids,
        min_nodes,
        max_nodes,
    )
    .await?;
    steps.push(format!(
        "Auto Scaling Group ready: {asg_name} (min={min_nodes}, max={max_nodes}, target CPU 65%)"
    ));

    Ok(ProvisionAwsReport {
        account_id,
        ecr_repo_uri,
        codebuild_project: cb_project.to_string(),
        asg_name: asg_name.to_string(),
        steps,
    })
}

async fn ensure_ecr_repository(
    client: &Client,
    creds: &AwsCredentials,
    repo_name: &str,
) -> Result<(String, String)> {
    match aws_json_rpc(
        client,
        creds,
        "ecr",
        "api.ecr",
        "AmazonEC2ContainerRegistry_V20150921",
        "CreateRepository",
        &json!({
            "repositoryName": repo_name,
            "imageTagMutability": "IMMUTABLE",
            "imageScanningConfiguration": { "scanOnPush": true }
        }),
    )
    .await
    {
        Ok(val) => {
            let uri = val
                .pointer("/repository/repositoryUri")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let arn = val
                .pointer("/repository/repositoryArn")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if !uri.is_empty() && !arn.is_empty() {
                return Ok((uri, arn));
            }
        }
        Err((code, _)) if code.contains("RepositoryAlreadyExists") => {}
        Err((code, msg)) => {
            return Err(AppError::BadRequest(format!(
                "AWS ECR CreateRepository failed ({code}): {msg}"
            )));
        }
    }

    let desc = aws_json_rpc(
        client,
        creds,
        "ecr",
        "api.ecr",
        "AmazonEC2ContainerRegistry_V20150921",
        "DescribeRepositories",
        &json!({ "repositoryNames": [repo_name] }),
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!(
            "AWS ECR DescribeRepositories failed ({code}): {msg}"
        ))
    })?;
    let uri = desc
        .pointer("/repositories/0/repositoryUri")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("AWS ECR did not return a repositoryUri.".into()))?
        .to_string();
    let arn = desc
        .pointer("/repositories/0/repositoryArn")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("AWS ECR did not return a repositoryArn.".into()))?
        .to_string();
    Ok((uri, arn))
}

async fn ensure_codebuild_role(
    client: &Client,
    creds: &AwsCredentials,
    role_name: &str,
    account_id: &str,
    region: &str,
    cb_project: &str,
    ecr_repo_arn: &str,
) -> Result<String> {
    let assume_doc = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Service": "codebuild.amazonaws.com" },
            "Action": "sts:AssumeRole"
        }]
    })
    .to_string();

    let mut created_now = false;
    let role_arn = match aws_query_xml(
        client,
        creds,
        AwsQueryService::Iam,
        "GetRole",
        &[("RoleName", role_name)],
    )
    .await
    {
        Ok(xml) => xml_tag(&xml, "Arn")
            .ok_or_else(|| AppError::BadRequest("IAM GetRole did not return an Arn.".into()))?,
        Err((code, _)) if code.contains("NoSuchEntity") => {
            let xml = aws_query_xml(
                client,
                creds,
                AwsQueryService::Iam,
                "CreateRole",
                &[
                    ("RoleName", role_name),
                    ("AssumeRolePolicyDocument", &assume_doc),
                    (
                        "Description",
                        "Least-privilege AWS CodeBuild service role managed by Homebody",
                    ),
                ],
            )
            .await
            .map_err(|(c, m)| {
                AppError::BadRequest(format!("AWS IAM CreateRole failed ({c}): {m}"))
            })?;
            created_now = true;
            xml_tag(&xml, "Arn").ok_or_else(|| {
                AppError::BadRequest("IAM CreateRole did not return an Arn.".into())
            })?
        }
        Err((code, msg)) => {
            return Err(AppError::BadRequest(format!(
                "AWS IAM GetRole failed ({code}): {msg}"
            )));
        }
    };

    let inline_policy = json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": [
                    format!("arn:aws:logs:{region}:{account_id}:log-group:/aws/codebuild/{cb_project}"),
                    format!("arn:aws:logs:{region}:{account_id}:log-group:/aws/codebuild/{cb_project}:*")
                ]
            },
            {
                "Effect": "Allow",
                "Action": ["ecr:GetAuthorizationToken"],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:CompleteLayerUpload",
                    "ecr:InitiateLayerUpload",
                    "ecr:PutImage",
                    "ecr:UploadLayerPart"
                ],
                "Resource": ecr_repo_arn
            }
        ]
    })
    .to_string();

    aws_query_xml(
        client,
        creds,
        AwsQueryService::Iam,
        "PutRolePolicy",
        &[
            ("RoleName", role_name),
            ("PolicyName", "HomebodyCodeBuildLogsAndEcrPush"),
            ("PolicyDocument", &inline_policy),
        ],
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!("AWS IAM PutRolePolicy failed ({code}): {msg}"))
    })?;

    // IAM roles are eventually consistent across regions (~5-8s before CodeBuild can assume them).
    if created_now {
        tokio::time::sleep(Duration::from_secs(8)).await;
    }
    Ok(role_arn)
}

async fn ensure_codebuild_project(
    client: &Client,
    creds: &AwsCredentials,
    project_name: &str,
    service_role_arn: &str,
) -> Result<()> {
    let existing = aws_json_rpc(
        client,
        creds,
        "codebuild",
        "codebuild",
        "CodeBuild_20161006",
        "BatchGetProjects",
        &json!({ "names": [project_name] }),
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!(
            "AWS CodeBuild BatchGetProjects failed ({code}): {msg}"
        ))
    })?;

    if let Some(existing_proj) = existing
        .get("projects")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
    {
        let has_local_docker_cache = existing_proj
            .pointer("/cache/type")
            .and_then(|v| v.as_str())
            .is_some_and(|t| t == "LOCAL")
            && existing_proj
                .pointer("/cache/modes")
                .and_then(|v| v.as_array())
                .is_some_and(|modes| {
                    modes
                        .iter()
                        .any(|m| m.as_str() == Some("LOCAL_DOCKER_LAYER_CACHE"))
                });
        if !has_local_docker_cache {
            let update_payload = json!({
                "name": project_name,
                "cache": {
                    "type": "LOCAL",
                    "modes": ["LOCAL_DOCKER_LAYER_CACHE", "LOCAL_SOURCE_CACHE"]
                }
            });
            let _ = aws_json_rpc(
                client,
                creds,
                "codebuild",
                "codebuild",
                "CodeBuild_20161006",
                "UpdateProject",
                &update_payload,
            )
            .await;
        }
        return Ok(());
    }

    let payload = json!({
        "name": project_name,
        "description": "Serverless Docker image builder managed by Homebody Builds",
        "source": {
            "type": "NO_SOURCE",
            "buildspec": "version: 0.2\nphases:\n  build:\n    commands:\n      - echo Homebody overrides this buildspec per deploy\n"
        },
        "artifacts": { "type": "NO_ARTIFACTS" },
        "cache": {
            "type": "LOCAL",
            "modes": ["LOCAL_DOCKER_LAYER_CACHE", "LOCAL_SOURCE_CACHE"]
        },
        "environment": {
            "type": "LINUX_CONTAINER",
            "image": "aws/codebuild/standard:7.0",
            "computeType": "BUILD_GENERAL1_SMALL",
            "privilegedMode": true
        },
        "serviceRole": service_role_arn,
        "timeoutInMinutes": 30
    });

    // Retry once if IAM role propagation is still settling.
    for attempt in 0..2 {
        match aws_json_rpc(
            client,
            creds,
            "codebuild",
            "codebuild",
            "CodeBuild_20161006",
            "CreateProject",
            &payload,
        )
        .await
        {
            Ok(_) => return Ok(()),
            Err((code, _)) if code.contains("ResourceAlreadyExists") => return Ok(()),
            Err((_, msg))
                if attempt == 0 && msg.to_ascii_lowercase().contains("unable to assume") =>
            {
                tokio::time::sleep(Duration::from_secs(6)).await;
            }
            Err((code, msg)) => {
                return Err(AppError::BadRequest(format!(
                    "AWS CodeBuild CreateProject failed ({code}): {msg}"
                )));
            }
        }
    }
    Ok(())
}

async fn resolve_ubuntu_ami(client: &Client, creds: &AwsCredentials) -> Result<String> {
    let val = aws_json_rpc(
        client,
        creds,
        "ssm",
        "ssm",
        "AmazonSSM",
        "GetParameter",
        &json!({ "Name": UBUNTU_2404_AMI_SSM_PARAM }),
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!(
            "AWS SSM GetParameter (Ubuntu AMI) failed ({code}): {msg}"
        ))
    })?;
    val.pointer("/Parameter/Value")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .filter(|s| s.starts_with("ami-"))
        .ok_or_else(|| AppError::BadRequest("AWS SSM did not return a valid Ubuntu AMI ID.".into()))
}

async fn find_default_vpc_and_subnets(
    client: &Client,
    creds: &AwsCredentials,
) -> Result<(String, Vec<String>)> {
    let region = creds.region.trim();
    let vpcs_xml = aws_query_xml(
        client,
        creds,
        AwsQueryService::Ec2,
        "DescribeVpcs",
        &[
            ("Filter.1.Name", "is-default"),
            ("Filter.1.Value.1", "true"),
        ],
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!("AWS EC2 DescribeVpcs failed ({code}): {msg}"))
    })?;
    let vpc_id = match xml_tag(&vpcs_xml, "vpcId") {
        Some(id) => id,
        None => {
            let all_xml = aws_query_xml(client, creds, AwsQueryService::Ec2, "DescribeVpcs", &[])
                .await
                .map_err(|(code, msg)| {
                    AppError::BadRequest(format!("AWS EC2 DescribeVpcs failed ({code}): {msg}"))
                })?;
            xml_tag(&all_xml, "vpcId").ok_or_else(|| {
                AppError::BadRequest(format!(
                    "No VPC found in AWS region {region}. Create a default VPC or use the CloudFormation template."
                ))
            })?
        }
    };

    let subnets_xml = aws_query_xml(
        client,
        creds,
        AwsQueryService::Ec2,
        "DescribeSubnets",
        &[("Filter.1.Name", "vpc-id"), ("Filter.1.Value.1", &vpc_id)],
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!("AWS EC2 DescribeSubnets failed ({code}): {msg}"))
    })?;
    let subnets: Vec<String> = xml_all_tags(&subnets_xml, "subnetId")
        .into_iter()
        .take(3)
        .collect();
    if subnets.is_empty() {
        return Err(AppError::BadRequest(format!(
            "VPC {vpc_id} has no subnets in {region}."
        )));
    }
    Ok((vpc_id, subnets))
}

async fn ensure_zero_inbound_sg(
    client: &Client,
    creds: &AwsCredentials,
    vpc_id: &str,
    sg_name: &str,
) -> Result<String> {
    if let Ok(xml) = aws_query_xml(
        client,
        creds,
        AwsQueryService::Ec2,
        "DescribeSecurityGroups",
        &[
            ("Filter.1.Name", "vpc-id"),
            ("Filter.1.Value.1", vpc_id),
            ("Filter.2.Name", "group-name"),
            ("Filter.2.Value.1", sg_name),
        ],
    )
    .await
        && let Some(id) = xml_tag(&xml, "groupId")
    {
        return Ok(id);
    }

    let xml = aws_query_xml(
        client,
        creds,
        AwsQueryService::Ec2,
        "CreateSecurityGroup",
        &[
            ("GroupName", sg_name),
            (
                "GroupDescription",
                "Zero-inbound Homebody Fleet compute nodes (outbound HTTPS only)",
            ),
            ("VpcId", vpc_id),
        ],
    )
    .await
    .map_err(|(code, msg)| {
        AppError::BadRequest(format!(
            "AWS EC2 CreateSecurityGroup failed ({code}): {msg}"
        ))
    })?;
    xml_tag(&xml, "groupId").ok_or_else(|| {
        AppError::BadRequest("EC2 CreateSecurityGroup did not return groupId.".into())
    })
}

async fn ensure_launch_template(
    client: &Client,
    creds: &AwsCredentials,
    lt_name: &str,
    ami_id: &str,
    instance_type: &str,
    sg_id: &str,
    user_data_b64: &str,
) -> Result<String> {
    let lt_params = [
        ("LaunchTemplateName", lt_name),
        ("LaunchTemplateData.ImageId", ami_id),
        ("LaunchTemplateData.InstanceType", instance_type),
        ("LaunchTemplateData.SecurityGroupId.1", sg_id),
        ("LaunchTemplateData.UserData", user_data_b64),
        ("LaunchTemplateData.MetadataOptions.HttpTokens", "required"),
        (
            "LaunchTemplateData.MetadataOptions.HttpPutResponseHopLimit",
            "1",
        ),
        (
            "LaunchTemplateData.BlockDeviceMapping.1.DeviceName",
            "/dev/sda1",
        ),
        (
            "LaunchTemplateData.BlockDeviceMapping.1.Ebs.VolumeSize",
            "40",
        ),
        (
            "LaunchTemplateData.BlockDeviceMapping.1.Ebs.VolumeType",
            "gp3",
        ),
        (
            "LaunchTemplateData.BlockDeviceMapping.1.Ebs.Encrypted",
            "true",
        ),
    ];

    match aws_query_xml(
        client,
        creds,
        AwsQueryService::Ec2,
        "CreateLaunchTemplate",
        &lt_params,
    )
    .await
    {
        Ok(xml) => xml_tag(&xml, "launchTemplateId").ok_or_else(|| {
            AppError::BadRequest("EC2 CreateLaunchTemplate did not return launchTemplateId.".into())
        }),
        Err((code, _)) if code.contains("AlreadyExists") => {
            let xml = aws_query_xml(
                client,
                creds,
                AwsQueryService::Ec2,
                "CreateLaunchTemplateVersion",
                &lt_params,
            )
            .await
            .map_err(|(c, m)| {
                AppError::BadRequest(format!(
                    "AWS EC2 CreateLaunchTemplateVersion failed ({c}): {m}"
                ))
            })?;
            xml_tag(&xml, "launchTemplateId").ok_or_else(|| {
                AppError::BadRequest(
                    "EC2 CreateLaunchTemplateVersion did not return launchTemplateId.".into(),
                )
            })
        }
        Err((code, msg)) => Err(AppError::BadRequest(format!(
            "AWS EC2 CreateLaunchTemplate failed ({code}): {msg}"
        ))),
    }
}

async fn ensure_auto_scaling_group(
    client: &Client,
    creds: &AwsCredentials,
    asg_name: &str,
    lt_id: &str,
    subnet_ids: &[String],
    min_nodes: i32,
    max_nodes: i32,
) -> Result<()> {
    let vpc_zones = subnet_ids.join(",");
    let min_str = min_nodes.to_string();
    let max_str = max_nodes.to_string();

    let existing = describe_asg(creds, asg_name).await?;
    if existing.is_some() {
        aws_query_xml(
            client,
            creds,
            AwsQueryService::AutoScaling,
            "UpdateAutoScalingGroup",
            &[
                ("AutoScalingGroupName", asg_name),
                ("LaunchTemplate.LaunchTemplateId", lt_id),
                ("LaunchTemplate.Version", "$Latest"),
                ("MinSize", &min_str),
                ("MaxSize", &max_str),
                ("VPCZoneIdentifier", &vpc_zones),
            ],
        )
        .await
        .map_err(|(code, msg)| {
            AppError::BadRequest(format!("AWS UpdateAutoScalingGroup failed ({code}): {msg}"))
        })?;
    } else {
        aws_query_xml(
            client,
            creds,
            AwsQueryService::AutoScaling,
            "CreateAutoScalingGroup",
            &[
                ("AutoScalingGroupName", asg_name),
                ("LaunchTemplate.LaunchTemplateId", lt_id),
                ("LaunchTemplate.Version", "$Latest"),
                ("MinSize", &min_str),
                ("MaxSize", &max_str),
                ("DesiredCapacity", &min_str),
                ("VPCZoneIdentifier", &vpc_zones),
                ("Tags.member.1.Key", "Name"),
                ("Tags.member.1.Value", "homebody-fleet-compute"),
                ("Tags.member.1.PropagateAtLaunch", "true"),
            ],
        )
        .await
        .map_err(|(code, msg)| {
            AppError::BadRequest(format!("AWS CreateAutoScalingGroup failed ({code}): {msg}"))
        })?;
    }

    let _ = aws_query_xml(
        client,
        creds,
        AwsQueryService::AutoScaling,
        "PutScalingPolicy",
        &[
            ("AutoScalingGroupName", asg_name),
            ("PolicyName", "homebody-cpu-target-65"),
            ("PolicyType", "TargetTrackingScaling"),
            (
                "TargetTrackingConfiguration.PredefinedMetricSpecification.PredefinedMetricType",
                "ASGAverageCPUUtilization",
            ),
            ("TargetTrackingConfiguration.TargetValue", "65.0"),
            ("TargetTrackingConfiguration.DisableScaleIn", "true"),
        ],
    )
    .await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_aws_json_and_query_requests_deterministically() {
        let fixed = DateTime::parse_from_rfc3339("2026-12-30T04:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let creds = AwsCredentials {
            region: "us-east-2".to_string(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
        };
        let json_sig = sign_aws_json_v4(
            &creds,
            "ecr",
            "api.ecr.us-east-2.amazonaws.com",
            "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
            b"{}",
            fixed,
        );
        assert_eq!(json_sig.amz_date, "20261230T040000Z");
        assert!(json_sig.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261230/us-east-2/ecr/aws4_request"
        ));

        let query_sig = sign_aws_query_v4(
            "autoscaling",
            "us-east-2",
            "autoscaling.us-east-2.amazonaws.com",
            b"Action=DescribeAutoScalingGroups&Version=2011-01-01",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            fixed,
        );
        assert!(query_sig.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261230/us-east-2/autoscaling/aws4_request"
        ));
    }

    #[test]
    fn parses_asg_status_xml_and_form_encodes_safely() {
        let xml = r#"
            <DescribeAutoScalingGroupsResponse>
              <DescribeAutoScalingGroupsResult>
                <AutoScalingGroups>
                  <member>
                    <AutoScalingGroupName>homebody-fleet-asg</AutoScalingGroupName>
                    <MinSize>1</MinSize>
                    <MaxSize>10</MaxSize>
                    <DesiredCapacity>2</DesiredCapacity>
                    <Instances>
                      <member><LifecycleState>InService</LifecycleState><HealthStatus>Healthy</HealthStatus></member>
                      <member><LifecycleState>Pending</LifecycleState><HealthStatus>Healthy</HealthStatus></member>
                    </Instances>
                  </member>
                </AutoScalingGroups>
              </DescribeAutoScalingGroupsResult>
            </DescribeAutoScalingGroupsResponse>
        "#;
        let status = parse_asg_status_xml(xml).unwrap().unwrap();
        assert_eq!(status.asg_name, "homebody-fleet-asg");
        assert_eq!(status.min_size, 1);
        assert_eq!(status.max_size, 10);
        assert_eq!(status.desired_capacity, 2);
        assert_eq!(status.running_instances, 2);
        assert_eq!(status.healthy_instances, 2);

        assert_eq!(
            encode_form_params(&[("Action", "SetDesiredCapacity"), ("Val", "a/b c")]),
            "Action=SetDesiredCapacity&Val=a%2Fb%20c"
        );
    }

    #[test]
    fn autoscale_never_runs_away_when_fleet_nodes_have_not_enrolled() {
        let asg = AwsAsgStatus {
            asg_name: "homebody-fleet-asg".to_string(),
            desired_capacity: 1,
            min_size: 1,
            max_size: 10,
            running_instances: 1,
            healthy_instances: 1,
        };
        // 0 enrolled nodes -> MUST NOT scale out (prevents runaway EC2 billing!)
        assert!(!should_autoscale_fleet_out(0, false, &asg));
        // 1 enrolled node with headroom -> MUST NOT scale out
        assert!(!should_autoscale_fleet_out(1, true, &asg));
        // 1 enrolled node at capacity & all desired nodes enrolled -> scales out
        assert!(should_autoscale_fleet_out(1, false, &asg));
        // 2 desired but only 1 enrolled so far -> waits for node 2 to enroll
        let scaling = AwsAsgStatus {
            desired_capacity: 2,
            running_instances: 2,
            ..asg.clone()
        };
        assert!(!should_autoscale_fleet_out(1, false, &scaling));
        // Paused at 0 -> never scales out
        let paused = AwsAsgStatus {
            desired_capacity: 0,
            running_instances: 0,
            ..asg
        };
        assert!(!should_autoscale_fleet_out(1, false, &paused));
    }
}
