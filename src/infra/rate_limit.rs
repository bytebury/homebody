//! Per-IP rate limiting for the routes that send email or check sign-in
//! codes. Per-address limits alone let one client spray codes at thousands of
//! addresses or create endless unverified accounts; this caps each IP too.
//!
//! Counts live in memory, so each server keeps its own and they start over
//! on restart, the same trade-off as `monitoring`.

use crate::infra::api::extract::real_ip::RealIp;
use crate::prelude::*;
use axum::extract::{FromRequestParts, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration as StdDuration, Instant};

/// Requests one IP may make to the limited routes per window. Enough for
/// someone to sign up, mistype a few codes and ask for new ones.
const LIMIT: u32 = 20;
const WINDOW: StdDuration = StdDuration::from_secs(10 * 60);
/// Hard cap on tracked keys; expired windows are swept at most once per second
/// when full, and unknown keys are shed while saturated so memory and lock
/// hold times stay bounded under flood traffic.
const MAX_ENTRIES: usize = 10_000;
const SWEEP_COOLDOWN: StdDuration = StdDuration::from_secs(1);

static AUTH: LazyLock<RateLimiter> = LazyLock::new(|| RateLimiter::new(LIMIT, WINDOW));

struct RateLimiterState {
    windows: HashMap<String, (Instant, u32)>,
    last_sweep: Option<Instant>,
}

/// Fixed-window counter keyed by IP.
pub struct RateLimiter {
    limit: u32,
    window: StdDuration,
    max_entries: usize,
    state: Mutex<RateLimiterState>,
}

impl RateLimiter {
    pub fn new(limit: u32, window: StdDuration) -> Self {
        Self::with_capacity(limit, window, MAX_ENTRIES)
    }

    fn with_capacity(limit: u32, window: StdDuration, max_entries: usize) -> Self {
        Self {
            limit,
            window,
            max_entries,
            state: Mutex::new(RateLimiterState {
                windows: HashMap::new(),
                last_sweep: None,
            }),
        }
    }

    /// Counts a request from `key` at `now`, returning whether it is allowed.
    pub fn allow(&self, key: &str, now: Instant) -> bool {
        let normalized = normalize_bucket_key(key);
        let key = normalized.as_str();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.windows.len() >= self.max_entries {
            let should_sweep = state
                .last_sweep
                .is_none_or(|last| now.duration_since(last) >= SWEEP_COOLDOWN);
            if should_sweep {
                state
                    .windows
                    .retain(|_, (started, _)| now.duration_since(*started) < self.window);
                state.last_sweep = Some(now);
            }
            if state.windows.len() >= self.max_entries && !state.windows.contains_key(key) {
                // Evict the oldest tracked window rather than locking out all
                // legitimate new callers globally under IP-rotation floods.
                if let Some(oldest_key) = state
                    .windows
                    .iter()
                    .min_by_key(|(_, (started, _))| *started)
                    .map(|(k, _)| k.clone())
                {
                    state.windows.remove(&oldest_key);
                }
            }
        }
        let (started, count) = match state.windows.get_mut(key) {
            Some(entry) => entry,
            None => state.windows.entry(key.to_string()).or_insert((now, 0)),
        };
        if now.duration_since(*started) >= self.window {
            *started = now;
            *count = 0;
        }
        *count += 1;
        *count <= self.limit
    }

    /// Returns true if `key` has already reached or exceeded `self.limit` in
    /// the current window without incrementing the counter.
    pub fn is_limited(&self, key: &str, now: Instant) -> bool {
        let normalized = normalize_bucket_key(key);
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .windows
            .get(normalized.as_str())
            .is_some_and(|(started, count)| {
                now.duration_since(*started) < self.window && *count >= self.limit
            })
    }
}

/// Normalizes IPv4-mapped IPv6 addresses to IPv4 and IPv6 addresses to their
/// `/64` prefix so rotating interface IDs within a residential allocation share
/// one rate-limit bucket and dual-stack IPv4 clients don't collapse into one
/// `0:0:0:0::/64` bucket.
fn normalize_bucket_key(raw: &str) -> String {
    if let Ok(addr) = raw.parse::<std::net::IpAddr>() {
        return match addr {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    v4.to_string()
                } else {
                    let segs = v6.segments();
                    format!(
                        "{:x}:{:x}:{:x}:{:x}::/64",
                        segs[0], segs[1], segs[2], segs[3]
                    )
                }
            }
        };
    }
    raw.to_string()
}

fn bucket_key(ip: &str) -> String {
    normalize_bucket_key(ip)
}

/// Middleware for the sign-up and sign-in routes.
pub async fn limit_auth(request: Request, next: Next) -> Response {
    let (mut parts, body) = request.into_parts();
    let ip = match RealIp::from_request_parts(&mut parts, &()).await {
        Ok(RealIp(ip)) => ip,
        Err(error) => return error.into_response(),
    };
    let key = bucket_key(&ip);
    if !AUTH.allow(&key, Instant::now()) {
        warn!("rate limited a sign-in request");
        return AppError::TooManyRequests(
            "Too many attempts from your network. Try again in a few minutes.".to_string(),
        )
        .into_response();
    }
    next.run(Request::from_parts(parts, body)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_the_limit_per_window() {
        let limiter = RateLimiter::new(2, StdDuration::from_secs(60));
        let now = Instant::now();
        assert!(limiter.allow("1.1.1.1", now));
        assert!(limiter.allow("1.1.1.1", now));
        assert!(!limiter.allow("1.1.1.1", now));
        assert!(
            limiter.allow("2.2.2.2", now),
            "other IPs have their own count"
        );
    }

    #[test]
    fn a_new_window_starts_over() {
        let limiter = RateLimiter::new(1, StdDuration::from_secs(60));
        let now = Instant::now();
        assert!(limiter.allow("1.1.1.1", now));
        assert!(!limiter.allow("1.1.1.1", now));
        assert!(limiter.allow("1.1.1.1", now + StdDuration::from_secs(61)));
    }

    #[test]
    fn evicts_oldest_when_saturated_and_groups_ipv6_by_64() {
        let limiter = RateLimiter::with_capacity(2, StdDuration::from_secs(60), 2);
        let t0 = Instant::now();
        let t1 = t0 + StdDuration::from_secs(1);
        let t2 = t0 + StdDuration::from_secs(2);
        assert!(limiter.allow("1.1.1.1", t0));
        assert!(limiter.allow("2.2.2.2", t1));
        // Evicts oldest (1.1.1.1) so legitimate new callers are not globally locked out.
        assert!(limiter.allow("3.3.3.3", t2));
        assert!(limiter.allow("2.2.2.2", t2));
        assert!(!limiter.allow("2.2.2.2", t2));

        assert_eq!(
            bucket_key("2001:db8:abcd:0012::1"),
            bucket_key("2001:db8:abcd:0012:ffff::99")
        );
        assert_eq!(bucket_key("203.0.113.5"), "203.0.113.5");
        // IPv4-mapped IPv6 addresses unmap to distinct IPv4 buckets instead of
        // collapsing into a single `0:0:0:0::/64` bucket.
        assert_eq!(bucket_key("::ffff:203.0.113.5"), "203.0.113.5");
        assert_ne!(
            bucket_key("::ffff:203.0.113.5"),
            bucket_key("::ffff:198.51.100.9")
        );
    }
}
