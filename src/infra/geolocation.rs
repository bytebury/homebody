use crate::infra::bytebury;
use crate::prelude::*;
use bibby::geo::LookupOptions;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::Duration as StdDuration;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct CountryDetails {
    pub name: String,
    pub code: String,
}

impl Default for CountryDetails {
    fn default() -> Self {
        Self {
            name: "Unknown".to_string(),
            // Lowercase to match `countries.code` (stored LOWER) so the
            // /assets/images/flags/unknown.svg fallback resolves.
            code: "unknown".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LocationDetails {
    pub country: CountryDetails,
    pub region: Option<String>,
    pub city: Option<String>,
}

impl LocationDetails {
    /// Formats a human-readable `"City, Region, Country"` string, or `None`
    /// when geolocation is unavailable or unknown (e.g., loopback/private IPs).
    pub fn display_label(&self) -> Option<String> {
        let mut parts: Vec<&str> = Vec::with_capacity(3);
        if let Some(city) = self
            .city
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(city);
        }
        if let Some(region) = self
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !parts.iter().any(|p| p.eq_ignore_ascii_case(s)))
        {
            parts.push(region);
        }
        let country = self.country.name.trim();
        if !country.is_empty()
            && !country.eq_ignore_ascii_case("unknown")
            && !self.country.code.eq_ignore_ascii_case("unknown")
        {
            parts.push(country);
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }
    /// Resolve an IP with Bytebury Geo. Returns `Default` (Unknown) when
    /// `BYTEBURY_API_KEY` is unset or nobody knows the address (a private
    /// one), and `Err` when the lookup fails, so callers can
    /// `unwrap_or_default()` and continue with registration.
    pub async fn lookup(ip: IpAddr) -> Result<Self> {
        if let Some(cached) = cache().get(ip) {
            return Ok(cached);
        }
        let details = Self::fetch(ip).await?;
        cache().put(ip, details.clone());
        Ok(details)
    }

    async fn fetch(ip: IpAddr) -> Result<Self> {
        let Some(client) = bytebury::from_env() else {
            return Ok(Self::default());
        };
        let ip_str = ip.to_string();
        let location = match client.geo().lookup(&ip_str).await {
            Ok(location) => location,
            Err(error) if error.is_not_found() => return Ok(Self::default()),
            Err(error) => {
                // Log only status/kind, never raw error text that might carry
                // the looked-up IP address in a request URL.
                warn!(status = ?error.status(), "Bytebury Geo lookup failed");
                return Err(error.into());
            }
        };
        Ok(LocationDetails {
            country: CountryDetails {
                name: location.country.name,
                code: location.country.code.to_lowercase(),
            },
            region: clean(location.region.map(|region| region.name)),
            city: clean(location.city),
        })
    }
}

/// Geo's map of where `ip` is, cleaned for inlining so the page's CSS can
/// colour it. `None` when Bytebury can't place the address (a private one);
/// `Err` when Geo fails, including a 403 on the Free plan, which can't draw
/// maps.
pub async fn map(ip: IpAddr) -> Result<Option<String>> {
    let Some(client) = bytebury::from_env() else {
        return Ok(None);
    };
    let ip_str = ip.to_string();
    match client
        .geo()
        .lookup_with_options(&ip_str, &LookupOptions::with_map())
        .await
    {
        Ok(location) => Ok(location.map.and_then(|svg| clean_map(&svg))),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error.into()),
    }
}

static MAP_SANITIZER: std::sync::LazyLock<ammonia::Builder<'static>> =
    std::sync::LazyLock::new(|| {
        let mut builder = ammonia::Builder::empty();
        builder
            .add_tags(["svg", "g", "path", "circle", "text", "tspan", "title"])
            .add_generic_attributes([
                "class",
                "viewBox",
                "role",
                "aria-label",
                "d",
                "cx",
                "cy",
                "r",
                "x",
                "y",
                "dx",
                "dy",
                "fill",
                "fill-rule",
                "fill-opacity",
                "stroke",
                "stroke-width",
                "stroke-linejoin",
                "stroke-linecap",
                "stroke-opacity",
                "paint-order",
                "vector-effect",
                "opacity",
                "transform",
                "text-anchor",
                "dominant-baseline",
                "font-size",
                "font-weight",
                "letter-spacing",
                "data-label",
                "data-region",
            ]);
        builder
    });

/// The map with only the SVG Geo draws with (shapes, names, their colours
/// and its `class` / `data-*` hooks) and nothing that could run or load
/// anything, since it goes into the page as markup. `None` if no `<svg>` is
/// left.
fn clean_map(svg: &str) -> Option<String> {
    let clean = MAP_SANITIZER.clean(svg).to_string();
    clean.trim_start().starts_with("<svg").then_some(clean)
}

fn clean(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

/// Recent lookups by IP. A sign-up checks the visitor's location before it
/// creates the account and again while creating it; this keeps that (and a
/// burst of sign-ins from one address) to one call to the service.
struct LookupCache(Mutex<HashMap<IpAddr, (Instant, LocationDetails)>>);

const CACHE_TTL: StdDuration = StdDuration::from_secs(60);
const CACHE_CAPACITY: usize = 10_000;

fn cache() -> &'static LookupCache {
    static CACHE: LazyLock<LookupCache> = LazyLock::new(|| LookupCache(Mutex::default()));
    &CACHE
}

impl LookupCache {
    fn get(&self, ip: IpAddr) -> Option<LocationDetails> {
        let entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        entries
            .get(&ip)
            .filter(|(at, _)| at.elapsed() < CACHE_TTL)
            .map(|(_, details)| details.clone())
    }

    fn put(&self, ip: IpAddr, details: LocationDetails) {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= CACHE_CAPACITY {
            entries.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if entries.len() >= CACHE_CAPACITY {
                entries.clear();
            }
        }
        entries.insert(ip, (Instant::now(), details));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_maps_shapes_and_styling_hooks() {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 500 300" role="img" aria-label="Map with California marked"><g data-label="Fresno"><path d="M0 0L10 10Z" data-region="US-CA" class="is-marked" fill="#e5e7eb" stroke="#fff" vector-effect="non-scaling-stroke"/><path class="cities" fill="none" d="M1 1"/><circle class="town" cx="5" cy="6" r="2"/><text class="region-name" x="1" y="2" text-anchor="middle" paint-order="stroke">NEVADA</text></g></svg>"##;
        let clean = clean_map(svg).unwrap();
        for kept in [
            r#"viewBox="0 0 500 300""#,
            r#"aria-label="Map with California marked""#,
            r#"data-label="Fresno""#,
            r#"data-region="US-CA""#,
            r#"class="is-marked""#,
            r#"vector-effect="non-scaling-stroke""#,
            r#"class="cities""#,
            r#"<circle class="town" cx="5" cy="6" r="2""#,
            r#"text-anchor="middle""#,
            ">NEVADA</text>",
        ] {
            assert!(clean.contains(kept), "{kept} missing from {clean}");
        }
    }

    #[test]
    fn strips_anything_that_could_run_or_load() {
        let svg = r#"<svg viewBox="0 0 1 1" onload="alert(1)"><script>alert(2)</script><style>*{}</style><a href="javascript:alert(3)"><path d="M0 0" onclick="alert(4)" style="fill:url(//evil)"/></a><foreignObject><img src=x onerror="alert(5)"></foreignObject><image href="//evil"/><use href="//evil#x"/></svg>"#;
        let clean = clean_map(svg).unwrap();
        for gone in [
            "onload",
            "script",
            "alert",
            "style",
            "href",
            "foreignObject",
            "img",
            "image",
            "<use",
            "evil",
        ] {
            assert!(!clean.contains(gone), "{gone} left in {clean}");
        }
        assert!(clean.contains("<path d=\"M0 0\""), "{clean}");
        assert_eq!(clean_map("<b>no map</b>"), None);
        assert_eq!(clean_map(""), None);
    }

    #[test]
    fn strips_htmx_and_arbitrary_data_attributes() {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg"><g data-label="US" data-region="US-CA" data-hx-post="/admin/settings" data-hx-trigger="load" data-href="/evil" data-close-modal="1"></g></svg>"##;
        let clean = clean_map(svg).unwrap();
        assert!(clean.contains(r#"data-label="US""#));
        assert!(clean.contains(r#"data-region="US-CA""#));
        assert!(!clean.contains("data-hx-post"));
        assert!(!clean.contains("data-hx-trigger"));
        assert!(!clean.contains("data-href"));
        assert!(!clean.contains("data-close-modal"));
    }
}
