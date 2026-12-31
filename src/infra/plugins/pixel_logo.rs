//! Pixelated 16x16 SVG logo validator, raster-to-pixel converter, and
//! context-aware pixel-art generator for Homebody plugins.
//!
//! Security guarantee: every returned SVG is reconstructed purely from
//! validated `<rect x="..." y="..." width="..." height="..." fill="#rrggbb"/>`
//! primitives on an integer grid (`shape-rendering="crispEdges"`), making raw
//! XSS, inline event handlers, scripts, external references, or smooth curves
//! impossible.

use crate::domain::value_objects::orchestrator::PluginCategory;
use crate::infra::plugins::hooks;
use image::imageops::FilterType;
use std::fmt::Write as _;
use std::time::Duration;

const MAX_LOGO_FETCH_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const MAX_PIXEL_GRID: u32 = 32;
const TARGET_GRID: u32 = 16;

#[derive(Debug, Clone)]
pub struct LogoResolution {
    pub svg: String,
    pub source: &'static str,
    pub note: String,
}

/// Ensures a plugin always receives a strict, crisp, pixelated SVG logo:
/// 1. If `provided_svg` is given and already safe pixel art -> canonicalizes & keeps it.
/// 2. If `provided_svg` is smooth/non-pixel -> generates a contextual pixel equivalent.
/// 3. If `provided_url` is given -> fetches safely (HTTPS + SSRF check) and pixelates
///    PNG/JPEG/WebP/GIF images into a 16x16 pixel SVG (or validates pixel SVG).
/// 4. If nothing is provided -> generates a contextual 16x16 pixel logo from the
///    plugin's name, slug, description, and category.
pub async fn resolve_pixel_logo(
    slug: &str,
    name: &str,
    description: &str,
    category: PluginCategory,
    provided_svg: Option<&str>,
    provided_url: Option<&str>,
) -> LogoResolution {
    if let Some(raw_svg) = provided_svg.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(clean) = try_accept_pixel_svg(raw_svg) {
            return LogoResolution {
                svg: clean,
                source: "provided_pixel_svg",
                note: "Verified provided SVG is crisp pixel art.".to_string(),
            };
        }
        let generated = generate_contextual_pixel_logo(slug, name, description, category);
        return LogoResolution {
            svg: generated,
            source: "generated_pixel_equivalent",
            note: "Provided SVG was not pixel art (or contained unsupported elements); generated a 16x16 pixel equivalent.".to_string(),
        };
    }

    if let Some(url) = provided_url.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(bytes) = fetch_logo_bytes_safely(url).await {
            if let Ok(svg_text) = std::str::from_utf8(&bytes)
                && svg_text.trim_start().starts_with('<')
                && svg_text.to_ascii_lowercase().contains("<svg")
            {
                if let Some(clean) = try_accept_pixel_svg(svg_text) {
                    return LogoResolution {
                        svg: clean,
                        source: "fetched_pixel_svg",
                        note: "Verified fetched SVG is crisp pixel art.".to_string(),
                    };
                }
            } else if let Some(pixel_svg) = pixelate_raster_bytes(&bytes) {
                return LogoResolution {
                    svg: pixel_svg,
                    source: "pixelated_from_image",
                    note: "Converted provided image logo into a 16x16 pixel-art SVG.".to_string(),
                };
            }
        }
        let generated = generate_contextual_pixel_logo(slug, name, description, category);
        return LogoResolution {
            svg: generated,
            source: "generated_pixel_equivalent",
            note: "Could not pixelate the provided logo URL directly; generated a contextual 16x16 pixel equivalent.".to_string(),
        };
    }

    let generated = generate_contextual_pixel_logo(slug, name, description, category);
    LogoResolution {
        svg: generated,
        source: "generated_from_context",
        note: "Generated a contextual 16x16 pixel logo based on plugin purpose and category."
            .to_string(),
    }
}

async fn fetch_logo_bytes_safely(url: &str) -> Result<Vec<u8>, String> {
    hooks::validate_webhook_url(url).map_err(|e| e.to_string())?;
    let resp = hooks::public_http_client()
        .get(url)
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    hooks::read_response_capped(resp, MAX_LOGO_FETCH_BYTES).await
}

/// Downscales any PNG/JPEG/WebP/GIF logo to a crisp 16x16 pixel grid and
/// emits a compact, XSS-safe `<svg>` with horizontal run-length `<rect>` blocks.
pub fn pixelate_raster_bytes(bytes: &[u8]) -> Option<String> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    let img = reader.decode().ok()?;
    let small = img
        .resize_exact(TARGET_GRID, TARGET_GRID, FilterType::Triangle)
        .to_rgba8();

    let mut rects = String::new();
    let mut visible_pixels = 0usize;

    for y in 0..TARGET_GRID {
        let mut x = 0;
        while x < TARGET_GRID {
            let p = small.get_pixel(x, y);
            if p[3] < 96 {
                x += 1;
                continue;
            }
            // Quantize slightly (steps of 16) for a true crisp retro palette & compact SVG
            let r = quantize_channel(p[0]);
            let g = quantize_channel(p[1]);
            let b = quantize_channel(p[2]);
            let start_x = x;
            x += 1;
            while x < TARGET_GRID {
                let n = small.get_pixel(x, y);
                if n[3] >= 96
                    && quantize_channel(n[0]) == r
                    && quantize_channel(n[1]) == g
                    && quantize_channel(n[2]) == b
                {
                    x += 1;
                } else {
                    break;
                }
            }
            let w = x - start_x;
            visible_pixels += w as usize;
            let _ = write!(
                rects,
                "<rect x=\"{start_x}\" y=\"{y}\" width=\"{w}\" height=\"1\" fill=\"#{r:02x}{g:02x}{b:02x}\"/>"
            );
        }
    }

    if visible_pixels < 6 {
        return None;
    }

    Some(wrap_pixel_svg(TARGET_GRID, TARGET_GRID, &rects))
}

fn quantize_channel(v: u8) -> u8 {
    let q = ((u16::from(v) + 8) / 16) * 16;
    q.min(255) as u8
}

/// Strictly validates whether a caller-supplied SVG is already crisp, safe
/// pixel art (`<= 32x32` integer grid, strictly `<rect>` primitives with hex
/// fills, zero smooth curves/circles/scripts/handlers). Rebuilds canonical XML
/// so untrusted markup can never pass through raw.
pub fn try_accept_pixel_svg(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    for forbidden in [
        "<script",
        "<foreignobject",
        "<image",
        "<iframe",
        "<style",
        "<circle",
        "<ellipse",
        "<polygon",
        "<polyline",
        "<path",
        "<lineargradient",
        "<radialgradient",
        "javascript:",
        "href=",
        "onload",
        "onerror",
        "onclick",
    ] {
        if lower.contains(forbidden) {
            return None;
        }
    }
    if !lower.contains("<svg") || !lower.contains("</svg>") {
        return None;
    }

    let (vb_w, vb_h) = extract_viewbox_dims(raw)?;
    if vb_w == 0 || vb_h == 0 || vb_w > MAX_PIXEL_GRID || vb_h > MAX_PIXEL_GRID {
        return None;
    }

    let mut rects = String::new();
    let mut rect_count = 0usize;
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find("<rect") {
        let pos = offset + rel;
        let rest_raw = &raw[pos + 5..];
        let end = rest_raw.find('>')?;
        let tag_body = &rest_raw[..end];
        let x: u32 = extract_attr(tag_body, "x").and_then(|v| v.parse().ok())?;
        let y: u32 = extract_attr(tag_body, "y").and_then(|v| v.parse().ok())?;
        let w: u32 = extract_attr(tag_body, "width").and_then(|v| v.parse().ok())?;
        let h: u32 = extract_attr(tag_body, "height").and_then(|v| v.parse().ok())?;
        let fill_raw = extract_attr(tag_body, "fill")?;
        let fill = sanitize_hex_color(fill_raw)?;

        if w == 0 || h == 0 || x.saturating_add(w) > vb_w || y.saturating_add(h) > vb_h {
            return None;
        }
        let _ = write!(
            rects,
            "<rect x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" fill=\"{fill}\"/>"
        );
        rect_count += 1;
        if rect_count > 512 {
            return None;
        }
        offset = pos + 5 + end + 1;
    }

    if rect_count < 3 {
        return None;
    }

    Some(wrap_pixel_svg(vb_w, vb_h, &rects))
}

fn extract_viewbox_dims(svg: &str) -> Option<(u32, u32)> {
    let lower = svg.to_ascii_lowercase();
    let svg_start = lower.find("<svg")?;
    let from_svg = &svg[svg_start..];
    let open_end = from_svg.find('>')?;
    let header = &from_svg[..open_end];
    let vb = extract_attr(header, "viewBox").or_else(|| extract_attr(header, "viewbox"))?;
    let nums: Vec<u32> = vb
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>().ok())
        .collect::<Option<Vec<_>>>()?;
    if nums.len() == 4 && nums[0] == 0 && nums[1] == 0 {
        Some((nums[2], nums[3]))
    } else {
        None
    }
}

fn extract_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{}=", name.to_ascii_lowercase());
    let mut offset = 0;
    while let Some(idx) = lower[offset..].find(&needle) {
        let abs = offset + idx;
        let boundary_ok = abs == 0 || tag.as_bytes()[abs - 1].is_ascii_whitespace();
        if boundary_ok {
            let after = &tag[abs + needle.len()..];
            let quote = after.chars().next()?;
            if quote == '"' || quote == '\'' {
                let inner = &after[1..];
                let end = inner.find(quote)?;
                return Some(inner[..end].trim());
            }
        }
        offset = abs + needle.len();
    }
    None
}

fn sanitize_hex_color(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix('#') {
        if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(format!("#{}", hex.to_ascii_lowercase()));
        }
        if hex.len() == 3 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut full = String::with_capacity(7);
            full.push('#');
            for ch in hex.chars() {
                let c = ch.to_ascii_lowercase();
                full.push(c);
                full.push(c);
            }
            return Some(full);
        }
    }
    None
}

fn wrap_pixel_svg(w: u32, h: u32, inner_rects: &str) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" shape-rendering=\"crispEdges\" class=\"pixel-art h-full w-full\" aria-hidden=\"true\">{inner_rects}</svg>"
    )
}

/// Generates a crisp, warm-themed 16x16 pixel-art SVG logo tailored to what
/// the plugin actually does (inspecting slug, name, description, and category).
pub fn generate_contextual_pixel_logo(
    slug: &str,
    name: &str,
    description: &str,
    category: PluginCategory,
) -> String {
    let ctx = format!("{slug} {name} {description}").to_ascii_lowercase();
    let (primary, highlight, accent) = pick_palette(slug, &ctx, category);

    let grid: &[&str; 16] = if contains_any(
        &ctx,
        &[
            "search",
            "meili",
            "typesense",
            "elastic",
            "solr",
            "algolia",
            "index",
        ],
    ) {
        // Pixel magnifying glass
        &[
            "................",
            "................",
            "....PPPPPP......",
            "...PPHHHPPP.....",
            "..PPH..HHPPP....",
            "..PP....PPPP....",
            "..PP....PPPP....",
            "..PPP..PPPPP....",
            "...PPPPPPPP.....",
            "....PPPPPPAA....",
            ".........AAAA...",
            "..........AAAA..",
            "...........AAA..",
            "............AA..",
            "................",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "ai", "llm", "ollama", "vector", "qdrant", "milvus", "weaviate", "chroma", "mcp",
            "agent", "embed",
        ],
    ) {
        // Pixel AI sparkle star
        &[
            "................",
            ".......AA.......",
            ".......AA.......",
            "......APPA......",
            "......APPA......",
            ".....APHHPA.....",
            "...AAPHHHHAA....",
            ".AAPHHHHHHHHPA..",
            ".AAPHHHHHHHHPA..",
            "...AAPHHHHAA....",
            ".....APHHPA.....",
            "......APPA..HH..",
            "......APPA..HH..",
            ".......AA.......",
            ".......AA.......",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "mail",
            "smtp",
            "imap",
            "newsletter",
            "listmonk",
            "resend",
            "postal",
            "email",
        ],
    ) {
        // Pixel envelope
        &[
            "................",
            "................",
            "................",
            ".PPPPPPPPPPPPPP.",
            ".PHHHHHHHHHHHHP.",
            ".PAAHHHHHHHHAPP.",
            ".PPAAHHHHHHAAAP.",
            ".PPPAAHHHHAAAPP.",
            ".PPPPAAHHAAAPPP.",
            ".PPPPPAAAAAPPPP.",
            ".PPPPPPAAAPPPPP.",
            ".PPPPPPPPPPPPPP.",
            ".PPPPPPPPPPPPPP.",
            "................",
            "................",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "auth",
            "oauth",
            "sso",
            "keycloak",
            "authentik",
            "vault",
            "secret",
            "shield",
            "security",
            "password",
        ],
    ) {
        // Pixel security shield + keyhole
        &[
            "................",
            "......PPPP......",
            "....PPPPPPPP....",
            "..PPPPPPPPPPPP..",
            "..PPHHHHHHHHPP..",
            "..PPHHAAAAHHPP..",
            "..PPHHAAAAHHPP..",
            "..PPHHHAAHHHPP..",
            "..PPHHHAAHHHPP..",
            "...PPHHHHHHPP...",
            "...PPPPPPPPPP...",
            "....PPPPPPPP....",
            ".....PPPPPP.....",
            "......PPPP......",
            ".......PP.......",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "analytics",
            "metric",
            "grafana",
            "prometheus",
            "plausible",
            "umami",
            "monitor",
            "uptime",
            "telemetry",
            "chart",
        ],
    ) {
        // Pixel bar chart
        &[
            "................",
            "................",
            "............AA..",
            "...........AAA..",
            "...........AAA..",
            ".......HH..AAA..",
            ".......HH..AAA..",
            ".......HH..AAA..",
            "...PP..HH..AAA..",
            "...PP..HH..AAA..",
            "...PP..HH..AAA..",
            "...PP..HH..AAA..",
            ".PPPPPPPPPPPPPP.",
            ".PPPPPPPPPPPPPP.",
            "................",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "queue", "nats", "kafka", "rabbit", "broker", "pubsub", "stream", "event", "webhook",
            "worker",
        ],
    ) {
        // Pixel message pipeline / double arrows
        &[
            "................",
            "................",
            ".........PP.....",
            ".........PPP....",
            "..PPPPPPPPPPP...",
            "..HHHHHHHHHHHH..",
            ".........PPP....",
            ".........PP.....",
            ".....AA.........",
            "....AAA.........",
            "...AAAAAAAAAAA..",
            "..AAAAAAAAAAAA..",
            "....AAA.........",
            ".....AA.........",
            "................",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "media", "video", "photo", "immich", "jellyfin", "plex", "audio", "music", "stream",
        ],
    ) {
        // Pixel media play frame
        &[
            "................",
            "................",
            ".PPPPPPPPPPPPPP.",
            ".P............P.",
            ".P...HH.......P.",
            ".P...HHHH.....P.",
            ".P...HHHHHH...P.",
            ".P...HHHHAAAA.P.",
            ".P...HHHHAAAA.P.",
            ".P...HHHHHH...P.",
            ".P...HHHH.....P.",
            ".P...HH.......P.",
            ".P............P.",
            ".PPPPPPPPPPPPPP.",
            "................",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "git", "gitea", "forgejo", "ci", "cd", "build", "runner", "deploy",
        ],
    ) {
        // Pixel git branch
        &[
            "................",
            "...AAA....HHH...",
            "...AAA....HHH...",
            "...AAA....HHH...",
            "....P......H....",
            "....P......H....",
            "....P.....HH....",
            "....P....HH.....",
            "....PPPPP.......",
            "....P...........",
            "....P...........",
            "....P...........",
            "...PPP..........",
            "...PPP..........",
            "...PPP..........",
            "................",
        ]
    } else if contains_any(&ctx, &["cron", "schedule", "timer", "clock"]) {
        // Pixel clock
        &[
            "................",
            ".....PPPPPP.....",
            "...PPPPPPPPPP...",
            "..PP........PP..",
            "..P....AA....P..",
            ".PP....AA....PP.",
            ".PP....AA....PP.",
            ".PP....AAHHH.PP.",
            ".PP....AAHHH.PP.",
            ".PP..........PP.",
            "..P..........P..",
            "..PP........PP..",
            "...PPPPPPPPPP...",
            ".....PPPPPP.....",
            "................",
            "................",
        ]
    } else if contains_any(
        &ctx,
        &[
            "cms",
            "blog",
            "wiki",
            "docs",
            "ghost",
            "strapi",
            "wordpress",
            "note",
            "book",
        ],
    ) {
        // Pixel document / book
        &[
            "................",
            "...PPPPPPPPPP...",
            "..PP........PP..",
            "..P..HHHHHH..P..",
            "..P..........P..",
            "..P..AAAAAA..P..",
            "..P..........P..",
            "..P..HHHH....P..",
            "..P..........P..",
            "..P..HHHHHH..P..",
            "..P..........P..",
            "..P..AAA.....P..",
            "..PP........PP..",
            "...PPPPPPPPPP...",
            "................",
            "................",
        ]
    } else {
        match category {
            PluginCategory::Database => &[
                "................",
                "....PPPPPPPP....",
                "..PPHHHHHHHHPP..",
                "..PPHHHHHHHHPP..",
                "..PPPPPPPPPPPP..",
                "..PP........PP..",
                "..PP..AAAA..PP..",
                "..PPPPPPPPPPPP..",
                "..PP........PP..",
                "..PP..AAAA..PP..",
                "..PPPPPPPPPPPP..",
                "..PP........PP..",
                "..PPPPPPPPPPPP..",
                "....PPPPPPPP....",
                "................",
                "................",
            ],
            PluginCategory::Cache => &[
                "................",
                "........AAA.....",
                ".......AAAA.....",
                "......AAAA......",
                ".....AAAA.......",
                "....AAAA........",
                "...AAAAAAAAA....",
                "...AAAAAAAAA....",
                "........HHH.....",
                ".......HHH......",
                "......HHH.......",
                ".....HHH........",
                "....HHH.........",
                "...HHH..........",
                "................",
                "................",
            ],
            PluginCategory::Storage => &[
                "................",
                "................",
                "..PPPPPPPPPPPP..",
                ".PPHHHHHHHHHHPP.",
                ".PPPPPPPPPPPPPP.",
                "..PP........PP..",
                "..PP..AAAA..PP..",
                "..PP..AAAA..PP..",
                "..PP........PP..",
                "..PP........PP..",
                "..PP........PP..",
                "..PP........PP..",
                "..PPPPPPPPPPPP..",
                "................",
                "................",
                "................",
            ],
            PluginCategory::Networking => &[
                "................",
                ".....PPPPPP.....",
                "...PP..HH..PP...",
                "..P....HH....P..",
                "..P..HHHHHH..P..",
                ".P..P..HH..P..P.",
                ".PAAAAAHHAAAAAP.",
                ".PAAAAAHHAAAAAP.",
                ".P..P..HH..P..P.",
                "..P..HHHHHH..P..",
                "..P....HH....P..",
                "...PP..HH..PP...",
                ".....PPPPPP.....",
                "................",
                "................",
                "................",
            ],
            PluginCategory::Observability => &[
                "................",
                "................",
                ".....PPPPPP.....",
                "...PP......PP...",
                "..P...HHHH...P..",
                ".P...HHAAHH...P.",
                ".P...HAAAAH...P.",
                ".P...HAAAAH...P.",
                ".P...HHAAHH...P.",
                "..P...HHHH...P..",
                "...PP......PP...",
                ".....PPPPPP.....",
                "................",
                "................",
                "................",
                "................",
            ],
            _ => {
                // Deterministic symmetric 16x16 pixel identicon from slug hash
                return render_symmetric_pixel_glyph(slug, primary, highlight, accent);
            }
        }
    };

    render_ascii_grid(grid, primary, highlight, accent)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn pick_palette(
    slug: &str,
    ctx: &str,
    category: PluginCategory,
) -> (&'static str, &'static str, &'static str) {
    if contains_any(ctx, &["postgres", "sql", "db", "data"]) || category == PluginCategory::Database
    {
        return ("#6d9dc5", "#a8cae6", "#e59355");
    }
    if contains_any(ctx, &["redis", "valkey", "cache", "memcache"])
        || category == PluginCategory::Cache
    {
        return ("#d96b52", "#f2a68d", "#f0c167");
    }
    if contains_any(ctx, &["search", "meili", "ai", "llm", "vector"]) {
        return ("#e59355", "#f6cfa6", "#7eb08a");
    }
    if contains_any(ctx, &["auth", "security", "vault", "shield"]) {
        return ("#7eb08a", "#b4d6bc", "#e59355");
    }
    let palettes: &[(&str, &str, &str)] = &[
        ("#e59355", "#f5cba5", "#7eb08a"),
        ("#7eb08a", "#b6d8be", "#e59355"),
        ("#6d9dc5", "#a9cbe6", "#f0c167"),
        ("#b589d6", "#d8beeb", "#7eb08a"),
        ("#d96b52", "#f0a997", "#f0c167"),
    ];
    let hash = slug.bytes().fold(5381usize, |acc, b| {
        acc.wrapping_mul(33).wrapping_add(usize::from(b))
    });
    palettes[hash % palettes.len()]
}

fn render_ascii_grid(grid: &[&str; 16], p: &str, h: &str, a: &str) -> String {
    let mut rects = String::new();
    for (y, row) in grid.iter().enumerate() {
        let bytes = row.as_bytes();
        let mut x = 0;
        while x < bytes.len().min(16) {
            let ch = bytes[x];
            if ch == b'.' {
                x += 1;
                continue;
            }
            let start = x;
            while x < bytes.len().min(16) && bytes[x] == ch {
                x += 1;
            }
            let fill = match ch {
                b'P' => p,
                b'H' => h,
                b'A' => a,
                _ => continue,
            };
            let w = x - start;
            let _ = write!(
                rects,
                "<rect x=\"{start}\" y=\"{y}\" width=\"{w}\" height=\"1\" fill=\"{fill}\"/>"
            );
        }
    }
    wrap_pixel_svg(16, 16, &rects)
}

fn render_symmetric_pixel_glyph(
    slug: &str,
    primary: &str,
    highlight: &str,
    accent: &str,
) -> String {
    let mut seed: u64 = 0xcbf2_9ce4_8422_2325;
    for b in slug.bytes() {
        seed ^= u64::from(b);
        seed = seed.wrapping_mul(0x0100_0000_01b3);
    }
    let mut rects = String::new();
    // 6x6 symmetric sprite rendered at 2x2 pixels inside a 16x16 frame (padding 2px)
    for row in 0..6u32 {
        for col in 0..3u32 {
            let bit = (seed >> ((row * 3 + col) % 60)) & 1;
            let alt = (seed >> ((row * 3 + col + 19) % 60)) & 1;
            if bit == 1 || (row == 2 && col == 2) {
                let fill = if row == 2 && col == 2 {
                    accent
                } else if alt == 1 {
                    highlight
                } else {
                    primary
                };
                let x1 = 2 + col * 2;
                let x2 = 2 + (5 - col) * 2;
                let y = 2 + row * 2;
                let _ = write!(
                    rects,
                    "<rect x=\"{x1}\" y=\"{y}\" width=\"2\" height=\"2\" fill=\"{fill}\"/>"
                );
                if x2 != x1 {
                    let _ = write!(
                        rects,
                        "<rect x=\"{x2}\" y=\"{y}\" width=\"2\" height=\"2\" fill=\"{fill}\"/>"
                    );
                }
            }
        }
    }
    wrap_pixel_svg(16, 16, &rects)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_clean_pixel_svg_and_rejects_smooth_or_malicious_svg() {
        let valid = r##"<svg viewBox="0 0 16 16" shape-rendering="crispEdges"><rect x="2" y="2" width="4" height="4" fill="#e59355"/><rect x="6" y="6" width="4" height="4" fill="#7eb08a"/><rect x="10" y="10" width="2" height="2" fill="#fff"/></svg>"##;
        let clean = try_accept_pixel_svg(valid).expect("should accept clean pixel svg");
        assert!(clean.contains("shape-rendering=\"crispEdges\""));
        assert!(clean.contains("fill=\"#ffffff\""));

        let smooth =
            r##"<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#ff0000"/></svg>"##;
        assert!(try_accept_pixel_svg(smooth).is_none());

        let xss = r##"<svg viewBox="0 0 16 16"><script>alert(1)</script><rect x="0" y="0" width="4" height="4" fill="#fff"/></svg>"##;
        assert!(try_accept_pixel_svg(xss).is_none());
    }

    #[test]
    fn pixelates_png_image_into_16x16_crisp_svg() {
        let mut img = image::RgbaImage::new(32, 32);
        for y in 4..28 {
            for x in 4..28 {
                img.put_pixel(x, y, image::Rgba([229, 147, 85, 255]));
            }
        }
        let mut png_bytes = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut png_bytes, image::ImageFormat::Png)
            .unwrap();

        let svg = pixelate_raster_bytes(png_bytes.get_ref()).expect("should pixelate png");
        assert!(svg.contains("viewBox=\"0 0 16 16\""));
        assert!(svg.contains("shape-rendering=\"crispEdges\""));
        assert!(svg.contains("<rect "));
    }

    #[test]
    fn generates_contextual_pixel_logos_for_different_domains() {
        let search = generate_contextual_pixel_logo(
            "meilisearch",
            "Meilisearch",
            "Fast typo-tolerant search engine",
            PluginCategory::Database,
        );
        let ai = generate_contextual_pixel_logo(
            "ollama",
            "Ollama",
            "Run local LLMs and embeddings",
            PluginCategory::Runtime,
        );
        assert!(search.contains("shape-rendering=\"crispEdges\""));
        assert!(ai.contains("shape-rendering=\"crispEdges\""));
        assert_ne!(search, ai);
    }
}
