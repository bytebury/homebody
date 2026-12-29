//! Pixel-art profile icons for Homebody accounts.
//!
//! Email sign-ups receive a random Homebody pixel avatar (or can pick any of
//! the 16 pixel icons in `/settings`), while users with uploads enabled can
//! still upload a custom photo stored in Bytebury and served from `/avatars/{id}`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvatarChoice {
    pub slug: &'static str,
    pub label: &'static str,
}

impl AvatarChoice {
    pub fn url(&self) -> String {
        url_for_slug(self.slug)
    }
}

/// Built-in 16×16 pixel-art avatars under `public/images/avatars/`.
pub const PIXEL_AVATARS: [AvatarChoice; 16] = [
    AvatarChoice {
        slug: "pixel-hoodie",
        label: "Hoodie Dev",
    },
    AvatarChoice {
        slug: "pixel-headphones",
        label: "Headphones",
    },
    AvatarChoice {
        slug: "pixel-beanie",
        label: "Beanie Dev",
    },
    AvatarChoice {
        slug: "pixel-shades",
        label: "Shades",
    },
    AvatarChoice {
        slug: "pixel-punk",
        label: "Punk",
    },
    AvatarChoice {
        slug: "pixel-astronaut",
        label: "Astronaut",
    },
    AvatarChoice {
        slug: "pixel-wizard",
        label: "Wizard",
    },
    AvatarChoice {
        slug: "pixel-ninja",
        label: "Ninja",
    },
    AvatarChoice {
        slug: "pixel-knight",
        label: "Knight",
    },
    AvatarChoice {
        slug: "pixel-cyber",
        label: "Cyber Visor",
    },
    AvatarChoice {
        slug: "pixel-bot",
        label: "Mini Bot",
    },
    AvatarChoice {
        slug: "pixel-alien",
        label: "Alien",
    },
    AvatarChoice {
        slug: "pixel-cat",
        label: "Terminal Cat",
    },
    AvatarChoice {
        slug: "pixel-ghost",
        label: "Arcade Ghost",
    },
    AvatarChoice {
        slug: "pixel-duck",
        label: "Rubber Duck",
    },
    AvatarChoice {
        slug: "pixel-coffee",
        label: "Pixel Coffee",
    },
];

/// Public URL of one built-in pixel avatar, served from `public/` under `/assets`.
pub fn url_for_slug(slug: &str) -> String {
    format!("/assets/images/avatars/{slug}.svg")
}

/// Validates a user-selected built-in pixel avatar slug and returns its URL.
pub fn preset_url(slug: &str) -> Option<String> {
    let trimmed = slug.trim();
    PIXEL_AVATARS
        .iter()
        .find(|a| a.slug == trimmed)
        .map(AvatarChoice::url)
}

/// Where an uploaded photo is served from: `users.image_url` holds this.
pub fn uploaded_url(image_id: &str) -> String {
    format!("/avatars/{image_id}")
}

/// The image id behind an uploaded photo's `image_url`, or `None` for a pixel
/// preset or a Google photo.
pub fn uploaded_id(image_url: &str) -> Option<&str> {
    image_url
        .strip_prefix("/avatars/")
        .filter(|id| crate::infra::images::is_image_id(id))
}

/// A randomly chosen pixel avatar for a new sign-up.
pub fn random() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let choice = PIXEL_AVATARS[rng.random_range(0..PIXEL_AVATARS.len())];
    choice.url()
}

/// Maps any removed legacy built-in avatar URL (e.g. old farm-animal SVGs)
/// deterministically onto one of the 16 Homebody pixel avatars so existing
/// accounts never render a broken image.
pub fn normalize_legacy_url(url: String) -> String {
    if let Some(rest) = url.strip_prefix("/assets/images/avatars/")
        && let Some(slug) = rest.strip_suffix(".svg")
        && !PIXEL_AVATARS.iter().any(|a| a.slug == slug)
    {
        let idx = slug
            .bytes()
            .fold(0usize, |acc, b| acc.wrapping_add(usize::from(b)))
            % PIXEL_AVATARS.len();
        return PIXEL_AVATARS[idx].url();
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn only_uploaded_photos_have_an_id() {
        let id = "4821";
        assert_eq!(uploaded_id(&uploaded_url(id)), Some(id));
        assert_eq!(uploaded_id(&url_for_slug("pixel-hoodie")), None);
        assert_eq!(
            uploaded_id("https://lh3.googleusercontent.com/a/photo"),
            None
        );
        assert_eq!(uploaded_id("/avatars/../secret"), None);
    }

    #[test]
    fn every_avatar_has_a_file_behind_it() {
        for choice in PIXEL_AVATARS {
            let path = choice.url().replacen("/assets/", "public/", 1);
            assert!(
                Path::new(env!("CARGO_MANIFEST_DIR")).join(&path).is_file(),
                "{path} is missing"
            );
        }
    }

    #[test]
    fn preset_lookup_only_accepts_known_slugs() {
        assert_eq!(
            preset_url("pixel-wizard"),
            Some("/assets/images/avatars/pixel-wizard.svg".to_string())
        );
        assert_eq!(preset_url("../etc/passwd"), None);
    }

    #[test]
    fn maps_removed_legacy_avatars_to_valid_pixel_avatars() {
        let mapped = normalize_legacy_url("/assets/images/avatars/cow-berry.svg".to_string());
        assert!(mapped.starts_with("/assets/images/avatars/pixel-"));
        assert_eq!(
            mapped,
            normalize_legacy_url("/assets/images/avatars/cow-berry.svg".to_string())
        );
        let current = "/assets/images/avatars/pixel-cat.svg".to_string();
        assert_eq!(normalize_legacy_url(current.clone()), current);
        let uploaded = "/avatars/4821".to_string();
        assert_eq!(normalize_legacy_url(uploaded.clone()), uploaded);
    }

    #[test]
    fn random_picks_one_of_the_avatars() {
        let avatars: Vec<String> = PIXEL_AVATARS.iter().map(AvatarChoice::url).collect();
        for _ in 0..50 {
            assert!(avatars.contains(&random()));
        }
    }
}
