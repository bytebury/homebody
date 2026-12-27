use crate::prelude::*;

/// DNS-safe lowercase slug (`a-z`, `0-9`, `-`, 2..=63 chars) used for projects,
/// environments, services, providers, and plugins.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize, sqlx::Type)]
#[sqlx(transparent)]
pub struct Slug(String);

impl Slug {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim().to_ascii_lowercase();
        if s.len() < 2 || s.len() > 63 {
            return Err(AppError::BadRequest(
                "Slug must be between 2 and 63 characters.".to_string(),
            ));
        }
        if s.starts_with('-') || s.ends_with('-') || s.contains("--") {
            return Err(AppError::BadRequest(
                "Slug must start and end with a letter or digit and cannot contain '--'."
                    .to_string(),
            ));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(AppError::BadRequest(
                "Slug may only contain lowercase letters, digits, and hyphens.".to_string(),
            ));
        }
        Ok(Self(s))
    }

    pub fn from_name(name: &str) -> Result<Self> {
        let mut out = String::with_capacity(name.len());
        let mut prev_dash = true;
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch.to_ascii_lowercase());
                prev_dash = false;
            } else if !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        }
        let trimmed = out.trim_matches('-');
        let truncated: String = trimmed.chars().take(63).collect();
        Self::parse(truncated.trim_end_matches('-'))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for Slug {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Slug {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_slugifies_names() {
        assert_eq!(
            Slug::from_name("My Cozy API").unwrap().as_str(),
            "my-cozy-api"
        );
        assert_eq!(
            Slug::from_name("Postgres 17!").unwrap().as_str(),
            "postgres-17"
        );
        assert!(Slug::parse("a").is_err());
        assert!(Slug::parse("-bad").is_err());
        assert!(Slug::parse("bad--slug").is_err());
    }
}
