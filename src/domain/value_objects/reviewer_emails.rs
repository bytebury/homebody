use crate::domain::value_objects::email::Email;
use crate::prelude::*;
use std::fmt;

/// The addresses an admin has listed on the "Reviewer sign-in" feature toggle
/// (comma-separated, whitespace trimmed, case-insensitive). While the toggle
/// is on, entering one of them on `/sign-in` signs straight in, with no
/// emailed code: it exists so an outside reviewer (Google's OAuth
/// verification, an app store) can get into an account whose inbox they can't
/// read.
///
/// That makes each address a shared password. Anyone who learns one can use
/// the account, so the toggle ships off, a reviewer account can never be an
/// admin, and the toggle should be switched off once the review is over.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReviewerEmails(Vec<Email>);

impl ReviewerEmails {
    /// A blank list is nobody. A malformed entry is an error, worded for the
    /// admin who typed it.
    pub fn parse(raw: &str) -> Result<Self> {
        let mut emails: Vec<Email> = Vec::new();
        for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let email = Email::parse(entry)
                .map_err(|_| AppError::BadRequest(format!("{entry:?} is not an email address.")))?;
            if !emails.contains(&email) {
                emails.push(email);
            }
        }
        Ok(Self(emails))
    }

    pub fn contains(&self, email: &Email) -> bool {
        self.0.contains(email)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Email> {
        self.0.iter()
    }
}

/// The tidied list, as it is stored and shown back to the admin.
impl fmt::Display for ReviewerEmails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined = self
            .0
            .iter()
            .map(Email::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        f.write_str(&joined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn email(address: &str) -> Email {
        Email::parse(address).unwrap()
    }

    #[test]
    fn blank_means_nobody() {
        for raw in ["", "  ", " , "] {
            let reviewers = ReviewerEmails::parse(raw).unwrap();
            assert!(!reviewers.contains(&email("reviewer@example.com")));
            assert_eq!(reviewers.to_string(), "");
        }
    }

    #[test]
    fn takes_several_addresses_trimmed_and_case_insensitive() {
        let reviewers =
            ReviewerEmails::parse(" Review@Example.com ,second@example.com,review@example.com,")
                .unwrap();
        assert!(reviewers.contains(&email("review@example.com")));
        assert!(reviewers.contains(&email("SECOND@example.com")));
        assert!(!reviewers.contains(&email("eve@example.com")));
        assert_eq!(
            reviewers.to_string(),
            "review@example.com, second@example.com"
        );
    }

    #[test]
    fn rejects_a_malformed_entry() {
        assert!(ReviewerEmails::parse("review@example.com, nope").is_err());
    }
}
