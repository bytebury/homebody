use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::pagination::{Paginate, Paginated, PagingInfo};
use crate::prelude::*;
use sqlx::AssertSqlSafe;

/// Plan filter on the admin Manage Users list.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum RoleFilter {
    #[default]
    All,
    Free,
    Professional,
    Admin,
}

impl RoleFilter {
    pub const ALL: [RoleFilter; 4] = [
        RoleFilter::All,
        RoleFilter::Free,
        RoleFilter::Professional,
        RoleFilter::Admin,
    ];

    /// Unknown values fall back to `All` rather than failing the request.
    pub fn parse(value: Option<&str>) -> Self {
        match value.unwrap_or_default() {
            "free" => Self::Free,
            "professional" => Self::Professional,
            "admin" => Self::Admin,
            _ => Self::All,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "",
            Self::Free => "free",
            Self::Professional => "professional",
            Self::Admin => "admin",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Free => "Free",
            Self::Professional => "Professional",
            Self::Admin => "Admin",
        }
    }

    /// Fixed SQL fragments only — nothing from the request is interpolated.
    /// Mirrors `Role::from(String)`: anything that isn't a paid or admin role
    /// is Free.
    fn sql(&self) -> &'static str {
        match self {
            Self::All => "TRUE",
            Self::Free => "role NOT IN ('admin', 'professional')",
            Self::Professional => "role = 'professional'",
            Self::Admin => "role = 'admin'",
        }
    }
}

pub struct SearchUseCase {
    db: SharedDatabase,
}

impl SearchUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    /// Matches `filter` against user ID, email, name, and IP. Explicit ID
    /// forms (`#42`, `id:42`, `id=42`, `user_id:42`, `user_id=42`) query
    /// directly by primary key in SQL; plain numbers match exact user ID as
    /// well as substrings of email, name, and IP. `flagged_only` narrows to
    /// accounts an admin has flagged; it combines with the role filter.
    pub async fn execute(
        &self,
        filter: &str,
        role: RoleFilter,
        flagged_only: bool,
        paging_info: &PagingInfo,
    ) -> Result<Paginated<User>> {
        let flagged = if flagged_only {
            "id IN (SELECT user_id FROM user_flags)"
        } else {
            "TRUE"
        };
        let query = filter.trim();
        let base_where = format!(
            "WHERE {} AND {flagged} ORDER BY last_seen_at DESC",
            role.sql()
        );

        // With no text filter, paginate directly in SQL.
        if query.is_empty() {
            return User::paginate_where(&self.db, &base_where, vec![], paging_info).await;
        }

        // Explicit ID queries (`#42`, `id:42`, `user_id=42`, …) hit the primary
        // key index directly without scanning encrypted rows.
        if let Some(id) = parse_explicit_id(query) {
            let (page, page_size) = paging_info.clamped();
            let sql = format!(
                "SELECT * FROM user_details WHERE id = $1 AND {} AND {flagged}",
                role.sql()
            );
            let found: Option<User> = sqlx::query_as::<_, User>(AssertSqlSafe(sql))
                .bind(id)
                .fetch_optional(self.db.as_ref())
                .await?;
            let total = i64::from(found.is_some());
            let data = if page == 1 {
                found.into_iter().collect()
            } else {
                Vec::new()
            };
            return Ok(Paginated::new(data, total, page, page_size));
        }

        // Fast path: exact email or IP address hits indexed blind hashes in O(1)
        // without decrypting the entire table.
        if let Ok(email) = crate::domain::value_objects::email::Email::parse(query) {
            let hash = crate::infra::encryption::email_hash(email.as_str());
            let (page, page_size) = paging_info.clamped();
            let sql = format!(
                "SELECT * FROM user_details WHERE email_hash = $1 AND {} AND {flagged}",
                role.sql()
            );
            let found: Option<User> = sqlx::query_as::<_, User>(AssertSqlSafe(sql))
                .bind(hash)
                .fetch_optional(self.db.as_ref())
                .await?;
            let total = i64::from(found.is_some());
            let data = if page == 1 {
                found.into_iter().collect()
            } else {
                Vec::new()
            };
            return Ok(Paginated::new(data, total, page, page_size));
        }

        if let Ok(addr) = query.parse::<std::net::IpAddr>() {
            let hash = crate::infra::encryption::ip_hash(&addr.to_string());
            let where_clause = format!(
                "WHERE last_known_ip_hash = $1 AND {} AND {flagged}",
                role.sql()
            );
            return User::paginate_where(&self.db, &where_clause, vec![&hash], paging_info).await;
        }

        // Email, name, and IP are encrypted at rest, so substring matching runs
        // in Rust after decrypting the SQL-filtered set in bounded batches so
        // only the requested page is held in memory.
        const BATCH_SIZE: i64 = 500;
        let needle = query.to_ascii_lowercase();
        let numeric_id = query.parse::<PrimaryKey>().ok().filter(|&id| id > 0);
        let (page, page_size) = paging_info.clamped();
        let offset = usize::try_from((page - 1) * page_size).unwrap_or(0);
        let want = usize::try_from(page_size)
            .unwrap_or(1)
            .clamp(1, crate::infra::pagination::MAX_PAGE_SIZE as usize);
        let sql = format!("SELECT * FROM user_details {base_where} LIMIT $1 OFFSET $2");

        let mut data = Vec::with_capacity(want);
        let mut total: usize = 0;
        let mut sql_offset: i64 = 0;
        loop {
            let batch: Vec<User> = sqlx::query_as::<_, User>(AssertSqlSafe(sql.clone()))
                .bind(BATCH_SIZE)
                .bind(sql_offset)
                .fetch_all(self.db.as_ref())
                .await?;
            let batch_len = batch.len();
            for user in batch {
                let matched = numeric_id == Some(user.id)
                    || user.email.to_ascii_lowercase().contains(&needle)
                    || user.full_name.to_ascii_lowercase().contains(&needle)
                    || user.last_known_ip.to_ascii_lowercase().contains(&needle);
                if matched {
                    if total >= offset && data.len() < want {
                        data.push(user);
                    }
                    total += 1;
                }
            }
            if (batch_len as i64) < BATCH_SIZE {
                break;
            }
            sql_offset += BATCH_SIZE;
        }

        Ok(Paginated::new(data, total as i64, page, page_size))
    }
}

/// Parses an explicit user ID query such as `#42`, `id:42`, `id=42`,
/// `user_id:42`, or `user_id=42` (case-insensitive) so admins can paste
/// identifiers straight from logs or webhook payloads.
fn parse_explicit_id(query: &str) -> Option<PrimaryKey> {
    let trimmed = query.trim();
    let rest = if let Some(rest) = trimmed.strip_prefix('#') {
        rest
    } else {
        let lower = trimmed.to_ascii_lowercase();
        let prefix_len = ["user_id:", "user_id=", "id:", "id="]
            .into_iter()
            .find(|prefix| lower.starts_with(prefix))?
            .len();
        &trimmed[prefix_len..]
    };
    rest.trim().parse::<PrimaryKey>().ok().filter(|&id| id > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_filters_and_falls_back_to_all() {
        for filter in RoleFilter::ALL {
            assert_eq!(RoleFilter::parse(Some(filter.as_str())), filter);
        }
        assert_eq!(RoleFilter::parse(Some("bogus")), RoleFilter::All);
        assert_eq!(RoleFilter::parse(None), RoleFilter::All);
    }
    #[test]
    fn parses_explicit_id_queries() {
        assert_eq!(parse_explicit_id("#42"), Some(42));
        assert_eq!(parse_explicit_id("id:42"), Some(42));
        assert_eq!(parse_explicit_id("ID=42"), Some(42));
        assert_eq!(parse_explicit_id("user_id:42"), Some(42));
        assert_eq!(parse_explicit_id("user_id=42"), Some(42));
        assert_eq!(parse_explicit_id("user_id: 42"), Some(42));
        assert_eq!(parse_explicit_id("42"), None);
        assert_eq!(parse_explicit_id("#0"), None);
        assert_eq!(parse_explicit_id("#-5"), None);
        assert_eq!(parse_explicit_id("id:abc"), None);
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use crate::domain::user::Role;
    use crate::test_support::insert_user;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn searches_encrypted_users_by_id_email_name_and_ip(db: PgPool) {
        let alice = insert_user(&db, "alice@example.com", Role::Free, "198.51.100.10").await;
        let bob = insert_user(&db, "bob@example.com", Role::Professional, "203.0.224.20").await;

        let search = SearchUseCase::new(std::sync::Arc::new(db));
        let paging = PagingInfo::default();

        for query in [
            alice.id.to_string(),
            format!("#{}", alice.id),
            format!("id:{}", alice.id),
            format!("user_id={}", alice.id),
        ] {
            let by_id = search
                .execute(&query, RoleFilter::All, false, &paging)
                .await
                .unwrap();
            assert_eq!(by_id.total, 1, "query {query:?}");
            assert_eq!(by_id.data[0].id, alice.id, "query {query:?}");
        }

        // Explicit ID search still respects role filters.
        let wrong_role = search
            .execute(
                &format!("user_id={}", bob.id),
                RoleFilter::Free,
                false,
                &paging,
            )
            .await
            .unwrap();
        assert_eq!(wrong_role.total, 0);

        let by_email = search
            .execute("ALICE@", RoleFilter::All, false, &paging)
            .await
            .unwrap();
        assert_eq!(by_email.total, 1);
        assert_eq!(by_email.data[0].email, "alice@example.com");

        let by_ip = search
            .execute("203.0.224", RoleFilter::Professional, false, &paging)
            .await
            .unwrap();
        assert_eq!(by_ip.total, 1);
        assert_eq!(by_ip.data[0].email, "bob@example.com");

        let empty_filter = search
            .execute("", RoleFilter::All, false, &paging)
            .await
            .unwrap();
        assert_eq!(empty_filter.total, 2);
    }
}
