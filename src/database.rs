use chrono::{DateTime, Utc};
use ipnet::Ipv6Net;
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use tracing::debug;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub database_url: String,
}

impl DatabaseConfig {
    pub fn new(database_url: String) -> Self {
        Self { database_url }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserAsnMapping {
    pub id: Uuid,
    pub user_hash: String,
    pub user_id: Option<String>,
    pub asn: i32,
    pub max_leases: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PrefixLease {
    pub id: Uuid,
    pub user_hash: String,
    pub prefix: String,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct Database {
    pool: PgPool,
}

/// Build Postgres connection options from a URL, working around a regression in
/// sqlx 0.9: a bracketed IPv6 literal host (e.g. `postgresql://[2a06:de00:…]:5432/db`)
/// is stored — and handed to the resolver — with the `[ ]` still attached, so
/// getaddrinfo fails with "Name or service not known". sqlx 0.8 trimmed the brackets
/// in `connect_tcp`; 0.9 dropped that, so we trim them here before connecting.
/// See nxthdr/peerlab-gateway#97 (and the sister regression saimiris-gateway#55).
fn connect_options(database_url: &str) -> Result<PgConnectOptions, sqlx::Error> {
    let options: PgConnectOptions = database_url.parse()?;
    let host = options.get_host();
    let unbracketed = host.trim_matches(|c| c == '[' || c == ']');
    if unbracketed.len() == host.len() {
        Ok(options)
    } else {
        let unbracketed = unbracketed.to_string();
        Ok(options.host(&unbracketed))
    }
}

/// Render a log-safe description of the database target — host, port, and database
/// name only — so the password embedded in the connection URL is never logged.
/// Falls back to a placeholder if the URL can't be parsed.
pub fn safe_database_target(database_url: &str) -> String {
    let Ok(options) = connect_options(database_url) else {
        return "<unparseable database url>".to_string();
    };
    let host = options.get_host();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match options.get_database() {
        Some(db) => format!("{host}:{}/{db}", options.get_port()),
        None => format!("{host}:{}", options.get_port()),
    }
}

impl Database {
    pub async fn new(config: &DatabaseConfig) -> Result<Self, sqlx::Error> {
        let pool = PgPool::connect_with(connect_options(&config.database_url)?).await?;
        Ok(Self { pool })
    }

    /// Initialize the database by running migrations
    pub async fn initialize(&self) -> Result<(), sqlx::Error> {
        sqlx::migrate!("./migrations").run(&self.pool).await?;
        Ok(())
    }

    /// Get or create ASN for a user
    pub async fn get_or_create_user_asn(
        &self,
        user_hash: &str,
        user_id: Option<&str>,
        asn: i32,
    ) -> Result<UserAsnMapping, sqlx::Error> {
        // First try to get existing mapping
        let existing = sqlx::query_as::<_, UserAsnMapping>(
            "SELECT * FROM user_asn_mappings WHERE user_hash = $1",
        )
        .bind(user_hash)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(mapping) = existing {
            return Ok(mapping);
        }

        // Create new mapping (max_leases will use database DEFAULT 1)
        let mapping = sqlx::query_as::<_, UserAsnMapping>(
            "INSERT INTO user_asn_mappings (user_hash, user_id, asn) VALUES ($1, $2, $3)
             ON CONFLICT (user_hash) DO UPDATE SET updated_at = NOW(), user_id = EXCLUDED.user_id
             RETURNING *",
        )
        .bind(user_hash)
        .bind(user_id)
        .bind(asn)
        .fetch_one(&self.pool)
        .await?;

        debug!(
            "Created ASN mapping for user {}: ASN {} (max_leases from DB default)",
            user_hash, asn
        );
        Ok(mapping)
    }

    /// Get user ASN mapping
    pub async fn get_user_asn(
        &self,
        user_hash: &str,
    ) -> Result<Option<UserAsnMapping>, sqlx::Error> {
        let mapping = sqlx::query_as::<_, UserAsnMapping>(
            "SELECT * FROM user_asn_mappings WHERE user_hash = $1",
        )
        .bind(user_hash)
        .fetch_optional(&self.pool)
        .await?;

        Ok(mapping)
    }

    /// Check if an ASN is already assigned
    pub async fn is_asn_assigned(&self, asn: i32) -> Result<bool, sqlx::Error> {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_asn_mappings WHERE asn = $1")
                .bind(asn)
                .fetch_one(&self.pool)
                .await?;

        Ok(count > 0)
    }

    /// Create a new prefix lease
    pub async fn create_prefix_lease(
        &self,
        user_hash: &str,
        prefix: &Ipv6Net,
        duration_hours: i32,
    ) -> Result<PrefixLease, sqlx::Error> {
        let start_time = Utc::now();
        let end_time = start_time + chrono::Duration::hours(duration_hours as i64);

        let lease = sqlx::query_as::<_, PrefixLease>(
            "INSERT INTO prefix_leases (user_hash, prefix, start_time, end_time)
             VALUES ($1, $2::cidr, $3, $4)
             RETURNING id, user_hash, prefix::text, start_time, end_time, revoked_at, created_at, updated_at",
        )
        .bind(user_hash)
        .bind(prefix.to_string())
        .bind(start_time)
        .bind(end_time)
        .fetch_one(&self.pool)
        .await?;

        debug!(
            "Created prefix lease for user {}: {} until {}",
            user_hash, prefix, end_time
        );
        Ok(lease)
    }

    /// Get active prefix leases for a user (not expired and not revoked)
    pub async fn get_active_user_leases(
        &self,
        user_hash: &str,
    ) -> Result<Vec<PrefixLease>, sqlx::Error> {
        let leases = sqlx::query_as::<_, PrefixLease>(
            "SELECT id, user_hash, prefix::text, start_time, end_time, revoked_at, created_at, updated_at
             FROM prefix_leases
             WHERE user_hash = $1 AND end_time > NOW() AND revoked_at IS NULL
             ORDER BY end_time DESC",
        )
        .bind(user_hash)
        .fetch_all(&self.pool)
        .await?;

        Ok(leases)
    }

    /// Get all active leases (for downstream services, not expired and not revoked)
    pub async fn get_all_active_leases(&self) -> Result<Vec<PrefixLease>, sqlx::Error> {
        let leases = sqlx::query_as::<_, PrefixLease>(
            "SELECT id, user_hash, prefix::text, start_time, end_time, revoked_at, created_at, updated_at
             FROM prefix_leases
             WHERE end_time > NOW() AND revoked_at IS NULL
             ORDER BY end_time DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(leases)
    }

    /// Check if a prefix is currently leased (not expired and not revoked)
    pub async fn is_prefix_leased(&self, prefix: &Ipv6Net) -> Result<bool, sqlx::Error> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM prefix_leases
             WHERE prefix = $1::cidr AND end_time > NOW() AND revoked_at IS NULL",
        )
        .bind(prefix.to_string())
        .fetch_one(&self.pool)
        .await?;

        Ok(count > 0)
    }

    /// Count active leases for a user (not expired and not revoked)
    pub async fn count_active_user_leases(&self, user_hash: &str) -> Result<i64, sqlx::Error> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM prefix_leases
             WHERE user_hash = $1 AND end_time > NOW() AND revoked_at IS NULL",
        )
        .bind(user_hash)
        .fetch_one(&self.pool)
        .await?;

        Ok(count)
    }

    /// Soft delete a specific prefix lease for a user by setting revoked_at
    pub async fn delete_prefix_lease(
        &self,
        user_hash: &str,
        prefix: &Ipv6Net,
    ) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            "UPDATE prefix_leases
             SET revoked_at = NOW(), updated_at = NOW()
             WHERE user_hash = $1 AND prefix = $2::cidr AND revoked_at IS NULL",
        )
        .bind(user_hash)
        .bind(prefix.to_string())
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Get a specific active prefix lease for a user
    pub async fn get_active_prefix_lease(
        &self,
        user_hash: &str,
        prefix: &Ipv6Net,
    ) -> Result<Option<PrefixLease>, sqlx::Error> {
        let lease = sqlx::query_as::<_, PrefixLease>(
            "SELECT id, user_hash, prefix::text, start_time, end_time, revoked_at, created_at, updated_at
             FROM prefix_leases
             WHERE user_hash = $1 AND prefix = $2::cidr AND end_time > NOW() AND revoked_at IS NULL",
        )
        .bind(user_hash)
        .bind(prefix.to_string())
        .fetch_optional(&self.pool)
        .await?;

        Ok(lease)
    }

    /// Clean up expired leases (optional maintenance task)
    pub async fn cleanup_expired_leases(&self) -> Result<u64, sqlx::Error> {
        let result =
            sqlx::query("DELETE FROM prefix_leases WHERE end_time < NOW() - INTERVAL '7 days'")
                .execute(&self.pool)
                .await?;

        Ok(result.rows_affected())
    }

    /// Get user information with ASN and active leases
    pub async fn get_user_info(
        &self,
        user_hash: &str,
    ) -> Result<Option<(Option<UserAsnMapping>, Vec<PrefixLease>)>, sqlx::Error> {
        let asn_mapping = self.get_user_asn(user_hash).await?;
        let leases = self.get_active_user_leases(user_hash).await?;

        Ok(Some((asn_mapping, leases)))
    }

    /// Get all user mappings with their ASN and active leases (for downstream services)
    pub async fn get_all_user_mappings(
        &self,
    ) -> Result<Vec<(UserAsnMapping, Vec<PrefixLease>)>, sqlx::Error> {
        // Get all ASN mappings
        let mappings = sqlx::query_as::<_, UserAsnMapping>(
            "SELECT * FROM user_asn_mappings ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut result = Vec::new();
        for mapping in mappings {
            let leases = self.get_active_user_leases(&mapping.user_hash).await?;
            result.push((mapping, leases));
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Regression test for #97: a bracketed IPv6 literal host must reach the resolver
    // without its `[ ]`, otherwise sqlx 0.9 hands `[2a06:…]` to getaddrinfo and the
    // gateway crash-loops with "Name or service not known". Runs in the normal
    // `cargo test` job with no database needed.
    #[test]
    fn connect_options_strips_brackets_from_ipv6_literal_host() {
        let opts = connect_options("postgresql://u:p@[2a06:de00:50:cafe:10::116]:5432/peerlab")
            .expect("parse bracketed IPv6 URL");
        assert_eq!(opts.get_host(), "2a06:de00:50:cafe:10::116");

        let loopback =
            connect_options("postgresql://u:p@[::1]:5432/peerlab").expect("parse [::1] URL");
        assert_eq!(loopback.get_host(), "::1");
    }

    #[test]
    fn connect_options_leaves_plain_host_untouched() {
        let opts = connect_options("postgresql://u:p@db.example.com:5432/peerlab")
            .expect("parse hostname URL");
        assert_eq!(opts.get_host(), "db.example.com");
    }

    // The startup log line must never carry the password embedded in the URL.
    #[test]
    fn safe_database_target_omits_password() {
        let target = safe_database_target(
            "postgresql://[2a06:de00:50:cafe:10::116]:5432/peerlab_gateway?user=postgres&password=hunter2&sslmode=disable",
        );
        assert!(!target.contains("hunter2"), "password leaked in {target}");
        assert!(
            !target.contains("password"),
            "credential leaked in {target}"
        );
        assert_eq!(target, "[2a06:de00:50:cafe:10::116]:5432/peerlab_gateway");
    }

    #[test]
    fn safe_database_target_handles_plain_host() {
        let target = safe_database_target("postgresql://u:secret@db.example.com:5432/peerlab");
        assert!(!target.contains("secret"), "password leaked in {target}");
        assert_eq!(target, "db.example.com:5432/peerlab");
    }
}
