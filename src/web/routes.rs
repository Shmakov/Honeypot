//! HTTP routes with stale-while-revalidate stats caching

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    Json,
};
use cached::macros::cached;
use chrono::Datelike;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

use super::AppState;
use crate::db::{
    AttackEvent, CountryStat, CredentialStat, Database, IntelligenceResponse, IpStat, LocationStat,
    StatsBundle, StatsResponse, TimeSeriesResponse,
};

/// API error response
#[derive(Debug, Serialize)]
pub struct ApiError {
    error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (StatusCode::BAD_REQUEST, Json(self)).into_response()
    }
}

/// Serve the main dashboard page
pub async fn index() -> Html<&'static str> {
    Html(include_str!("../../static/index.html"))
}

/// Serve the statistics page
pub async fn stats_page() -> Html<&'static str> {
    Html(include_str!("../../static/stats.html"))
}

/// Serve robots.txt
pub async fn robots_txt() -> &'static str {
    include_str!("../../static/robots.txt")
}

#[derive(Debug, Deserialize)]
pub struct StatsQuery {
    #[serde(default = "default_hours")]
    pub hours: i64,
}

fn default_hours() -> i64 {
    720 // Default to 30 days (matches stats page default selection)
}

/// Allowed time ranges (in hours) - matches frontend dropdown options
/// 24h = yesterday rollup data
pub const ALLOWED_HOURS: [i64; 4] = [24, 168, 720, 8760];

/// Validate hours parameter - returns Ok(hours) or Err with API error
fn validate_hours(hours: i64) -> Result<i64, ApiError> {
    if ALLOWED_HOURS.contains(&hours) {
        Ok(hours)
    } else {
        Err(ApiError {
            error: format!("Invalid hours value '{}'. Allowed: 24, 168, 720, 8760", hours),
        })
    }
}

struct CacheEntry {
    bundle: Arc<StatsBundle>,
    refreshed_at: Instant,
}

struct RefreshGuard {
    refreshing: Arc<Mutex<HashSet<i64>>>,
    hours: i64,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.refreshing.lock() {
            set.remove(&self.hours);
        }
    }
}

/// Stale-while-revalidate cache for unified `/stats` bundles across all allowed time ranges.
/// Serves fresh and stale snapshots in <1ms, deduplicates concurrent cold misses and background
/// refreshes per key, and never blocks dashboard/write queries.
pub struct StatsCache {
    entries: RwLock<HashMap<i64, CacheEntry>>,
    refreshing: Arc<Mutex<HashSet<i64>>>,
    cold_locks: HashMap<i64, Arc<tokio::sync::Mutex<()>>>,
}

impl StatsCache {
    pub fn new() -> Self {
        let mut cold_locks = HashMap::with_capacity(ALLOWED_HOURS.len());
        for hours in ALLOWED_HOURS {
            cold_locks.insert(hours, Arc::new(tokio::sync::Mutex::new(())));
        }
        Self {
            entries: RwLock::new(HashMap::with_capacity(ALLOWED_HOURS.len())),
            refreshing: Arc::new(Mutex::new(HashSet::new())),
            cold_locks,
        }
    }

    fn ttl_for(hours: i64) -> Duration {
        match hours {
            h if h <= 24 => Duration::from_secs(60),
            h if h >= 8760 => Duration::from_secs(900),
            _ => Duration::from_secs(300),
        }
    }

    pub async fn put(&self, hours: i64, bundle: StatsBundle) {
        let mut map = self.entries.write().await;
        map.insert(
            hours,
            CacheEntry {
                bundle: Arc::new(bundle),
                refreshed_at: Instant::now(),
            },
        );
    }

    pub async fn get_or_load(self: &Arc<Self>, hours: i64, db: &Database) -> Arc<StatsBundle> {
        let ttl = Self::ttl_for(hours);

        // Fast path: check in-memory cache
        let cached = {
            let map = self.entries.read().await;
            map.get(&hours)
                .map(|e| (e.bundle.clone(), e.refreshed_at.elapsed()))
        };

        if let Some((bundle, age)) = cached {
            if age >= ttl {
                self.spawn_background_refresh(hours, db.clone());
            }
            return bundle;
        }

        // Cold miss: single-flight per time range so concurrent requests share one DB pass
        let lock = self
            .cold_locks
            .get(&hours)
            .cloned()
            .unwrap_or_else(|| Arc::new(tokio::sync::Mutex::new(())));
        let _guard = lock.lock().await;

        // Re-check after acquiring cold lock
        {
            let map = self.entries.read().await;
            if let Some(entry) = map.get(&hours) {
                return entry.bundle.clone();
            }
        }

        match db.get_stats_bundle(hours).await {
            Ok(bundle) => {
                let arc = Arc::new(bundle);
                let mut map = self.entries.write().await;
                map.insert(
                    hours,
                    CacheEntry {
                        bundle: arc.clone(),
                        refreshed_at: Instant::now(),
                    },
                );
                arc
            }
            Err(e) => {
                tracing::warn!("Failed to build stats bundle for {}h: {}", hours, e);
                Arc::new(StatsBundle::default())
            }
        }
    }

    fn spawn_background_refresh(self: &Arc<Self>, hours: i64, db: Database) {
        let acquired = match self.refreshing.lock() {
            Ok(mut set) => set.insert(hours),
            Err(_) => false,
        };
        if !acquired {
            return;
        }

        let cache = self.clone();
        let refreshing = self.refreshing.clone();
        tokio::spawn(async move {
            let _guard = RefreshGuard { refreshing, hours };
            match db.get_stats_bundle(hours).await {
                Ok(bundle) => {
                    cache.put(hours, bundle).await;
                }
                Err(e) => {
                    tracing::warn!("Background stats refresh failed for {}h: {}", hours, e);
                }
            }
        });
    }
}

/// Cached recent credentials - 60 second TTL
#[cached(ttl_secs = 60, key = "()", convert = { () }, sync_writes = "by_key")]
async fn get_cached_recent_credentials(db: Database) -> Vec<(String, String)> {
    db.get_recent_credentials(10).await.unwrap_or_default()
}

/// Cached recent commands - 60 second TTL
#[cached(ttl_secs = 60, key = "()", convert = { () }, sync_writes = "by_key")]
async fn get_cached_recent_commands(db: Database) -> Vec<String> {
    db.get_recent_commands(10).await.unwrap_or_default()
}

/// API: Get complete statistics bundle for a time range in one request (SWR cached)
pub async fn api_stats_bundle(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<Arc<StatsBundle>>, ApiError> {
    let hours = validate_hours(query.hours)?;
    Ok(Json(state.stats_cache.get_or_load(hours, &state.db).await))
}

/// API: Get statistics (SWR cached, backed by unified bundle)
pub async fn api_stats(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<StatsResponse>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.stats.clone()))
}

#[derive(Debug, Serialize)]
pub struct RecentResponse {
    pub total: i64,
    pub last_30_days: i64,
    pub requests_per_minute: f64,
    pub credentials: Vec<CredentialStat>,
    pub commands: Vec<String>,
    pub events: Vec<AttackEvent>,
}

#[cached(ttl_secs = 5, key = "()", convert = { () }, sync_writes = "by_key")]
async fn get_cached_last_30_days_count(db: Database) -> i64 {
    db.get_last_30_days_count().await.unwrap_or(0)
}

/// API: Get recent data for dashboard (30d total & creds/commands cached, live RPM & events fresh)
pub async fn api_recent(State(state): State<Arc<AppState>>) -> Json<RecentResponse> {
    let (total, last_30_days, creds, commands, events) = tokio::join!(
        state.db.get_total_count(),
        get_cached_last_30_days_count(state.db.clone()),
        get_cached_recent_credentials(state.db.clone()),
        get_cached_recent_commands(state.db.clone()),
        state.db.get_recent_events(25),
    );

    let total = total.unwrap_or(0);
    let requests_per_minute = state.event_bus.requests_per_minute();
    let events = events.unwrap_or_default();

    let credentials: Vec<CredentialStat> = creds
        .into_iter()
        .map(|(username, password)| CredentialStat {
            username,
            password,
            count: 1,
        })
        .collect();

    Json(RecentResponse {
        total,
        last_30_days,
        requests_per_minute,
        credentials,
        commands,
        events,
    })
}


/// API: Get country statistics (SWR cached, backed by unified bundle)
pub async fn api_countries(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<Vec<CountryStat>>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.countries.clone()))
}

/// API: Get location data for map (SWR cached, backed by unified bundle)
pub async fn api_locations(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<Vec<LocationStat>>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.locations.clone()))
}

/// API: Get top IPs by request count (SWR cached, backed by unified bundle)
pub async fn api_top_ips_requests(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<Vec<IpStat>>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.top_ips_requests.clone()))
}

/// API: Get top IPs by bandwidth (SWR cached, backed by unified bundle)
pub async fn api_top_ips_bandwidth(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<Vec<IpStat>>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.top_ips_bandwidth.clone()))
}

/// API: Get total traffic bytes (SWR cached, backed by unified bundle)
pub async fn api_total_bytes(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<i64>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.total_bytes))
}

/// API: Get attack activity time-series with wave/spike detection (SWR cached)
pub async fn api_timeseries(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<TimeSeriesResponse>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.timeseries.clone()))
}

/// API: Get deep attack intelligence (SWR cached, backed by unified bundle)
pub async fn api_intelligence(
    State(state): State<Arc<AppState>>,
    Query(query): Query<StatsQuery>,
) -> Result<Json<IntelligenceResponse>, ApiError> {
    let hours = validate_hours(query.hours)?;
    let bundle = state.stats_cache.get_or_load(hours, &state.db).await;
    Ok(Json(bundle.intelligence.clone()))
}

/// Client configuration exposed to the frontend
#[derive(Debug, Serialize)]
pub struct ClientConfig {
    pub carto_api_key: String,
}

/// Serve client-side configuration
pub async fn api_config(State(state): State<Arc<AppState>>) -> Json<ClientConfig> {
    Json(ClientConfig {
        carto_api_key: state.carto_api_key.clone(),
    })
}

/// Refresh stats cache entries sequentially using a single shared today scan.
async fn refresh_stats_cache_once(db: &Database, cache: &StatsCache, include_year: bool) {
    if db.get_total_count().await.unwrap_or(0) == 0 {
        return;
    }

    let start = Instant::now();

    // Scan today's live rows ONCE and reuse across 30D, 7D, and 1Y
    match db.scan_today_live().await {
        Ok(today_live) => {
            let mut multi_day_ranges = vec![720_i64, 168_i64];
            if include_year {
                multi_day_ranges.push(8760_i64);
            }
            for hours in multi_day_ranges {
                match db
                    .get_stats_bundle_with_today(hours, Some(&today_live))
                    .await
                {
                    Ok(bundle) => cache.put(hours, bundle).await,
                    Err(e) => tracing::warn!("Cache refresh failed for {}h: {}", hours, e),
                }
            }
        }
        Err(e) => {
            tracing::warn!("Failed to scan today's live rows for cache refresh: {}", e);
        }
    }

    // Refresh 24h rolling window
    match db.get_stats_bundle(24).await {
        Ok(bundle) => cache.put(24, bundle).await,
        Err(e) => tracing::warn!("Cache refresh failed for 24h: {}", e),
    }

    tracing::info!(
        "Stats cache refreshed (include_year={}) in {:.2}s",
        include_year,
        start.elapsed().as_secs_f64()
    );
}

/// Keep all `/stats` time ranges perpetually warm on the isolated `stats_pool`.
/// Warms all 4 ranges immediately on startup, then refreshes 30D/7D/24H every 4 minutes
/// (and 1Y every 12 minutes).
pub fn start_cache_refresher(db: Database, cache: Arc<StatsCache>) {
    tokio::spawn(async move {
        // Warm dashboard recent caches + all 4 stats ranges immediately on boot
        let _ = get_cached_recent_credentials(db.clone()).await;
        let _ = get_cached_recent_commands(db.clone()).await;
        refresh_stats_cache_once(&db, &cache, true).await;

        let mut interval = tokio::time::interval(Duration::from_secs(240));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate tick since startup warm just ran
        interval.tick().await;

        let mut tick_count: u64 = 0;
        loop {
            interval.tick().await;
            tick_count += 1;
            let include_year = tick_count.is_multiple_of(3);
            refresh_stats_cache_once(&db, &cache, include_year).await;
        }
    });
}

/// Run daily rollup backfill, retention pruning, and start background aggregation task
pub fn start_background_tasks(db: Arc<Database>, retention_days: u32) {
    // Backfill any missing days first, then prune expired raw rows
    tokio::spawn({
        let db = db.clone();
        async move {
            tracing::info!("Checking for rollup backfill...");
            match db.get_days_needing_rollup().await {
                Ok(days) if days.is_empty() => {
                    tracing::info!("Rollup is up to date, no backfill needed");
                }
                Ok(days) => {
                    tracing::info!("Backfilling {} days of rollup data...", days.len());
                    for day in days {
                        if let Err(e) = db.aggregate_day(day).await {
                            tracing::warn!("Failed to aggregate day {}: {}", day, e);
                        }
                    }
                    tracing::info!("Rollup backfill complete");
                }
                Err(e) => {
                    tracing::warn!("Failed to check rollup status: {}", e);
                }
            }

            if retention_days > 0 {
                match db.prune_old_requests(retention_days).await {
                    Ok(deleted) if deleted > 0 => {
                        tracing::info!(
                            "Pruned {} raw request rows older than {} days",
                            deleted,
                            retention_days
                        );
                    }
                    Ok(_) => {
                        tracing::info!(
                            "No raw request rows older than {} days to prune",
                            retention_days
                        );
                    }
                    Err(e) => {
                        tracing::warn!("Failed to prune old requests: {}", e);
                    }
                }
            }
        }
    });
    
    // Start periodic rollup and pruning check (every hour)
    // aggregate_day and prune_old_requests are cheap no-ops when up to date
    tokio::spawn({
        let db = db.clone();
        async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
            // Skip immediate first tick so startup backfill+prune handles the initial pass
            interval.tick().await;
            loop {
                interval.tick().await;
                
                // Aggregate yesterday (skips if already done)
                let now = chrono::Utc::now();
                let today = chrono::TimeZone::with_ymd_and_hms(
                    &chrono::Utc, now.year(), now.month(), now.day(), 0, 0, 0
                ).unwrap().timestamp_millis();
                let yesterday = today - 86400 * 1000;
                
                if let Err(e) = db.aggregate_day(yesterday).await {
                    tracing::debug!("Hourly rollup check: {}", e);
                }

                if retention_days > 0 {
                    match db.prune_old_requests(retention_days).await {
                        Ok(deleted) if deleted > 0 => {
                            tracing::info!(
                                "Hourly prune removed {} raw request rows older than {} days",
                                deleted,
                                retention_days
                            );
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::warn!("Hourly prune failed: {}", e);
                        }
                    }
                }
                
                tracing::debug!("Hourly rollup check complete");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DatabaseConfig;
    use crate::db::AttackEvent;

    #[tokio::test]
    async fn stats_cache_serves_stale_immediately_and_refreshes_in_background() {
        let path =
            std::env::temp_dir().join(format!("honeypot_cache_{}.db", uuid::Uuid::new_v4()));
        let cfg = DatabaseConfig {
            driver: "sqlite".to_string(),
            url: path.to_string_lossy().into_owned(),
            cache_size_mb: 16,
            retention_days: 30,
        };
        let db = Database::new(&cfg).await.unwrap();
        db.run_migrations().await.unwrap();

        let ev1 = AttackEvent::new("1.1.1.1".into(), "ssh".into(), 22, "SSH".into());
        db.batch_insert_events(&[ev1]).await.unwrap();

        let cache = Arc::new(StatsCache::new());
        let first = cache.get_or_load(720, &db).await;
        assert_eq!(first.stats.total, 1);

        // Insert a second event and artificially age the cache entry past TTL (300s)
        let ev2 = AttackEvent::new("2.2.2.2".into(), "http".into(), 80, "GET /".into());
        db.batch_insert_events(&[ev2]).await.unwrap();
        {
            let mut map = cache.entries.write().await;
            if let Some(entry) = map.get_mut(&720) {
                entry.refreshed_at = Instant::now() - Duration::from_secs(600);
            }
        }

        // SWR must return the stale snapshot immediately (total == 1) and trigger background refresh
        let stale = cache.get_or_load(720, &db).await;
        assert_eq!(stale.stats.total, 1);

        // Wait briefly for the spawned background refresh to complete
        let mut refreshed_total = 1;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let cur = cache.get_or_load(720, &db).await;
            if cur.stats.total == 2 {
                refreshed_total = cur.stats.total;
                break;
            }
        }
        assert_eq!(refreshed_total, 2, "background SWR refresh should update cache to 2");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }
}
