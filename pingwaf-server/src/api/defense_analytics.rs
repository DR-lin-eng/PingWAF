//! Time-bounded protection charts. Delivery counts come from a single
//! access row, never from summing overlapping detections or origin 403s.
use super::{
    common::{
        load_site_read, non_empty, parse_optional_datetime, parse_uuid,
        query_all,
    },
    error::ApiError,
    state::AppState,
};
use crate::auth::AuthUser;
use axum::{
    extract::{Query, State},
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use sea_orm::Value;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// Keep historical sorts and distinct-IP grouping away from the log
// ingester's connection budget during concurrent dashboard refreshes.
static AGGREGATIONS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(2);

pub(super) async fn historical_permit(
) -> Result<tokio::sync::SemaphorePermit<'static>, ApiError> {
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        AGGREGATIONS.acquire(),
    )
    .await
    .map_err(|_| {
        ApiError::TooManyRequests("analytics busy, retry shortly".into())
    })?
    .map_err(|_| ApiError::ServiceUnavailable("analytics unavailable".into()))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/analytics/defense", get(series))
        .route("/analytics/defense/live", get(live))
        .route("/analytics/defense/sources", get(sources))
}

#[derive(Default, Deserialize)]
struct Window {
    site_id: Option<String>,
    from: Option<String>,
    to: Option<String>,
    compare_from: Option<String>,
}

struct Scope {
    site: Option<Uuid>,
    owner: Option<Uuid>,
}

impl Scope {
    async fn resolve(
        state: &AppState,
        user: &AuthUser,
        query: &Window,
    ) -> Result<Self, ApiError> {
        let site = non_empty(&query.site_id)
            .map(|id| parse_uuid(&id, "site id"))
            .transpose()?;
        if let Some(id) = site {
            load_site_read(&state.db, id, user).await?;
        }
        Ok(Self {
            site,
            owner: (!user.is_admin()).then_some(user.id),
        })
    }

    fn filter(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> (&'static str, Vec<Value>) {
        let mut values = vec![from.into(), to.into()];
        let scope = if let Some(id) = self.site {
            values.push(id.into());
            " AND site_id=$3"
        } else if let Some(user) = self.owner {
            values.push(user.into());
            " AND site_id IN (SELECT id FROM sites WHERE user_id=$3)"
        } else {
            ""
        };
        (scope, values)
    }
}

#[derive(Serialize, Default)]
struct Bucket {
    time: i64,
    requests: i64,
    filtered: i64,
    challenged: i64,
    bytes: i64,
    ips: i64,
}

#[derive(Serialize)]
struct Series {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    compare_from: DateTime<Utc>,
    step: i64,
    points: Vec<Bucket>,
    previous: Bucket,
}

type RangeBounds = (DateTime<Utc>, DateTime<Utc>, DateTime<Utc>);

fn validate_range(query: &Window) -> Result<RangeBounds, ApiError> {
    let to = parse_optional_datetime(&query.to, "to")?.unwrap_or_else(Utc::now);
    let from = parse_optional_datetime(&query.from, "from")?
        .unwrap_or(to - Duration::days(1));
    let span = to - from;
    if span < Duration::seconds(1) || span > Duration::days(31) {
        return Err(ApiError::BadRequest(
            "range must cover 1 second to 31 days".into(),
        ));
    }
    let compare = parse_optional_datetime(&query.compare_from, "compare_from")?
        .unwrap_or(from - span);
    if compare > from || from - compare > Duration::days(32) {
        return Err(ApiError::BadRequest("invalid comparison period".into()));
    }
    Ok((from, to, compare))
}

fn step(span: Duration) -> i64 {
    [5, 10, 30, 60, 300, 900, 1800, 3600]
        .into_iter()
        .find(|n| span.num_seconds() <= 1440 * n)
        .unwrap_or(3600)
}

// Only edge-generated mitigation responses count. Access and enforcement
// events may be retained for different durations. This measure stays
// consistent with the denominator, including a standalone CC challenge.
const COUNTS:&str = "COUNT(*) AS requests,
    COUNT(*) FILTER (WHERE upstream_addr IS NULL AND response_headers->>'x-pingwaf-mitigated' IN ('block','challenge')) AS filtered,
    COUNT(*) FILTER (WHERE upstream_addr IS NULL AND response_headers->>'x-pingwaf-mitigated'='challenge') AS challenged,
    coalesce(sum(response_size),0)::bigint AS bytes";

async fn buckets(
    state: &AppState,
    scope: &Scope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    step: i64,
) -> Result<Vec<Bucket>, ApiError> {
    let (scope, values) = scope.filter(from, to);
    let sql=format!("SELECT (extract(epoch FROM date_bin(interval '{step} seconds', timestamp, $1::timestamptz))*1000)::bigint AS ts,
        {COUNTS}, COUNT(DISTINCT client_ip) AS ips FROM access_logs WHERE timestamp >= $1 AND timestamp < $2 {scope} GROUP BY 1 ORDER BY 1");
    query_all(&state.db, &sql, values)
        .await?
        .into_iter()
        .map(|row| {
            Ok(Bucket {
                time: row.try_get("", "ts")?,
                requests: row.try_get("", "requests")?,
                filtered: row.try_get("", "filtered")?,
                challenged: row.try_get("", "challenged")?,
                bytes: row.try_get("", "bytes")?,
                ips: row.try_get("", "ips")?,
            })
        })
        .collect()
}

async fn series(
    State(state): State<AppState>,
    user: AuthUser,
    Query(query): Query<Window>,
) -> Result<Json<Series>, ApiError> {
    let scope = Scope::resolve(&state, &user, &query).await?;
    let (from, to, compare_from) = validate_range(&query)?;
    let _permit = historical_permit().await?;
    let step = step(to - from);
    let points = buckets(&state, &scope, from, to, step).await?;
    let (filter, values) =
        scope.filter(compare_from, compare_from + (to - from));
    let sql = format!(
        "SELECT {COUNTS} FROM access_logs WHERE timestamp >= $1 AND timestamp < $2 {filter}"
    );
    let row = query_all(&state.db, &sql, values)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::Internal("missing comparison".into()))?;
    let previous = Bucket {
        time: compare_from.timestamp_millis(),
        requests: row.try_get("", "requests")?,
        filtered: row.try_get("", "filtered")?,
        challenged: row.try_get("", "challenged")?,
        bytes: row.try_get("", "bytes")?,
        ips: 0,
    };
    Ok(Json(Series {
        from,
        to,
        compare_from,
        step,
        points,
        previous,
    }))
}

#[derive(Serialize)]
struct Event {
    time: DateTime<Utc>,
    ip: String,
    country: Option<String>,
    host: Option<String>,
    kind: String,
    rule: Option<String>,
    action: String,
}
#[derive(Serialize)]
struct Live {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    points: Vec<Bucket>,
    events: Vec<Event>,
}

async fn live(
    State(state): State<AppState>,
    user: AuthUser,
    Query(query): Query<Window>,
) -> Result<Json<Live>, ApiError> {
    let scope = Scope::resolve(&state, &user, &query).await?;
    // Complete five-second buckets, allowing one normal log flush interval
    // to arrive. The UI labels this as logged traffic and shows the timestamp.
    let now = Utc::now();
    let to = DateTime::from_timestamp(now.timestamp().div_euclid(5) * 5 - 5, 0)
        .unwrap_or(now);
    let from = to - Duration::seconds(120);
    let points = buckets(&state, &scope, from, to, 5).await?;
    let (filter, values) = scope.filter(now - Duration::hours(24), now);
    let sql=format!("SELECT timestamp,client_ip,country_code,host,coalesce(event_type,'waf') AS kind,
        coalesce(nullif(rule_name,''),rule_id) AS rule,action FROM security_events
        WHERE timestamp >= $1 AND timestamp < $2 {filter} AND action IN ('block','challenge','js_challenge')
        ORDER BY timestamp DESC, id DESC LIMIT 12");
    let events = query_all(&state.db, &sql, values)
        .await?
        .into_iter()
        .map(|row| {
            Ok::<_, sea_orm::DbErr>(Event {
                time: row.try_get("", "timestamp")?,
                ip: row.try_get("", "client_ip")?,
                country: row.try_get("", "country_code")?,
                host: row.try_get("", "host")?,
                kind: row.try_get("", "kind")?,
                rule: row.try_get("", "rule")?,
                action: row.try_get("", "action")?,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Json(Live {
        from,
        to,
        points,
        events,
    }))
}

#[derive(Serialize)]
struct Source {
    kind: String,
    label: String,
    country: Option<String>,
    count: i64,
}

/// One bounded list per dimension. Seven-day trends use equal 24h buckets
/// ending at the user's chosen end time. Rankings use the chosen range.
async fn sources(
    State(state): State<AppState>,
    user: AuthUser,
    Query(query): Query<Window>,
) -> Result<Json<Vec<Source>>, ApiError> {
    let scope = Scope::resolve(&state, &user, &query).await?;
    let (from, to, _) = validate_range(&query)?;
    let _permit = historical_permit().await?;
    let (filter, values) = scope.filter(from, to);
    let sql=format!("WITH events AS MATERIALIZED (
            SELECT client_ip, country_code, coalesce(event_type,'waf') AS kind
            FROM security_events WHERE timestamp >= $1 AND timestamp < $2 {filter} AND action IN ('block','challenge','js_challenge')
        )
        (SELECT 'ip' AS category,client_ip AS label,max(country_code) AS country,count(*) AS hits
            FROM events GROUP BY client_ip ORDER BY hits DESC,client_ip LIMIT 10)
        UNION ALL
        (SELECT 'country',country_code,country_code,count(*) AS hits FROM events WHERE country_code IS NOT NULL
            GROUP BY country_code ORDER BY hits DESC,country_code LIMIT 60)
        UNION ALL
        (SELECT 'kind',kind,NULL::text,count(*) AS hits FROM events GROUP BY kind ORDER BY hits DESC,kind LIMIT 12)");
    let mut out = Vec::new();
    for row in query_all(&state.db, &sql, values).await? {
        out.push(Source {
            kind: row.try_get("", "category")?,
            label: row.try_get("", "label")?,
            country: row.try_get("", "country")?,
            count: row.try_get("", "hits")?,
        });
    }
    let (filter, values) = scope.filter(to - Duration::days(7), to);
    let sql=format!("SELECT date_bin(interval '24 hours', timestamp, $1::timestamptz) AS bucket, count(*) AS hits
        FROM security_events WHERE timestamp >= $1 AND timestamp < $2 {filter} AND action IN ('block','challenge','js_challenge')
        GROUP BY 1 ORDER BY 1");
    for row in query_all(&state.db, &sql, values).await? {
        let bucket: DateTime<Utc> = row.try_get("", "bucket")?;
        out.push(Source {
            kind: "day".into(),
            label: bucket.to_rfc3339(),
            country: None,
            count: row.try_get("", "hits")?,
        });
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bucket_and_range_limits() {
        for hours in 1..=31 * 24 {
            let span = Duration::hours(hours);
            assert!(span.num_seconds() / step(span) <= 1440);
        }
        let invalid = Window {
            from: Some("2026-01-01T00:00:00Z".into()),
            to: Some("2026-03-01T00:00:00Z".into()),
            ..Default::default()
        };
        assert!(validate_range(&invalid).is_err());
    }
    #[test]
    fn global_read_uses_owner_for_every_query() {
        let scope = Scope {
            site: None,
            owner: Some(Uuid::new_v4()),
        };
        let (filter, values) = scope.filter(Utc::now(), Utc::now());
        assert!(filter.contains("user_id=$3"));
        assert_eq!(values.len(), 3);
    }
}
