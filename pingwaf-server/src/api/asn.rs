//! Administrator-only ASN and country database management.
use crate::api::{error::ApiError, state::AppState};
use crate::asn::{AsnDatabaseStatus, Kind, KINDS, MAX_MMDB_BYTES};
use crate::assets::Release;
use crate::auth::AuthUser;
use crate::models::instance_setting;
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use sea_orm::{sea_query::OnConflict, EntityTrait, Set};

static UPDATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn routes() -> Router<AppState> {
    let body_limit = DefaultBodyLimit::max(MAX_MMDB_BYTES as usize + 65536);
    Router::new()
        .route(
            "/asn/database",
            get(show)
                .post(upload)
                .delete(remove)
                .put(configure)
                .layer(Extension(Kind::Asn)),
        )
        .route("/asn/database/sync", post(sync).layer(Extension(Kind::Asn)))
        .route(
            "/country/database",
            get(show)
                .post(upload)
                .delete(remove)
                .put(configure)
                .layer(Extension(Kind::Country)),
        )
        .route(
            "/country/database/sync",
            post(sync).layer(Extension(Kind::Country)),
        )
        .layer(body_limit)
}

async fn blocking<T: Send + 'static>(
    op: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(op)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))
}

async fn enabled(state: &AppState, kind: Kind) -> Result<bool, ApiError> {
    let row = instance_setting::Entity::find_by_id(kind.key())
        .one(&state.db)
        .await?;
    Ok(row.is_none_or(|r| r.value == "true") && !kind.pinned())
}

async fn store(
    state: &AppState,
    kind: Kind,
    active: bool,
) -> Result<(), ApiError> {
    instance_setting::Entity::insert(instance_setting::ActiveModel {
        key: Set(kind.key().into()),
        value: Set(active.to_string()),
        updated_at: Set(chrono::Utc::now()),
    })
    .on_conflict(
        OnConflict::column(instance_setting::Column::Key)
            .update_columns([
                instance_setting::Column::Value,
                instance_setting::Column::UpdatedAt,
            ])
            .to_owned(),
    )
    .exec(&state.db)
    .await?;
    Ok(())
}

async fn view(
    state: &AppState,
    kind: Kind,
) -> Result<Json<AsnDatabaseStatus>, ApiError> {
    let mut info = blocking(move || kind.status()).await?;
    info.auto_update = enabled(state, kind).await?;
    (info.edges_synced, info.edges_online) = state
        .agents
        .coverage(kind.name(), info.sha256.as_deref(), None)
        .await;
    Ok(Json(info))
}

async fn show(
    State(state): State<AppState>,
    current: AuthUser,
    Extension(kind): Extension<Kind>,
) -> Result<Json<AsnDatabaseStatus>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    view(&state, kind).await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    auto_update: bool,
}

async fn configure(
    State(state): State<AppState>,
    current: AuthUser,
    Extension(kind): Extension<Kind>,
    Json(config): Json<Config>,
) -> Result<Json<AsnDatabaseStatus>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let _lock = UPDATE.lock().await;
    if config.auto_update && kind.pinned() {
        return Err(ApiError::Conflict(
            "remove the manual database before enabling automatic updates"
                .into(),
        ));
    }
    store(&state, kind, config.auto_update).await?;
    tracing::info!(actor=%current.id, kind=kind.name(), auto_update=config.auto_update, "database update policy changed");
    if config.auto_update {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = refresh(&state, kind, false).await;
        });
    }
    view(&state, kind).await
}

async fn upload(
    State(state): State<AppState>,
    current: AuthUser,
    Extension(kind): Extension<Kind>,
    mut data: Multipart,
) -> Result<Json<AsnDatabaseStatus>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    if kind.operator().is_some() {
        return Err(ApiError::Conflict(
            "environment-managed database is read-only".into(),
        ));
    }
    let _guard = UPLOADS.try_acquire().map_err(|_| {
        ApiError::TooManyRequests("another upload is running".into())
    })?;
    let mut bytes = Vec::new();
    while let Some(mut field) = data
        .next_field()
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?
    {
        if field.name() != Some("file") {
            continue;
        }
        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|e| ApiError::BadRequest(e.to_string()))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_MMDB_BYTES as usize
            {
                return Err(ApiError::BadRequest("MMDB exceeds 64 MiB".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        break;
    }
    if bytes.is_empty() {
        return Err(ApiError::BadRequest(
            "multipart field 'file' is required".into(),
        ));
    }
    let _lock = UPDATE.lock().await;
    blocking(move || kind.install(bytes, false))
        .await?
        .map_err(|error| {
            if error.starts_with("cannot ") {
                ApiError::Internal(error)
            } else {
                ApiError::BadRequest(error)
            }
        })?;
    store(&state, kind, false).await?;
    tracing::info!(actor=%current.id, kind=kind.name(), "uploaded MMDB activated");
    view(&state, kind).await
}
static UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn remove(
    State(state): State<AppState>,
    current: AuthUser,
    Extension(kind): Extension<Kind>,
) -> Result<Json<AsnDatabaseStatus>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    let _lock = UPDATE.lock().await;
    if kind.operator().is_some() {
        return Err(ApiError::Conflict(
            "environment-managed database is read-only".into(),
        ));
    }
    store(&state, kind, false).await?;
    blocking(move || kind.remove())
        .await?
        .map_err(ApiError::Internal)?;
    tracing::info!(actor=%current.id, kind=kind.name(), "MMDB removed");
    view(&state, kind).await
}

async fn sync(
    State(state): State<AppState>,
    current: AuthUser,
    Extension(kind): Extension<Kind>,
) -> Result<Json<AsnDatabaseStatus>, ApiError> {
    current.require_admin().map_err(ApiError::from)?;
    refresh(&state, kind, true).await?;
    tracing::info!(actor=%current.id, kind=kind.name(), "MMDB refreshed");
    view(&state, kind).await
}

async fn refresh(
    state: &AppState,
    kind: Kind,
    manual: bool,
) -> Result<(), ApiError> {
    if !manual && !enabled(state, kind).await? {
        return Ok(());
    }
    if kind.pinned() {
        return Err(ApiError::Conflict(
            "manual database is read-only to the updater".into(),
        ));
    }
    let release = match kind {
        Kind::Asn => Release::Asn,
        Kind::Country => Release::Country,
    };
    let previous = kind.asset().map(|a| a.sha256);
    // No network await under the installation lock. Re-check policy and
    // digest after the fetch so a racing upload/delete/config change wins.
    let download = release.download(previous.as_deref()).await;
    let _lock = UPDATE.lock().await;
    if kind.pinned()
        || (!manual && !enabled(state, kind).await?)
        || kind.asset().map(|a| a.sha256) != previous
    {
        return Err(ApiError::Conflict(
            "database policy or contents changed during download".into(),
        ));
    }
    let result = match download {
        Ok(Some((version, bytes))) => {
            let result = blocking(move || kind.install(bytes, true)).await?;
            if result.is_ok() {
                tracing::info!(
                    kind = kind.name(),
                    version,
                    "GeoLite database updated"
                );
            }
            result
        },
        Ok(None) => Ok(()),
        Err(e) => Err(e.to_string()),
    };
    kind.checked(result.clone().err());
    result.map_err(ApiError::BadGateway)
}

pub(crate) fn start_updates(state: AppState) {
    tokio::spawn(async move {
        loop {
            let mut retry = false;
            for kind in KINDS {
                if let Err(error) = refresh(&state, kind, false).await {
                    tracing::warn!(
                        kind = kind.name(),
                        ?error,
                        "GeoLite update failed; retaining current data"
                    );
                    retry = true;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(if retry {
                3600
            } else {
                86400
            }))
            .await;
        }
    });
}
