use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use easytier::remote_update::ReleaseVersion;

use crate::core_update::{self, StartError, UpdateMode, UpdateProgress};

use super::{
    AppState, AppStateInner, Error, HttpHandleError, authed_user_id, other_error,
    users::AuthSession,
};

#[derive(Debug, serde::Serialize)]
struct LatestReleaseJsonResp {
    version: String,
    page_url: String,
}

#[derive(Debug, serde::Deserialize)]
struct StartUpdateJsonReq {
    version: String,
    mode: UpdateMode,
}

#[derive(Debug, serde::Serialize)]
struct UpdateProgressJsonResp {
    /// Unset if this server has not updated the device since it started.
    update: Option<UpdateProgress>,
}

pub(super) fn router() -> Router<AppStateInner> {
    Router::new()
        .route("/api/v1/releases/latest", get(handle_latest_release))
        .route(
            "/api/v1/machines/{machine-id}/update",
            get(handle_get_progress).post(handle_start),
        )
}

fn convert_start_error(error: StartError) -> HttpHandleError {
    let (status, code) = match error {
        StartError::NotConnected => (StatusCode::NOT_FOUND, "device_not_connected"),
        StartError::InProgress => (StatusCode::CONFLICT, "update_in_progress"),
        StartError::Refused(_) => (StatusCode::BAD_REQUEST, "update_refused"),
    };
    let error = Error {
        code: Some(code.to_owned()),
        ..other_error(error)
    };
    (status, Json(error))
}

async fn handle_latest_release(
    State(client_mgr): AppState,
) -> Result<Json<LatestReleaseJsonResp>, HttpHandleError> {
    let release = client_mgr
        .core_updates()
        .releases()
        .latest()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, other_error(error).into()))?;
    Ok(Json(LatestReleaseJsonResp {
        version: release.version.to_string(),
        page_url: release.page_url.clone(),
    }))
}

async fn handle_get_progress(
    auth_session: AuthSession,
    State(client_mgr): AppState,
    Path(machine_id): Path<uuid::Uuid>,
) -> Result<Json<UpdateProgressJsonResp>, HttpHandleError> {
    let user_id = authed_user_id(&auth_session).await?;
    let update = client_mgr.core_updates().progress(user_id, machine_id);
    Ok(Json(UpdateProgressJsonResp { update }))
}

async fn handle_start(
    auth_session: AuthSession,
    State(client_mgr): AppState,
    Path(machine_id): Path<uuid::Uuid>,
    Json(request): Json<StartUpdateJsonReq>,
) -> Result<Json<UpdateProgressJsonResp>, HttpHandleError> {
    let user_id = authed_user_id(&auth_session).await?;
    let version: ReleaseVersion = request
        .version
        .parse()
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(other_error(error))))?;
    let update = core_update::start(&client_mgr, user_id, machine_id, version, request.mode)
        .await
        .map_err(convert_start_error)?;
    Ok(Json(UpdateProgressJsonResp {
        update: Some(update),
    }))
}
