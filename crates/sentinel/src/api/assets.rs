//! Asset inventory CRUD over `enrich::asset::AssetService` (PLAN.md §6.5).

use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::Path;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use serde::Deserialize;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::enrich::asset::{
    Asset, AssetError, AssetService, AssetType, Criticality, Network, NewAsset,
};
use crate::server::AppState;

use super::ApiError;
use super::alerts::{MAX_ASSET_GROUP_BYTES, body_error};

/// One network assigned to an asset.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetNetworkView {
    /// Row id.
    pub id: String,
    /// Canonical CIDR, e.g. `10.1.0.0/16`.
    pub cidr: String,
    /// Operator note.
    pub note: Option<String>,
}

/// One asset with its networks.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetView {
    /// Row id.
    pub id: String,
    /// Unique name; this is what an alert's `src_asset`/`dst_asset` carries.
    pub name: String,
    /// `host`, `network`, `service`, `application` or `other`.
    pub asset_type: String,
    /// Group used for `asset_group`.
    pub group: Option<String>,
    /// Responsible person or team.
    pub owner: Option<String>,
    /// `low`, `medium`, `high` or `critical`.
    pub criticality: String,
    /// Free-form tags.
    pub tags: Vec<String>,
    /// Operator description.
    pub description: Option<String>,
    /// Assigned networks.
    pub networks: Vec<AssetNetworkView>,
}

/// `GET /api/v1/assets` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetListResponse {
    /// Assets ordered by name.
    pub items: Vec<AssetView>,
}

/// `POST /api/v1/assets` and the body of `PUT`/`PATCH /api/v1/assets/{id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AssetRequest {
    /// Unique name.
    #[schema(example = "db-1")]
    pub name: String,
    /// `host`, `network`, `service`, `application` or `other`.
    #[schema(example = "host")]
    pub asset_type: String,
    /// Group used for `asset_group`.
    pub group: Option<String>,
    /// Responsible person or team.
    pub owner: Option<String>,
    /// `low`, `medium`, `high` or `critical`; defaults to `medium`.
    pub criticality: Option<String>,
    /// Free-form tags.
    pub tags: Option<Vec<String>>,
    /// Operator description.
    pub description: Option<String>,
}

/// `POST /api/v1/assets/{id}/networks` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AssetNetworkRequest {
    /// CIDR, stored in canonical form.
    #[schema(example = "10.1.0.0/16")]
    pub cidr: String,
    /// Optional note.
    pub note: Option<String>,
}

impl AssetRequest {
    fn into_new_asset(self) -> Result<NewAsset, ApiError> {
        let asset_type = self
            .asset_type
            .parse::<AssetType>()
            .map_err(|err| ApiError::invalid_argument("asset_type", err))?;
        let criticality = match &self.criticality {
            Some(raw) => raw
                .parse::<Criticality>()
                .map_err(|err| ApiError::invalid_argument("criticality", err))?,
            None => Criticality::Medium,
        };
        let name = self.name.trim();
        if name.is_empty() {
            return Err(ApiError::invalid_argument("name", "name must not be empty"));
        }
        let group = match self.group {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    if trimmed.len() > MAX_ASSET_GROUP_BYTES {
                        return Err(ApiError::invalid_argument(
                            "group",
                            format!("group must be at most {MAX_ASSET_GROUP_BYTES} bytes"),
                        ));
                    }
                    Some(trimmed.to_owned())
                }
            }
            None => None,
        };
        Ok(NewAsset {
            name: name.to_owned(),
            asset_type,
            group,
            owner: self.owner,
            criticality,
            tags: self.tags.unwrap_or_default(),
            description: self.description,
        })
    }
}

fn asset_view(asset: Asset) -> AssetView {
    AssetView {
        id: asset.id,
        name: asset.name,
        asset_type: asset.asset_type.as_str().to_owned(),
        group: asset.group,
        owner: asset.owner,
        criticality: asset.criticality.as_str().to_owned(),
        tags: asset.tags,
        description: asset.description,
        networks: asset.networks.into_iter().map(network_view).collect(),
    }
}

fn network_view(network: Network) -> AssetNetworkView {
    AssetNetworkView {
        id: network.id,
        cidr: network.cidr,
        note: network.note,
    }
}

fn map_error(err: AssetError) -> ApiError {
    match err {
        AssetError::Conflict(message) => ApiError::conflict(message),
        AssetError::NotFound(message) => ApiError::not_found(message),
        AssetError::Invalid(message) => ApiError::invalid_argument("body", message),
        AssetError::Database(err) => ApiError::internal("asset store failed", &err),
    }
}

async fn service(state: &AppState) -> Result<Arc<AssetService>, ApiError> {
    AssetService::load(state.auth.pool().clone())
        .await
        .map_err(map_error)
}

/// Every asset with its networks.
#[utoipa::path(
    get,
    path = "/api/v1/assets",
    tag = "assets",
    responses(
        (status = 200, description = "Assets ordered by name", body = AssetListResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_assets(
    State(state): State<AppState>,
) -> Result<Json<AssetListResponse>, ApiError> {
    let assets = service(&state)
        .await?
        .list_assets()
        .await
        .map_err(map_error)?;
    Ok(Json(AssetListResponse {
        items: assets.into_iter().map(asset_view).collect(),
    }))
}

/// One asset by id or name.
#[utoipa::path(
    get,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id or name")),
    responses(
        (status = 200, description = "The asset", body = AssetView),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AssetView>, ApiError> {
    let asset = service(&state)
        .await?
        .get_asset(&id)
        .await
        .map_err(map_error)?
        .ok_or_else(|| ApiError::not_found(format!("asset {id} was not found")))?;
    Ok(Json(asset_view(asset)))
}

/// Create one asset (admin).
#[utoipa::path(
    post,
    path = "/api/v1/assets",
    tag = "assets",
    request_body = AssetRequest,
    responses(
        (status = 201, description = "Created", body = AssetView),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 409, description = "Name or network collides", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_asset(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AssetView>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let new = body.into_new_asset()?;
    let asset = service(&state)
        .await?
        .create_asset(&new)
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.create",
        "asset",
        Some(&asset.id),
    )
    .await;
    Ok((StatusCode::CREATED, Json(asset_view(asset))))
}

/// Replace one asset (admin). `PUT` and `PATCH` behave the same: the body is
/// the full asset, omitted optional fields are cleared.
#[utoipa::path(
    put,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    request_body = AssetRequest,
    responses(
        (status = 200, description = "Updated", body = AssetView),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 409, description = "Name collides", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetRequest>, JsonRejection>,
) -> Result<Json<AssetView>, ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let new = body.into_new_asset()?;
    let asset = service(&state)
        .await?
        .update_asset(&id, &new)
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.update",
        "asset",
        Some(&asset.id),
    )
    .await;
    Ok(Json(asset_view(asset)))
}

/// `PATCH` alias for [`update_asset`]. Separate handler so the OpenAPI
/// document declares both PUT and PATCH with unique operation ids.
#[utoipa::path(
    patch,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    request_body = AssetRequest,
    responses(
        (status = 200, description = "Updated", body = AssetView),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 409, description = "Name collides", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_asset_patch(
    State(state): State<AppState>,
    id: Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetRequest>, JsonRejection>,
) -> Result<Json<AssetView>, ApiError> {
    update_asset(
        State(state),
        id,
        Extension(principal),
        Extension(ip),
        payload,
    )
    .await
}

/// Delete one asset and its networks (admin).
#[utoipa::path(
    delete,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn delete_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<StatusCode, ApiError> {
    service(&state)
        .await?
        .delete_asset(&id)
        .await
        .map_err(map_error)?;
    super::audit(&state, &principal, &ip, "asset.delete", "asset", Some(&id)).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Assign a network to an asset (admin).
#[utoipa::path(
    post,
    path = "/api/v1/assets/{id}/networks",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    request_body = AssetNetworkRequest,
    responses(
        (status = 201, description = "Network added", body = AssetNetworkView),
        (status = 400, description = "Invalid CIDR", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 409, description = "Network already assigned", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn add_network(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetNetworkRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AssetNetworkView>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    if body.cidr.trim().is_empty() {
        return Err(ApiError::invalid_argument("cidr", "cidr must not be empty"));
    }
    let network = service(&state)
        .await?
        .add_network(&id, body.cidr.trim(), body.note.as_deref())
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.network.add",
        "asset",
        Some(&id),
    )
    .await;
    Ok((StatusCode::CREATED, Json(network_view(network))))
}

/// Remove a network from an asset (admin).
#[utoipa::path(
    delete,
    path = "/api/v1/assets/{id}/networks/{network_id}",
    tag = "assets",
    params(
        ("id" = String, Path, description = "Asset id"),
        ("network_id" = String, Path, description = "Network row id")
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset or network on it", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn remove_network(
    State(state): State<AppState>,
    Path((id, network_id)): Path<(String, String)>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<StatusCode, ApiError> {
    let service = service(&state).await?;
    let asset = service
        .get_asset(&id)
        .await
        .map_err(map_error)?
        .ok_or_else(|| ApiError::not_found(format!("asset {id} was not found")))?;
    if !asset
        .networks
        .iter()
        .any(|network| network.id == network_id)
    {
        return Err(ApiError::not_found(format!(
            "asset {id} has no network {network_id}"
        )));
    }
    service
        .remove_network(&network_id)
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.network.remove",
        "asset",
        Some(&id),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
