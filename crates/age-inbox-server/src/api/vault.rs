use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use std::time::Instant;
use zeroize::Zeroizing;

use age_inbox::config::{VaultConfig, VaultMode, VaultPermissions};
use age_inbox::paths::{is_valid_name, resolve_vault_dir};
use age_inbox::vault::{
    create_client_vault as core_create_client_vault, create_vault as core_create_vault,
    unlock_vault as core_unlock_vault,
};

use super::error::{ApiError, V1Error};
use super::state::{AppState, UnlockedVault};
use super::types::{
    CreateInboxPermissionsReq, CreateInboxReq, CreateInboxRes, CreateInboxV2Req, GenericRes,
    SessionResV2, UnlockReq,
};
use super::util::{load_vault, map_json_rejection, map_path_rejection, run_blocking};

#[derive(Serialize)]
pub struct VaultConfigRes {
    pub permissions: VaultPermissions,
}

#[derive(Serialize)]
pub struct VaultConfigResV2 {
    pub mode: VaultMode,
    pub public_key: String,
    pub permissions: VaultPermissions,
}

fn build_permissions(custom: Option<&CreateInboxPermissionsReq>) -> VaultPermissions {
    let mut permissions = VaultPermissions::default();
    if let Some(custom) = custom {
        if let Some(value) = custom.allow_subfolders {
            permissions.allow_subfolders = value;
        }
        if let Some(value) = custom.allow_upload {
            permissions.allow_upload = value;
        }
        if let Some(value) = custom.allow_download {
            permissions.allow_download = value;
        }
        if let Some(value) = custom.allow_list {
            permissions.allow_list = value;
        }
        if let Some(value) = custom.allow_delete {
            permissions.allow_delete = value;
        }
        if let Some(value) = custom.allow_metadata {
            permissions.allow_metadata = value;
        }
        if let Some(value) = custom.allow_lock_unlock {
            permissions.allow_lock_unlock = value;
        }
    }
    permissions
}

async fn create_server_service(
    state: &AppState,
    name: String,
    password: String,
    permissions: VaultPermissions,
) -> Result<CreateInboxRes, ApiError> {
    if !is_valid_name(&name) {
        return Err(ApiError::invalid_name());
    }
    let password = Zeroizing::new(password);
    let kdf_permit = state.acquire_kdf_slot().await;
    let stripe = state.stripe(&name).lock().await;
    let vaults_dir = state.vaults_dir.clone();
    let name_for_task = name.clone();
    let result = run_blocking(move || {
        let _kdf_permit = kdf_permit;
        core_create_vault(&vaults_dir, &name_for_task, &password, permissions)
            .map_err(ApiError::from)
    })
    .await;
    drop(stripe);
    let created = result?;
    Ok(CreateInboxRes {
        success: true,
        public_key: created.public_key,
    })
}

async fn create_client_service(
    state: &AppState,
    name: String,
    public_key: String,
    permissions: VaultPermissions,
) -> Result<CreateInboxRes, ApiError> {
    if !is_valid_name(&name) {
        return Err(ApiError::invalid_name());
    }
    let recipient: age::x25519::Recipient = public_key
        .parse()
        .map_err(|_| ApiError::invalid_public_key())?;
    let canonical = recipient.to_string();
    let stripe = state.stripe(&name).lock().await;
    let vaults_dir = state.vaults_dir.clone();
    let name_for_task = name.clone();
    let result = run_blocking(move || {
        core_create_client_vault(&vaults_dir, &name_for_task, &canonical, permissions).map_err(
            |error| match error {
                age_inbox::InboxError::InvalidRecipient(_) => ApiError::invalid_public_key(),
                other => ApiError::from(other),
            },
        )
    })
    .await;
    drop(stripe);
    let created = result?;
    Ok(CreateInboxRes {
        success: true,
        public_key: created.public_key,
    })
}

pub async fn create_v1(
    State(state): State<AppState>,
    Json(payload): Json<CreateInboxReq>,
) -> Result<Json<CreateInboxRes>, V1Error> {
    let permissions = build_permissions(payload.permissions.as_ref());
    create_server_service(&state, payload.name, payload.password, permissions)
        .await
        .map(Json)
        .map_err(V1Error)
}

pub async fn create_v2(
    State(state): State<AppState>,
    payload: Result<Json<CreateInboxV2Req>, JsonRejection>,
) -> Response {
    let Json(payload) = match payload {
        Ok(payload) => payload,
        Err(rejection) => return map_json_rejection(rejection).into_response(),
    };
    let CreateInboxV2Req {
        name,
        mode,
        password,
        public_key,
        permissions,
    } = payload;
    let permissions = build_permissions(permissions.as_ref());

    let result = match mode.unwrap_or_default() {
        VaultMode::Server => {
            if public_key.is_some() {
                Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "public_key is not allowed in server mode",
                ))
            } else {
                match password {
                    Some(password) => {
                        create_server_service(&state, name, password, permissions).await
                    }
                    None => Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "password is required in server mode",
                    )),
                }
            }
        }
        VaultMode::Client => {
            if password.is_some() {
                Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "password is not allowed in client mode",
                ))
            } else {
                match public_key {
                    Some(public_key) if !public_key.trim().is_empty() => {
                        create_client_service(&state, name, public_key, permissions).await
                    }
                    Some(_) => Err(ApiError::invalid_public_key()),
                    None => Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "public_key is required in client mode",
                    )),
                }
            }
        }
    };
    match result {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn config_service(state: &AppState, name: &str) -> Result<VaultConfig, ApiError> {
    Ok(load_vault(state, name).await?.config)
}

pub async fn config_v1(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<VaultConfigRes>, V1Error> {
    let config = config_service(&state, &name).await.map_err(V1Error)?;
    Ok(Json(VaultConfigRes {
        permissions: config.permissions,
    }))
}

pub async fn config_v2(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<VaultConfigResV2>, ApiError> {
    let Path(name) = path.map_err(map_path_rejection)?;
    let config = config_service(&state, &name).await?;
    Ok(Json(VaultConfigResV2 {
        mode: config.mode,
        public_key: config.public_key,
        permissions: config.permissions,
    }))
}

async fn unlock_service(state: &AppState, name: &str, password: String) -> Result<(), ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    let kdf_permit = state.acquire_kdf_slot().await;
    let stripe = state.stripe(name).lock().await;
    let vaults_dir = state.vaults_dir.clone();
    let name_for_task = name.to_string();
    let password = Zeroizing::new(password);
    let result = run_blocking(move || {
        let _kdf_permit = kdf_permit;
        let dir = resolve_vault_dir(&vaults_dir, &name_for_task).map_err(ApiError::from)?;
        let config = age_inbox::config::read_vault_config_file(&dir).map_err(ApiError::from)?;
        if config.mode != VaultMode::Server {
            return Err(ApiError::vault_mode_not_allowed());
        }
        if !config.permissions.allow_lock_unlock {
            return Err(ApiError::permission_denied());
        }
        core_unlock_vault(&vaults_dir, &name_for_task, &password).map_err(ApiError::from)
    })
    .await;
    let identity = match result {
        Ok(identity) => identity,
        Err(error) => {
            drop(stripe);
            return Err(error);
        }
    };
    state.unlocked_vaults.write().await.insert(
        name.to_string(),
        UnlockedVault {
            identity,
            expires_at: Instant::now() + state.unlock_duration(),
        },
    );
    drop(stripe);
    Ok(())
}

async fn lock_service(state: &AppState, name: &str) -> Result<(), ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    let stripe = state.stripe(name).lock().await;
    let vaults_dir = state.vaults_dir.clone();
    let name_for_task = name.to_string();
    let result = run_blocking(move || {
        let dir = resolve_vault_dir(&vaults_dir, &name_for_task).map_err(ApiError::from)?;
        let config = age_inbox::config::read_vault_config_file(&dir).map_err(ApiError::from)?;
        if config.mode != VaultMode::Server {
            return Err(ApiError::vault_mode_not_allowed());
        }
        if !config.permissions.allow_lock_unlock {
            return Err(ApiError::permission_denied());
        }
        Ok(())
    })
    .await;
    if let Err(error) = result {
        drop(stripe);
        return Err(error);
    }
    let mut vaults = state.unlocked_vaults.write().await;
    // Expired entries are not an active unlock, even if the background reaper
    // has not removed them yet. Lock must behave the same before and after
    // reaping: 404 vault_not_unlocked.
    let removed = match vaults.remove(name) {
        Some(vault) if Instant::now() < vault.expires_at => true,
        Some(_) => false,
        None => false,
    };
    drop(vaults);
    drop(stripe);
    if removed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "vault_not_unlocked",
            "Vault not unlocked",
        ))
    }
}

pub async fn unlock_v1(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(payload): Json<UnlockReq>,
) -> Result<Json<GenericRes>, V1Error> {
    unlock_service(&state, &name, payload.password)
        .await
        .map_err(V1Error)?;
    Ok(Json(GenericRes {
        message: format!("Vault {name} unlocked for 1 hour"),
    }))
}

pub async fn unlock_v2(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UnlockReq>, JsonRejection>,
) -> Response {
    let Path(name) = match path {
        Ok(path) => path,
        Err(rejection) => return map_path_rejection(rejection).into_response(),
    };
    let Json(payload) = match payload {
        Ok(payload) => payload,
        Err(rejection) => return map_json_rejection(rejection).into_response(),
    };
    match unlock_service(&state, &name, payload.password).await {
        Ok(()) => {
            let seconds = state.unlock_duration().as_secs();
            let message = if seconds == 3600 {
                format!("Vault {name} unlocked for 1 hour")
            } else {
                format!("Vault {name} unlocked for {seconds} seconds")
            };
            (
                StatusCode::OK,
                Json(SessionResV2 {
                    message,
                    expires_in_seconds: seconds,
                }),
            )
                .into_response()
        }
        Err(error) => error.into_response(),
    }
}

pub async fn lock_v1(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<GenericRes>, V1Error> {
    lock_service(&state, &name).await.map_err(V1Error)?;
    Ok(Json(GenericRes {
        message: format!("Vault {name} locked"),
    }))
}

pub async fn lock_v2(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<GenericRes>, ApiError> {
    let Path(name) = path.map_err(map_path_rejection)?;
    lock_service(&state, &name).await?;
    Ok(Json(GenericRes {
        message: format!("Vault {name} locked"),
    }))
}
