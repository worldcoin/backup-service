use std::sync::Arc;

use crate::auth::{AuthHandler, AuthenticationResult};
use crate::backup_storage::BackupStorage;
use crate::challenge_manager::ChallengeContext;
use crate::error::ErrorResponse;
use crate::factor_lookup::FactorLookup;
use crate::redis_cache::RedisCacheManager;
use axum::http::StatusCode;
use axum::{Extension, Json};
use tracing::Instrument;
use types::{DeleteBackupRequest, FactorScope};

/// Request to delete the entire backup and all related metadata.
pub async fn handler(
    Extension(backup_storage): Extension<Arc<BackupStorage>>,
    Extension(factor_lookup): Extension<Arc<FactorLookup>>,
    Extension(auth_handler): Extension<AuthHandler>,
    Extension(redis_cache_manager): Extension<Arc<RedisCacheManager>>,
    request: Json<DeleteBackupRequest>,
) -> Result<StatusCode, ErrorResponse> {
    // Step 1: Auth. Verify the solved challenge
    let AuthenticationResult { backup_id, .. } = auth_handler
        .verify(
            &request.authorization,
            FactorScope::Sync,
            ChallengeContext::DeleteBackup {},
            request.challenge_token.clone(),
        )
        .await?;

    let span = tracing::info_span!("delete_backup", backup_id = %backup_id);

    async move {
        // Step 2: Delete the backup and the metadata
        let mut backup_lock = redis_cache_manager.lock_backup(&backup_id).await?;
        backup_storage.delete_backup(&backup_id).await?;
        if let Err(error) = backup_lock.release().await {
            tracing::warn!(message = "Failed to release backup lock", ?error);
        }

        // Step 3: Delete all factors from `FactorLookup`
        factor_lookup
            .delete_all_by_backup_id(backup_id.clone())
            .await?;

        Ok(StatusCode::NO_CONTENT)
    }
    .instrument(span)
    .await
}
