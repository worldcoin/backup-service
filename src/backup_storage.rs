use crate::backup_metadata::{BackupMetadata, Factor, FactorKind};
use crate::environment::Environment;
use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{Delete, ObjectIdentifier};
use aws_sdk_s3::Client as S3Client;
use bytes::Bytes;
use std::sync::Arc;
use std::time::Duration;
use types::BackupEncryptionKey;
use uuid::Uuid;

/// Cleanup runs after the request's own write has committed, so a slow S3 must not turn that
/// success into a request timeout.
const ARCHIVE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Stores and retrieves backups and metadata from S3. Does not handle access checks.
///
/// Factor-count limits (`MAX_MAIN_FACTORS_PER_BACKUP`, `MAX_SYNC_FACTORS_PER_BACKUP`) are enforced
/// in [`BackupStorage::add_factor`] and [`BackupStorage::add_sync_factor`].
#[derive(Clone, Debug)]
pub struct BackupStorage {
    environment: Environment,
    s3_client: Arc<S3Client>,
}

/// Outcome of writing a new factor into S3 backup metadata.
///
/// Used by callers that insert a `FactorLookup` row *before* updating metadata, so they can decide
/// whether rolling that lookup entry back is safe without matching on specific error variants.
#[derive(Debug)]
pub enum FactorMetadataWrite<T> {
    /// Metadata was successfully updated to include the new factor.
    Inserted(T),
    /// Failure before any metadata write (or a rejected write). Safe to roll back `FactorLookup`.
    NotInserted(BackupManagerError),
    /// Do **not** roll back `FactorLookup`: the metadata write may have committed (and could not be
    /// confirmed absent), or the factor is already present (`FactorAlreadyExists`).
    Unknown(BackupManagerError),
}

impl<T> FactorMetadataWrite<T> {
    /// Converts to a plain `Result`, discarding whether a failed write was ambiguous.
    ///
    /// # Errors
    /// Returns the underlying [`BackupManagerError`] for `NotInserted` and `Unknown`.
    #[expect(clippy::result_large_err)] // `BackupManagerError` wraps large AWS `SdkError` variants
    pub fn into_result(self) -> Result<T, BackupManagerError> {
        match self {
            Self::Inserted(value) => Ok(value),
            Self::NotInserted(err) | Self::Unknown(err) => Err(err),
        }
    }

    /// Whether a preceding `FactorLookup` insert should be rolled back for this outcome.
    pub const fn should_rollback_lookup(&self) -> bool {
        matches!(self, Self::NotInserted(_))
    }
}

type ETag = Option<String>;

/// Maximum number of `Main` factors that can be registered for one backup account.
pub const MAX_MAIN_FACTORS_PER_BACKUP: usize = 10;

/// Maximum number of `Sync` factors that can be registered for one backup account.
///
/// This limit is also consistent with client-side enforcement for Sync Factors and is
/// below Turnkey's hard limit of 100.
pub const MAX_SYNC_FACTORS_PER_BACKUP: usize = 25;

/// Which factor list in [`BackupMetadata`] an add/reconcile operation targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FactorListScope {
    Main,
    Sync,
}

impl BackupStorage {
    #[must_use]
    pub fn new(environment: Environment, s3_client: Arc<S3Client>) -> Self {
        Self {
            environment,
            s3_client,
        }
    }

    /// Creates a backup and metadata in S3.
    ///
    /// # Errors
    /// * If the backup or metadata cannot be serialized to JSON, `BackupManagerError::SerdeJsonError` is returned.
    /// * If the backup or metadata cannot be uploaded to S3 (e.g. due to internal error or because
    ///   this backup ID is already used), `BackupManagerError::PutObjectError` is returned.
    ///   Note that if the backup already exists, this function will throw an error.
    pub async fn create(
        &self,
        backup: Bytes,
        backup_metadata: &BackupMetadata,
    ) -> Result<(), BackupManagerError> {
        let mut backup_metadata = backup_metadata.clone();
        backup_metadata.archive_id = Some(self.upload_archive(&backup_metadata.id, backup).await?);

        // Save metadata to S3
        self.put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(&backup_metadata.id))
            .body(ByteStream::from(serde_json::to_vec(&backup_metadata)?))
            .if_none_match("*")
            .send()
            .await
            .inspect_err(|error| {
                metrics::counter!(
                    "backup_archive_publication_failures_total", "operation" => "create"
                )
                .increment(1);
                tracing::warn!(
                    message = "Archive publication unconfirmed; retaining uploaded copy",
                    archive_id = ?backup_metadata.archive_id,
                    error = ?error,
                );
            })?;

        Ok(())
    }

    /// Retrieves a backup and metadata from S3 by backup ID, which is linked to credential using
    /// separate `FactorLookup` service.
    ///
    /// If the backup or metadata does not exist, None is returned.
    ///
    /// # Errors
    /// * `BackupManagerError::BackupChangedDuringRead` - if a sync or deletion removed the archive
    ///   between reading the metadata and the archive.
    /// * If the metadata cannot be deserialized from JSON, `BackupManagerError::SerdeJsonError` is returned.
    /// * If the backup or metadata cannot be downloaded from S3, `BackupManagerError::GetObjectError` is returned.
    /// * If the backup or metadata cannot be converted to bytes, `BackupManagerError::ByteStreamError` is returned.
    pub async fn get_by_backup_id(
        &self,
        backup_id: &str,
    ) -> Result<Option<FoundBackup>, BackupManagerError> {
        let Some((metadata, _)) = self.get_metadata_by_backup_id(backup_id).await? else {
            return Ok(None);
        };
        let backup = self.get_backup_by_metadata(&metadata).await?;
        Ok(backup.map(|backup| FoundBackup { backup, metadata }))
    }

    /// Retrieves metadata from S3 by backup ID, which is linked to credential using
    /// separate `FactorLookup` service.
    ///
    /// If the metadata does not exist, None is returned.
    ///
    /// # Errors
    /// * If the metadata cannot be deserialized from JSON, `BackupManagerError::SerdeJsonError` is returned.
    /// * If the metadata cannot be downloaded from S3, `BackupManagerError::GetObjectError` is returned.
    /// * If the metadata cannot be converted to bytes, `BackupManagerError::ByteStreamError` is returned.
    pub async fn get_metadata_by_backup_id(
        &self,
        backup_id: &str,
    ) -> Result<Option<(BackupMetadata, ETag)>, BackupManagerError> {
        let result = self
            .s3_client
            .get_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .send()
            .await;

        match result {
            Ok(result) => {
                let metadata = result.body.collect().await?.into_bytes().to_vec();
                let metadata: BackupMetadata = serde_json::from_slice(&metadata)?;
                Ok(Some((metadata, result.e_tag)))
            }
            Err(SdkError::ServiceError(err)) if err.err().is_no_such_key() => Ok(None),
            Err(err) => Err(BackupManagerError::GetObjectError(err)),
        }
    }

    /// Retrieves the exact archive selected by a previously read metadata snapshot.
    ///
    /// Returns None if the archive is missing while the current metadata still points at it.
    ///
    /// # Errors
    /// * `BackupManagerError::BackupChangedDuringRead` - if a sync or deletion removed the archive
    ///   after `metadata` was read. Reading again finds the current state.
    /// * If the metadata cannot be deserialized from JSON, `BackupManagerError::SerdeJsonError` is returned.
    /// * If the backup cannot be downloaded from S3, `BackupManagerError::GetObjectError` is returned.
    /// * If the backup cannot be converted to bytes, `BackupManagerError::ByteStreamError` is returned.
    pub async fn get_backup_by_metadata(
        &self,
        metadata: &BackupMetadata,
    ) -> Result<Option<Vec<u8>>, BackupManagerError> {
        let backup = self
            .s3_client
            .get_object()
            .bucket(self.environment.s3_bucket())
            .key(get_backup_key(&metadata.id, metadata.archive_id.as_deref()))
            .send()
            .await;

        match backup {
            Ok(backup) => {
                let backup = backup.body.collect().await?.into_bytes().to_vec();
                Ok(Some(backup))
            }
            Err(SdkError::ServiceError(err)) if err.err().is_no_such_key() => {
                // Reads take no lock, so a sync or deletion may have just removed this archive.
                let Some((current, _)) = self.get_metadata_by_backup_id(&metadata.id).await? else {
                    return Err(BackupManagerError::BackupChangedDuringRead);
                };
                if current.archive_id == metadata.archive_id {
                    return Ok(None);
                }
                Err(BackupManagerError::BackupChangedDuringRead)
            }
            Err(err) => Err(BackupManagerError::GetObjectError(err)),
        }
    }

    /// Uploads a new archive and conditionally publishes it with its manifest hash, then deletes
    /// every other archive of the backup. The caller holds the backup lock.
    ///
    /// # Errors
    /// * `BackupManagerError::BackupNotFound` - if the backup was deleted while updating.
    /// * `BackupManagerError::ManifestHashMismatch` - if another writer committed first.
    /// * `BackupManagerError::ETagNotFound` - if S3 returned an object with no `ETag`.
    /// * `BackupManagerError::GetObjectError` / `PutObjectError` - if S3 fails.
    /// * `BackupManagerError::ByteStreamError` - if the backup cannot be converted to bytes.
    pub async fn update_backup(
        &self,
        backup_id: &str,
        backup: Bytes,
        current_manifest_hash: String,
        new_manifest_hash: String,
    ) -> Result<(), BackupManagerError> {
        let Some((mut metadata, e_tag)) = self.get_metadata_by_backup_id(backup_id).await? else {
            return Err(BackupManagerError::BackupNotFound);
        };

        let Some(e_tag) = e_tag else {
            return Err(BackupManagerError::ETagNotFound);
        };

        if metadata.manifest_hash != current_manifest_hash {
            return Err(BackupManagerError::ManifestHashMismatch);
        }

        let archive_id = self.upload_archive(backup_id, backup).await?;
        let archive_key = get_backup_key(backup_id, Some(&archive_id));
        metadata.archive_id = Some(archive_id);
        metadata.manifest_hash = new_manifest_hash;

        let result = self
            .put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .if_match(e_tag)
            .body(ByteStream::from(serde_json::to_vec(&metadata)?))
            .send()
            .await;

        match result {
            Ok(_) => {
                self.clean_up_archives(backup_id, Some(&archive_key), "sync")
                    .await;
                Ok(())
            }
            Err(SdkError::ServiceError(err)) if err.raw().status().as_u16() == 404 => {
                tracing::warn!(message = "Backup deleted while syncing", backup_id);
                Err(BackupManagerError::BackupNotFound)
            }
            Err(SdkError::ServiceError(err))
                if err.raw().status().as_u16() == 412 || err.raw().status().as_u16() == 409 =>
            {
                Err(BackupManagerError::ManifestHashMismatch)
            }
            Err(err) => Err(err.into()),
        }
        .inspect_err(|_| {
            metrics::counter!("backup_archive_publication_failures_total", "operation" => "sync")
                .increment(1);
        })
    }

    async fn upload_archive(
        &self,
        backup_id: &str,
        backup: Bytes,
    ) -> Result<String, BackupManagerError> {
        let archive_id = format!("archive_{}", Uuid::now_v7().simple());
        let size = backup.len() as u64;
        self.put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_backup_key(backup_id, Some(&archive_id)))
            .if_none_match("*")
            .body(ByteStream::from(backup))
            .send()
            .await?;
        metrics::counter!("backup_archive_uploads_total").increment(1);
        metrics::counter!("backup_archive_upload_bytes_total").increment(size);
        Ok(archive_id)
    }

    /// Adds a `Main` factor to the backup metadata in S3.
    /// Optionally adds a new backup encryption key.
    ///
    /// Returns a [`FactorMetadataWrite`] so callers that write `FactorLookup` first can roll back only
    /// when the metadata write definitely did not land.
    ///
    /// # Errors (via `NotInserted` / `Unknown`)
    /// - `BackupManagerError::BackupNotFound` - if the backup does not exist.
    /// - `BackupManagerError::FactorAlreadyExists` - if the factor already exists. Same-scope
    ///   duplicates are `Unknown` (keep/heal lookup); opposite-scope duplicates are `NotInserted`
    ///   so a just-inserted lookup for this scope is rolled back.
    pub async fn add_factor(
        &self,
        backup_id: &str,
        factor: Factor,
        new_encryption_key: Option<BackupEncryptionKey>,
    ) -> FactorMetadataWrite<BackupMetadata> {
        // Get the current metadata
        let (mut metadata, e_tag) = match self.get_metadata_by_backup_id(backup_id).await {
            Ok(Some(value)) => value,
            Ok(None) => {
                return FactorMetadataWrite::NotInserted(BackupManagerError::BackupNotFound);
            }
            Err(err) => return FactorMetadataWrite::NotInserted(err),
        };

        let Some(e_tag) = e_tag else {
            return FactorMetadataWrite::NotInserted(BackupManagerError::ETagNotFound);
        };

        // Reject duplicates by full `FactorKind` (includes credential identifier, e.g. `cred_id`).
        if let Some(duplicate) =
            Self::duplicate_factor_outcome(&metadata, &factor.kind, FactorListScope::Main)
        {
            return duplicate;
        }

        if metadata.factors.len() >= MAX_MAIN_FACTORS_PER_BACKUP {
            return FactorMetadataWrite::NotInserted(BackupManagerError::TooManyFactors {
                limit: MAX_MAIN_FACTORS_PER_BACKUP,
            });
        }

        // Add the factor to the metadata
        metadata.factors.push(factor);

        // Add the new encryption key if provided
        if let Some(encryption_key) = new_encryption_key {
            if metadata
                .keys
                .iter()
                .any(|k| k.flattened_kind() == encryption_key.flattened_kind())
            {
                return FactorMetadataWrite::NotInserted(
                    BackupManagerError::OnlyOneEncryptionKeyPerTypeAllowed,
                );
            }
            metadata.keys.push(encryption_key);
        }

        let body = match serde_json::to_vec(&metadata) {
            Ok(body) => body,
            Err(err) => return FactorMetadataWrite::NotInserted(err.into()),
        };

        // Save the updated metadata
        match self
            .put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .if_match(e_tag)
            .body(ByteStream::from(body))
            .send()
            .await
        {
            Ok(_) => FactorMetadataWrite::Inserted(metadata),
            Err(err) => Self::classify_put_object_error(err),
        }
    }

    /// Adds an encryption key if the expected factor still exists.
    ///
    /// The factor check and key update use the same metadata version to avoid races with deletion.
    /// Retrying with the same key succeeds while the factor is present.
    ///
    /// # Errors
    /// Fails if the backup, factor, or `ETag` is missing, a different key of the same type exists,
    /// or the storage operation fails.
    pub async fn add_encryption_key_only(
        &self,
        backup_id: &str,
        expected_factor_kind: &FactorKind,
        encryption_key: BackupEncryptionKey,
    ) -> Result<(), BackupManagerError> {
        let Some((mut metadata, e_tag)) = self.get_metadata_by_backup_id(backup_id).await? else {
            return Err(BackupManagerError::BackupNotFound);
        };
        let Some(e_tag) = e_tag else {
            return Err(BackupManagerError::ETagNotFound);
        };

        if !metadata
            .factors
            .iter()
            .any(|factor| &factor.kind == expected_factor_kind)
        {
            return Err(BackupManagerError::FactorNotFound);
        }

        if let Some(existing) = metadata
            .keys
            .iter()
            .find(|k| k.flattened_kind() == encryption_key.flattened_kind())
        {
            if existing == &encryption_key {
                return Ok(());
            }
            return Err(BackupManagerError::OnlyOneEncryptionKeyPerTypeAllowed);
        }

        metadata.keys.push(encryption_key);

        match self
            .put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .if_match(e_tag)
            .body(ByteStream::from(serde_json::to_vec(&metadata)?))
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(err) => match Self::classify_put_object_error::<()>(err) {
                FactorMetadataWrite::NotInserted(e) | FactorMetadataWrite::Unknown(e) => Err(e),
                FactorMetadataWrite::Inserted(()) => {
                    unreachable!("classify never returns Inserted")
                }
            },
        }
    }

    /// Adds a sync factor, replacing the selected sync factor in place if present.
    /// Returns the replaced factor for lookup cleanup; otherwise applies the ordinary capacity limit.
    ///
    /// Returns a [`FactorMetadataWrite`] so callers that write `FactorLookup` first can roll back only
    /// when the metadata write definitely did not land.
    ///
    /// # Errors (via `NotInserted` / `Unknown`)
    /// - `BackupManagerError::SyncFactorMustBeKeypair` - if the sync factor is not a keypair. Only keypairs are supported sync factors.
    /// - `BackupManagerError::BackupNotFound` - if the backup does not exist.
    /// - `BackupManagerError::FactorAlreadyExists` - same-scope duplicates keep the lookup;
    ///   opposite-scope duplicates permit lookup rollback.
    pub async fn add_sync_factor(
        &self,
        backup_id: &str,
        sync_factor: Factor,
        sync_factor_to_replace: Option<&str>,
    ) -> FactorMetadataWrite<Option<Factor>> {
        // Sync factor must be a keypair
        match sync_factor.kind {
            FactorKind::EcKeypair { .. } => {}
            FactorKind::Passkey { .. } | FactorKind::OidcAccount { .. } => {
                return FactorMetadataWrite::NotInserted(
                    BackupManagerError::SyncFactorMustBeKeypair,
                );
            }
        }

        // Get the current metadata
        let (mut metadata, e_tag) = match self.get_metadata_by_backup_id(backup_id).await {
            Ok(Some(value)) => value,
            Ok(None) => {
                return FactorMetadataWrite::NotInserted(BackupManagerError::BackupNotFound);
            }
            Err(err) => return FactorMetadataWrite::NotInserted(err),
        };

        let Some(e_tag) = e_tag else {
            return FactorMetadataWrite::NotInserted(BackupManagerError::ETagNotFound);
        };

        // Reject duplicates by full `FactorKind` (includes credential identifier, e.g. public key).
        if let Some(duplicate) =
            Self::duplicate_factor_outcome(&metadata, &sync_factor.kind, FactorListScope::Sync)
        {
            return duplicate;
        }

        let replace_index = sync_factor_to_replace.and_then(|id| {
            metadata
                .sync_factors
                .iter()
                .position(|factor| factor.id == id)
        });
        let removed = if let Some(index) = replace_index {
            // In-place swap keeps legacy over-cap counts from growing.
            Some(std::mem::replace(
                &mut metadata.sync_factors[index],
                sync_factor,
            ))
        } else {
            if metadata.sync_factors.len() >= MAX_SYNC_FACTORS_PER_BACKUP {
                return FactorMetadataWrite::NotInserted(BackupManagerError::TooManyFactors {
                    limit: MAX_SYNC_FACTORS_PER_BACKUP,
                });
            }
            metadata.sync_factors.push(sync_factor);
            None
        };

        let body = match serde_json::to_vec(&metadata) {
            Ok(body) => body,
            Err(err) => return FactorMetadataWrite::NotInserted(err.into()),
        };

        // Save the updated metadata
        match self
            .put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .if_match(e_tag)
            .body(ByteStream::from(body))
            .send()
            .await
        {
            Ok(_) => FactorMetadataWrite::Inserted(removed),
            Err(err) => Self::classify_put_object_error(err),
        }
    }

    /// Classifies a `PutObject` failure for `FactorLookup` rollback: definite non-writes are
    /// `NotInserted`; `412`, timeouts, and 5xx are `Unknown` (keep the lookup; auth deletes orphans).
    fn classify_put_object_error<T>(
        err: SdkError<aws_sdk_s3::operation::put_object::PutObjectError>,
    ) -> FactorMetadataWrite<T> {
        let definite_non_write = match &err {
            SdkError::ConstructionFailure(_) => true,
            SdkError::ServiceError(service_err) => {
                let status = service_err.raw().status();
                status.is_client_error() && status.as_u16() != 412
            }
            _ => false,
        };

        if definite_non_write {
            FactorMetadataWrite::NotInserted(BackupManagerError::PutObjectError(err))
        } else {
            FactorMetadataWrite::Unknown(BackupManagerError::PutObjectError(err))
        }
    }

    /// Same-scope duplicate → `Unknown` (keep lookup); opposite-scope → `NotInserted` (rollback).
    fn duplicate_factor_outcome<T>(
        metadata: &BackupMetadata,
        kind: &FactorKind,
        target_scope: FactorListScope,
    ) -> Option<FactorMetadataWrite<T>> {
        let in_target = Self::metadata_contains_factor_kind(metadata, kind, target_scope);
        let in_other = Self::metadata_contains_factor_kind(
            metadata,
            kind,
            match target_scope {
                FactorListScope::Main => FactorListScope::Sync,
                FactorListScope::Sync => FactorListScope::Main,
            },
        );

        if in_target {
            Some(FactorMetadataWrite::Unknown(
                BackupManagerError::FactorAlreadyExists,
            ))
        } else if in_other {
            Some(FactorMetadataWrite::NotInserted(
                BackupManagerError::FactorAlreadyExists,
            ))
        } else {
            None
        }
    }

    fn metadata_contains_factor_kind(
        metadata: &BackupMetadata,
        kind: &FactorKind,
        scope: FactorListScope,
    ) -> bool {
        match scope {
            FactorListScope::Main => metadata.factors.iter().any(|f| &f.kind == kind),
            FactorListScope::Sync => metadata.sync_factors.iter().any(|f| &f.kind == kind),
        }
    }

    /// Removes a `Main` factor from the backup metadata in S3 by factor ID.
    /// If this is the last `Main` factor, the entire backup will be deleted, even if sync factors exist.
    ///
    /// `backup_encryption_key_to_delete` is optionally used to delete the provided backup encryption key from
    /// metadata if it is no longer needed. For example, if last OIDC factor is removed, the Turnkey
    /// account can no longer be used to decrypt the backup, so the key and reference to Turnkey IDs
    /// should be deleted.
    ///
    /// # Returns
    /// - `DeletionResult::BackupDeleted` if the backup was deleted (because it was the last Main factor).
    ///   The caller holds the backup lock, as for [`Self::delete_backup`].
    /// - `DeletionResult::OnlyFactorDeleted` if the backup was not deleted, and only the factor was deleted.
    ///
    /// # Errors
    /// - `BackupManagerError::BackupNotFound` - if the backup does not exist.
    /// - `BackupManagerError::FactorNotFound` - if the factor does not exist.
    /// - `BackupManagerError::EncryptionKeyNotFound` - if the backup encryption key is not found in the metadata.
    pub async fn remove_factor(
        &self,
        backup_id: &str,
        factor_id: &str,
        backup_encryption_key_to_delete: Option<&BackupEncryptionKey>,
    ) -> Result<DeletionResult, BackupManagerError> {
        let Some((mut metadata, e_tag)) = self.get_metadata_by_backup_id(backup_id).await? else {
            return Err(BackupManagerError::BackupNotFound);
        };

        let Some(e_tag) = e_tag else {
            return Err(BackupManagerError::ETagNotFound);
        };

        let factor_index = metadata.factors.iter().position(|f| f.id == factor_id);

        let Some(index) = factor_index else {
            return Err(BackupManagerError::FactorNotFound);
        };

        metadata.factors.remove(index);

        // If there are no more regular factors, delete the backup
        if metadata.factors.is_empty() {
            return self.delete_backup(backup_id).await;
        }

        // If a backup encryption key is provided, remove it from the metadata, validating no orphans are left
        if let Some(encryption_key) = backup_encryption_key_to_delete {
            if let Some(key_index) = metadata.keys.iter().position(|k| k == encryption_key) {
                metadata.keys.remove(key_index);

                // Ensure we are not removing keys and leaving unusable factors
                match encryption_key {
                    BackupEncryptionKey::Prf { .. } => {
                        if !metadata
                            .keys
                            .iter()
                            .any(|k| matches!(k, BackupEncryptionKey::Prf { .. }))
                            && metadata
                                .factors
                                .iter()
                                .any(|f| matches!(f.kind, FactorKind::Passkey { .. }))
                        {
                            return Err(BackupManagerError::FactorOrphanedFromEncryptionKey);
                        }
                    }
                    BackupEncryptionKey::Icloud { .. } => {
                        if !metadata
                            .keys
                            .iter()
                            .any(|k| matches!(k, BackupEncryptionKey::Icloud { .. }))
                            && metadata
                                .factors
                                .iter()
                                .any(|f| matches!(f.kind, FactorKind::EcKeypair { .. }))
                        {
                            return Err(BackupManagerError::FactorOrphanedFromEncryptionKey);
                        }
                    }
                    BackupEncryptionKey::Turnkey { .. } => {
                        if !metadata
                            .keys
                            .iter()
                            .any(|k| matches!(k, BackupEncryptionKey::Turnkey { .. }))
                            && metadata
                                .factors
                                .iter()
                                .any(|f| matches!(f.kind, FactorKind::OidcAccount { .. }))
                        {
                            return Err(BackupManagerError::FactorOrphanedFromEncryptionKey);
                        }
                    }
                    _ => return Err(BackupManagerError::FactorOrphanedFromEncryptionKey),
                }
            } else {
                // return Err if the key is not found
                return Err(BackupManagerError::EncryptionKeyNotFound);
            }
        }

        self.put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .if_match(e_tag)
            .body(ByteStream::from(serde_json::to_vec(&metadata)?))
            .send()
            .await?;

        Ok(DeletionResult::OnlyFactorDeleted(metadata))
    }

    /// Removes a `Sync` factor from the backup metadata in S3 by factor ID.
    ///
    /// # Errors
    /// - `BackupManagerError::BackupNotFound` - if the backup does not exist.
    /// - `BackupManagerError::FactorNotFound` - if the factor does not exist.
    pub async fn remove_sync_factor(
        &self,
        backup_id: &str,
        factor_id: &str,
    ) -> Result<BackupMetadata, BackupManagerError> {
        let Some((mut metadata, e_tag)) = self.get_metadata_by_backup_id(backup_id).await? else {
            return Err(BackupManagerError::BackupNotFound);
        };

        let Some(e_tag) = e_tag else {
            return Err(BackupManagerError::ETagNotFound);
        };

        let factor_index = metadata.sync_factors.iter().position(|f| f.id == factor_id);

        let Some(index) = factor_index else {
            return Err(BackupManagerError::FactorNotFound);
        };

        metadata.sync_factors.remove(index);

        self.put_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .if_match(e_tag)
            .body(ByteStream::from(serde_json::to_vec(&metadata)?))
            .send()
            .await?;

        Ok(metadata)
    }

    /// Deletes a backup's metadata, then every archive stored for it. The caller holds the backup
    /// lock.
    ///
    /// Archive deletion failures are counted and logged, not returned: the backup is already gone
    /// for every reader, and callers still need to delete its factor lookups.
    ///
    /// # Errors
    /// - Will return S3 errors if something goes wrong deleting the metadata.
    pub async fn delete_backup(
        &self,
        backup_id: &str,
    ) -> Result<DeletionResult, BackupManagerError> {
        self.s3_client
            .delete_object()
            .bucket(self.environment.s3_bucket())
            .key(get_metadata_key(backup_id))
            .send()
            .await?;

        self.clean_up_archives(backup_id, None, "delete").await;
        Ok(DeletionResult::BackupDeleted)
    }

    /// Deletes every archive of the backup except `keep`. Callers run it after their own write
    /// committed, so a failure is counted and logged rather than failing the request.
    async fn clean_up_archives(
        &self,
        backup_id: &str,
        keep: Option<&str>,
        operation: &'static str,
    ) {
        if !self.environment.delete_unused_archives() {
            return;
        }
        let cleanup = self.delete_archives(backup_id, keep);
        let reason = match tokio::time::timeout(ARCHIVE_CLEANUP_TIMEOUT, cleanup).await {
            Ok(Ok(())) => return,
            Ok(Err(error)) => {
                tracing::warn!(
                    message = "Archive cleanup failed",
                    backup_id,
                    operation,
                    ?error
                );
                "error"
            }
            Err(_) => {
                tracing::warn!(message = "Archive cleanup timed out", backup_id, operation);
                "timeout"
            }
        };
        metrics::counter!(
            "backup_archive_cleanup_failures_total",
            "operation" => operation,
            "reason" => reason
        )
        .increment(1);
    }

    async fn delete_archives(
        &self,
        backup_id: &str,
        keep: Option<&str>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut keys = Vec::new();
        // Matches the legacy `{id}/backup` and every `{id}/backups/...` key, and nothing else.
        let mut pages = self
            .s3_client
            .list_objects_v2()
            .bucket(self.environment.s3_bucket())
            .prefix(format!("{backup_id}/backup"))
            .into_paginator()
            .send();
        while let Some(page) = pages.next().await {
            for object in page?.contents.unwrap_or_default() {
                keys.extend(object.key);
            }
        }
        keys.retain(|key| Some(key.as_str()) != keep);

        // One DeleteObjects request takes at most 1000 keys.
        for chunk in keys.chunks(1000) {
            let mut objects = Vec::with_capacity(chunk.len());
            for key in chunk {
                objects.push(ObjectIdentifier::builder().key(key).build()?);
            }
            let output = self
                .s3_client
                .delete_objects()
                .bucket(self.environment.s3_bucket())
                .delete(
                    Delete::builder()
                        .set_objects(Some(objects))
                        .quiet(true)
                        .build()?,
                )
                .send()
                .await?;
            if let Some(error) = output.errors().first() {
                let (key, code) = (error.key(), error.code());
                return Err(format!("S3 refused to delete {key:?}: {code:?}").into());
            }
        }
        Ok(())
    }

    /// Checks whether a backup exists for a specific ID.
    ///
    /// # Errors
    /// Will error if something goes unexpectedly wrong calling the S3 API.
    pub async fn does_backup_exist(&self, backup_id: &str) -> Result<bool, BackupManagerError> {
        Ok(self.get_metadata_by_backup_id(backup_id).await?.is_some())
    }

    pub async fn is_ready(&self) -> bool {
        let result = self
            .s3_client
            .head_bucket()
            .bucket(self.environment.s3_bucket())
            .send()
            .await;

        match result {
            Ok(_) => true,
            Err(err) => {
                tracing::error!("System is not ready. BackupStorage (HeadBucket): {:?}", err);
                false
            }
        }
    }

    /// Helper to create a `PutObject` builder with SSE-C if configured
    fn put_object(&self) -> aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder {
        let mut builder = self.s3_client.put_object();
        if let Some(key_arn) = self.environment.s3_sse_kms_key_arn() {
            builder = builder
                .ssekms_key_id(key_arn)
                .server_side_encryption(aws_sdk_s3::types::ServerSideEncryption::AwsKms);
        }
        builder
    }
}

pub struct FoundBackup {
    pub backup: Vec<u8>,
    pub metadata: BackupMetadata,
}

fn get_backup_key(backup_id: &str, archive_id: Option<&str>) -> String {
    match archive_id {
        Some(archive_id) => format!("{backup_id}/backups/{archive_id}"),
        None => format!("{backup_id}/backup"),
    }
}

fn get_metadata_key(backup_id: &str) -> String {
    format!("{backup_id}/metadata")
}

#[derive(Debug)]
pub enum DeletionResult {
    BackupDeleted,
    OnlyFactorDeleted(BackupMetadata),
}

impl PartialEq for DeletionResult {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (DeletionResult::BackupDeleted, DeletionResult::BackupDeleted) => true,
            (
                DeletionResult::OnlyFactorDeleted(metadata),
                DeletionResult::OnlyFactorDeleted(other_metadata),
            ) => metadata == other_metadata,
            _ => false,
        }
    }
}

#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum BackupManagerError {
    #[error("Failed to upload object to S3: {0:?}")]
    PutObjectError(#[from] SdkError<aws_sdk_s3::operation::put_object::PutObjectError>),
    #[error("Failed to download object from S3: {0:?}")]
    SerdeJsonError(#[from] serde_json::Error),
    #[error("Failed to download object from S3: {0:?}")]
    GetObjectError(#[from] SdkError<aws_sdk_s3::operation::get_object::GetObjectError>),
    #[error("Failed to convert ByteStream to bytes: {0:?}")]
    ByteStreamError(#[from] aws_sdk_s3::primitives::ByteStreamError),
    #[error("Sync factor must be a keypair")]
    SyncFactorMustBeKeypair,
    #[error("Backup not found")]
    BackupNotFound,
    #[error("Factor already exists")]
    FactorAlreadyExists,
    #[error("Maximum number of factors ({limit}) for this backup has been reached")]
    TooManyFactors { limit: usize },
    #[error("Factor not found")]
    FactorNotFound,
    #[error("Encryption key not found in metadata")]
    EncryptionKeyNotFound,
    #[error("ETag not found")]
    ETagNotFound,
    #[error("Failed to delete object from S3: {0:?}")]
    DeleteObjectError(#[from] SdkError<aws_sdk_s3::operation::delete_object::DeleteObjectError>),
    #[error("The backup changed while it was being read")]
    BackupChangedDuringRead,
    #[error(
        "Update conflict. The provided manifest hash does not match the current manifest hash. Sync the latest state first."
    )]
    ManifestHashMismatch,
    #[error("A factor would be orphaned by removing the specific encryption key.")]
    FactorOrphanedFromEncryptionKey,
    /// Today only one encryption key per type is allowed. In practice a user cannot have any combination of factors that would
    /// result in multiple encryption keys and this prevents a broken state.
    #[error("Only one encryption key per type is allowed")]
    OnlyOneEncryptionKeyPerTypeAllowed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_metadata::{BackupMetadata, Factor, FactorKind, OidcAccountKind};
    use crate::environment::Environment;
    use crate::error::ErrorResponse;
    use aws_sdk_s3::config::retry::RetryConfig;
    use aws_sdk_s3::error::ProvideErrorMetadata;
    use aws_sdk_s3::Client as S3Client;
    use chrono::DateTime;
    use mockito::Matcher;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use serde_json::json;
    use std::sync::Arc;
    use types::ErrorCode;
    use uuid::Uuid;

    fn gen_backup_id() -> String {
        let mut test_backup_id: [u8; 32] = [0; 32];
        OsRng.fill_bytes(&mut test_backup_id);
        format!("backup_account_{}", hex::encode(test_backup_id))
    }

    fn put_object_service_error(
        status: u16,
    ) -> SdkError<aws_sdk_s3::operation::put_object::PutObjectError> {
        use aws_sdk_s3::config::http::HttpResponse;
        use aws_sdk_s3::operation::put_object::PutObjectError;
        use aws_sdk_s3::primitives::SdkBody;

        let http_resp = http::Response::builder()
            .status(status)
            .body(SdkBody::empty())
            .unwrap();
        SdkError::service_error(
            PutObjectError::unhandled("test"),
            HttpResponse::try_from(http_resp).unwrap(),
        )
    }

    #[test]
    fn classify_put_object_error_rolls_back_on_construction_and_client_rejection() {
        let construction = BackupStorage::classify_put_object_error::<()>(
            SdkError::construction_failure("build failed"),
        );
        assert!(construction.should_rollback_lookup());

        let rejected =
            BackupStorage::classify_put_object_error::<()>(put_object_service_error(400));
        assert!(rejected.should_rollback_lookup());

        let access_denied =
            BackupStorage::classify_put_object_error::<()>(put_object_service_error(403));
        assert!(access_denied.should_rollback_lookup());
    }

    #[test]
    fn classify_put_object_error_keeps_lookup_on_ambiguous_failures() {
        let precondition =
            BackupStorage::classify_put_object_error::<()>(put_object_service_error(412));
        assert!(!precondition.should_rollback_lookup());

        let server_error =
            BackupStorage::classify_put_object_error::<()>(put_object_service_error(500));
        assert!(!server_error.should_rollback_lookup());

        let timeout =
            BackupStorage::classify_put_object_error::<()>(SdkError::timeout_error("timed out"));
        assert!(!timeout.should_rollback_lookup());
    }

    #[tokio::test]
    async fn update_backup_does_not_overwrite_a_concurrently_deleted_backup() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        let test_backup_id = gen_backup_id();
        backup_storage
            .create(
                vec![1, 2, 3, 4, 5].into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    factors: vec![],
                    sync_factors: vec![],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();

        backup_storage.delete_backup(&test_backup_id).await.unwrap();

        let result = backup_storage
            .update_backup(
                &test_backup_id,
                vec![6, 7, 8, 9, 10].into(),
                hex::encode([1u8; 32]),
                hex::encode([2u8; 32]),
            )
            .await;

        assert!(
            matches!(result, Err(BackupManagerError::BackupNotFound)),
            "expected BackupNotFound, got {result:?}"
        );
        assert!(
            !backup_storage
                .does_backup_exist(&test_backup_id)
                .await
                .unwrap(),
            "the deleted backup object was recreated by the update"
        );
    }

    #[tokio::test]
    async fn add_factor_concurrent_race_keeps_lookup_on_ambiguous_loser() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client);

        let test_backup_id = gen_backup_id();
        backup_storage
            .create(
                vec![1, 2, 3].into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    factors: vec![],
                    sync_factors: vec![],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();

        let factor_a = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "race_a".to_string(),
                masked_email: "a****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        let factor_b = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "race_b".to_string(),
                masked_email: "b****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        let kind_a = factor_a.kind.clone();
        let kind_b = factor_b.kind.clone();

        let (result_a, result_b) = tokio::join!(
            backup_storage.add_factor(&test_backup_id, factor_a, None),
            backup_storage.add_factor(&test_backup_id, factor_b, None),
        );

        let a_inserted = matches!(result_a, FactorMetadataWrite::Inserted(_));
        let b_inserted = matches!(result_b, FactorMetadataWrite::Inserted(_));
        assert!(
            a_inserted || b_inserted,
            "at least one writer must succeed: {result_a:?} / {result_b:?}"
        );
        // Lost if_match is ambiguous (412) → Unknown: keep lookup; do not roll back.
        if !a_inserted {
            assert!(
                !result_a.should_rollback_lookup(),
                "ambiguous loser must keep lookup: {result_a:?}"
            );
        }
        if !b_inserted {
            assert!(
                !result_b.should_rollback_lookup(),
                "ambiguous loser must keep lookup: {result_b:?}"
            );
        }

        let stored = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");
        assert_eq!(
            stored.metadata.factors.len(),
            usize::from(a_inserted) + usize::from(b_inserted)
        );
        assert_eq!(
            BackupStorage::metadata_contains_factor_kind(
                &stored.metadata,
                &kind_a,
                FactorListScope::Main
            ),
            a_inserted
        );
        assert_eq!(
            BackupStorage::metadata_contains_factor_kind(
                &stored.metadata,
                &kind_b,
                FactorListScope::Main
            ),
            b_inserted
        );
    }

    #[tokio::test]
    async fn test_create_and_get_backup() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        let test_backup_id = gen_backup_id();
        let test_primary_factor_id = Uuid::new_v4().to_string();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let test_webauthn_credential = json!({
          "cred": {
            "cred_id": "g967rT-WLv033gKWfMVpfg",
            "cred": {
              "type_": "ES256",
              "key": {
                "EC_EC2": {
                  "curve": "SECP256R1",
                  "x": "JXxTIZGm00nLcAreAWVdxNRaXTtLHn574LZN54Ua9oU",
                  "y": "Excf9w7v519SL8eHA9H5n4V8BcheP59Jz9sHyWs3oDM"
                }
              }
            },
            "counter": 0,
            "transports": null,
            "user_verified": true,
            "backup_eligible": true,
            "backup_state": true,
            "registration_policy": "required",
            "extensions": {
              "cred_protect": "Ignored",
              "hmac_create_secret": "NotRequested",
              "appid": "NotRequested",
              "cred_props": "Ignored"
            },
            "attestation": {
              "data": "None",
              "metadata": "None"
            },
            "attestation_format": "none"
          }
        });
        let backup_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![Factor {
                id: test_primary_factor_id.clone(),
                kind: FactorKind::Passkey {
                    webauthn_credential: serde_json::from_value(test_webauthn_credential).unwrap(),
                    registration: json!({}),
                    label: "Google Credential Manager".to_string(),
                },
                created_at: DateTime::default(),
            }],
            sync_factors: vec![],
            keys: vec![BackupEncryptionKey::Prf {
                encrypted_key: "ENCRYPTED_KEY".to_string(),
            }],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        // Create a backup
        backup_storage
            .create(test_backup_data.clone().into(), &backup_metadata)
            .await
            .unwrap();

        // Get the backup
        let found_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");
        assert_eq!(found_backup.backup, test_backup_data);
        assert_eq!(found_backup.metadata.exported(), backup_metadata.exported());
        assert_eq!(found_backup.metadata.manifest_hash, hex::encode([1u8; 32]));

        // Try to get a non-existing backup - should return None
        let found_backup = backup_storage
            .get_by_backup_id("non_existing_id")
            .await
            .unwrap();
        assert!(found_backup.is_none());

        // Try to create a backup with the same ID - should return an error
        let result = backup_storage
            .create(test_backup_data.clone().into(), &backup_metadata)
            .await;
        assert!(result.is_err());
        match result {
            Err(BackupManagerError::PutObjectError(SdkError::ServiceError(err))) => {
                assert_eq!(err.err().code(), Some("PreconditionFailed"));
            }
            _ => panic!("Expected PutObjectError"),
        }

        // An upload without published metadata must not reserve the account ID.
        backup_storage.delete_backup(&test_backup_id).await.unwrap();
        backup_storage
            .create(test_backup_data.into(), &backup_metadata)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_update_by_backup_id() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let updated_backup_data = vec![6, 7, 8, 9, 10];

        // Create a backup
        backup_storage
            .create(
                test_backup_data.clone().into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    factors: vec![],
                    sync_factors: vec![],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();

        // Update the backup
        backup_storage
            .update_backup(
                &test_backup_id,
                updated_backup_data.clone().into(),
                hex::encode([1u8; 32]),
                hex::encode([2u8; 32]),
            )
            .await
            .unwrap();

        // Get the updated backup
        let found_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");
        assert_eq!(found_backup.backup, updated_backup_data);
        assert_eq!(found_backup.metadata.manifest_hash, hex::encode([2u8; 32]));
    }

    #[tokio::test]
    async fn test_add_factor() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Create a test backup
        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let initial_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![],
            sync_factors: vec![],
            keys: vec![],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        // Create a backup
        backup_storage
            .create(test_backup_data.clone().into(), &initial_metadata)
            .await
            .unwrap();

        // Create a test factor
        let google_account = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "12345".to_string(),
                masked_email: "t****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );

        // Add the factor
        backup_storage
            .add_factor(&test_backup_id, google_account.clone(), None)
            .await
            .into_result()
            .unwrap();

        // Get the updated metadata and verify the factor was added
        let updated_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");

        assert_eq!(updated_backup.metadata.factors.len(), 1);
        assert_eq!(updated_backup.metadata.factors[0].kind, google_account.kind);
        assert_eq!(
            updated_backup.metadata.manifest_hash,
            hex::encode([1u8; 32])
        );

        // Try to add the same factor again - should fail with FactorAlreadyExists as Unknown
        // (do not roll back FactorLookup; the factor is already in metadata).
        let result = backup_storage
            .add_factor(&test_backup_id, google_account.clone(), None)
            .await;
        assert!(!result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::Unknown(BackupManagerError::FactorAlreadyExists) => {}
            other => panic!("Expected Unknown(FactorAlreadyExists), got {other:?}"),
        }

        // Same keypair already registered as sync must reject main add with rollback.
        let sync_keypair = Factor::new_ec_keypair("sync-then-main".to_string());
        let sync_then_main_id = gen_backup_id();
        backup_storage
            .create(
                vec![1, 2, 3, 4, 5].into(),
                &BackupMetadata {
                    id: sync_then_main_id.clone(),
                    factors: vec![],
                    sync_factors: vec![sync_keypair.clone()],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();
        let result = backup_storage
            .add_factor(&sync_then_main_id, sync_keypair, None)
            .await;
        assert!(result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::NotInserted(BackupManagerError::FactorAlreadyExists) => {}
            other => panic!(
                "Expected NotInserted(FactorAlreadyExists) for opposite scope, got {other:?}"
            ),
        }

        // Try to add a factor to a non-existent backup - should fail with BackupNotFound
        let result = backup_storage
            .add_factor("non_existent_backup", google_account.clone(), None)
            .await;
        assert!(result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::NotInserted(BackupManagerError::BackupNotFound) => {}
            other => panic!("Expected NotInserted(BackupNotFound), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_add_factor_with_encryption_key() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Create a test backup with initial encryption key
        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let initial_key = BackupEncryptionKey::Prf {
            encrypted_key: "INITIAL_KEY".to_string(),
        };
        let initial_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![],
            sync_factors: vec![],
            keys: vec![initial_key],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        // Create a backup
        backup_storage
            .create(test_backup_data.clone().into(), &initial_metadata)
            .await
            .unwrap();

        // Create a test factor and new encryption key (different type from initial)
        let new_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "67890".to_string(),
                masked_email: "t2****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );

        let new_key = BackupEncryptionKey::Turnkey {
            encrypted_key: "NEW_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };

        // Add the factor with the new encryption key
        backup_storage
            .add_factor(&test_backup_id, new_factor.clone(), Some(new_key.clone()))
            .await
            .into_result()
            .unwrap();

        // Get the updated metadata and verify both the factor and key were added
        let updated_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");

        assert_eq!(updated_backup.metadata.factors.len(), 1);
        assert_eq!(updated_backup.metadata.factors[0].kind, new_factor.kind);

        // Check that both keys are present
        assert_eq!(updated_backup.metadata.keys.len(), 2);
        match &updated_backup.metadata.keys[1] {
            BackupEncryptionKey::Turnkey { encrypted_key, .. } => {
                assert_eq!(encrypted_key, "NEW_KEY");
            }
            _ => panic!("Expected Turnkey key"),
        }
    }

    #[tokio::test]
    async fn add_encryption_key_only_is_idempotent_for_exact_match_and_rejects_mismatch() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client);

        let test_backup_id = gen_backup_id();
        let factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "sub_123".to_string(),
                masked_email: String::new(),
            },
            "provider_123".to_string(),
        );
        let existing_key = BackupEncryptionKey::Turnkey {
            encrypted_key: "EXISTING_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };
        backup_storage
            .create(
                vec![1, 2, 3].into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    factors: vec![factor.clone()],
                    sync_factors: vec![],
                    keys: vec![existing_key.clone()],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();

        backup_storage
            .add_encryption_key_only(&test_backup_id, &factor.kind, existing_key.clone())
            .await
            .unwrap();

        let mismatched = BackupEncryptionKey::Turnkey {
            encrypted_key: "DIFFERENT_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };
        match backup_storage
            .add_encryption_key_only(&test_backup_id, &factor.kind, mismatched)
            .await
        {
            Err(BackupManagerError::OnlyOneEncryptionKeyPerTypeAllowed) => {}
            other => panic!("Expected OnlyOneEncryptionKeyPerTypeAllowed, got {other:?}"),
        }

        let (metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("metadata");
        assert_eq!(metadata.keys, vec![existing_key]);
    }

    #[tokio::test]
    async fn add_encryption_key_only_rejects_when_factor_already_deleted() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client);

        let test_backup_id = gen_backup_id();
        let other_main_factor = Factor::new_ec_keypair("other_main_factor_pubkey".to_string());
        // Start after the OIDC factor has been deleted; another main factor keeps the backup alive.
        backup_storage
            .create(
                vec![1, 2, 3].into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    archive_id: None,
                    factors: vec![other_main_factor],
                    sync_factors: vec![],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                },
            )
            .await
            .unwrap();

        let deleted_oidc_factor_kind = FactorKind::OidcAccount {
            account: OidcAccountKind::Google {
                sub: "sub_now_deleted".to_string(),
                masked_email: String::new(),
            },
            turnkey_provider_id: "provider_123".to_string(),
        };
        let key = BackupEncryptionKey::Turnkey {
            encrypted_key: "ORPHAN_RISK_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };

        match backup_storage
            .add_encryption_key_only(&test_backup_id, &deleted_oidc_factor_kind, key)
            .await
        {
            Err(BackupManagerError::FactorNotFound) => {}
            other => panic!("Expected FactorNotFound, got {other:?}"),
        }

        let (metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("metadata");
        assert!(metadata.keys.is_empty());
    }

    #[tokio::test]
    async fn add_encryption_key_only_concurrent_same_key_lands_once() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client);

        let test_backup_id = gen_backup_id();
        let factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "sub_concurrent".to_string(),
                masked_email: String::new(),
            },
            "provider_123".to_string(),
        );
        backup_storage
            .create(
                vec![1, 2, 3].into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    factors: vec![factor.clone()],
                    sync_factors: vec![],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();

        let key = BackupEncryptionKey::Turnkey {
            encrypted_key: "CONCURRENT_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };

        // The second write may lose the ETag race or find that the same key is already stored.
        let (a, b) = tokio::join!(
            backup_storage.add_encryption_key_only(&test_backup_id, &factor.kind, key.clone()),
            backup_storage.add_encryption_key_only(&test_backup_id, &factor.kind, key.clone()),
        );
        assert!(
            a.is_ok() || b.is_ok(),
            "at least one writer must succeed: {a:?} / {b:?}"
        );

        let (metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("metadata");
        assert_eq!(metadata.keys, vec![key]);
    }

    #[tokio::test]
    async fn test_add_sync_factor() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Create a test backup
        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let initial_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![],
            sync_factors: vec![],
            keys: vec![],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        // Create a backup
        backup_storage
            .create(test_backup_data.clone().into(), &initial_metadata)
            .await
            .unwrap();

        // Add the sync factor
        let keypair_factor = Factor::new_ec_keypair("public-key".to_string());
        backup_storage
            .add_sync_factor(&test_backup_id, keypair_factor.clone(), None)
            .await
            .into_result()
            .unwrap();

        // Get the updated metadata and verify the sync factor was added
        let updated_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");

        assert_eq!(updated_backup.metadata.sync_factors.len(), 1);
        assert_eq!(
            updated_backup.metadata.sync_factors[0].kind,
            keypair_factor.kind
        );

        let result = backup_storage
            .add_sync_factor(&test_backup_id, keypair_factor.clone(), None)
            .await;
        assert!(!result.should_rollback_lookup());
        assert!(matches!(
            result,
            FactorMetadataWrite::Unknown(BackupManagerError::FactorAlreadyExists)
        ));

        // Same key as a main factor must reject sync add with rollback (opposite scope).
        let main_only_backup_id = gen_backup_id();
        let main_keypair = Factor::new_ec_keypair("main-only-key".to_string());
        backup_storage
            .create(
                vec![1, 2, 3, 4, 5].into(),
                &BackupMetadata {
                    id: main_only_backup_id.clone(),
                    factors: vec![main_keypair.clone()],
                    sync_factors: vec![],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();
        let result = backup_storage
            .add_sync_factor(&main_only_backup_id, main_keypair, None)
            .await;
        assert!(result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::NotInserted(BackupManagerError::FactorAlreadyExists) => {}
            other => panic!(
                "Expected NotInserted(FactorAlreadyExists) for opposite scope, got {other:?}"
            ),
        }

        // Try to add an invalid factor type (OIDC account) as a sync factor - should fail
        let oidc_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "12345".to_string(),
                masked_email: "t****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        let result = backup_storage
            .add_sync_factor(&test_backup_id, oidc_factor, None)
            .await;
        assert!(result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::NotInserted(BackupManagerError::SyncFactorMustBeKeypair) => {}
            other => panic!("Expected NotInserted(SyncFactorMustBeKeypair), got {other:?}"),
        }

        // Try to add a sync factor to a non-existent backup - should fail with BackupNotFound
        let result = backup_storage
            .add_sync_factor("non_existent_backup", keypair_factor.clone(), None)
            .await;
        assert!(result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::NotInserted(BackupManagerError::BackupNotFound) => {}
            other => panic!("Expected NotInserted(BackupNotFound), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_add_factor_enforces_max_limit() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Seed the backup one factor below the limit.
        let test_backup_id = gen_backup_id();
        let factors: Vec<Factor> = (0..MAX_MAIN_FACTORS_PER_BACKUP - 1)
            .map(|i| {
                Factor::new_oidc_account(
                    OidcAccountKind::Google {
                        sub: format!("sub_{i}"),
                        masked_email: format!("t{i}****@example.com"),
                    },
                    "turnkey_provider_id".to_string(),
                )
            })
            .collect();
        backup_storage
            .create(
                vec![1, 2, 3, 4, 5].into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    factors,
                    sync_factors: vec![],
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();

        // Adding the factor that brings the backup up to the limit succeeds.
        let at_limit_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "sub_at_limit".to_string(),
                masked_email: "at_limit****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        let metadata = backup_storage
            .add_factor(&test_backup_id, at_limit_factor, None)
            .await
            .into_result()
            .unwrap();
        assert_eq!(metadata.factors.len(), MAX_MAIN_FACTORS_PER_BACKUP);

        // Adding one more distinct factor is rejected.
        let over_limit_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "sub_over_limit".to_string(),
                masked_email: "over_limit****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        let result = backup_storage
            .add_factor(&test_backup_id, over_limit_factor, None)
            .await;
        assert!(result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::NotInserted(BackupManagerError::TooManyFactors { limit }) => {
                assert_eq!(limit, MAX_MAIN_FACTORS_PER_BACKUP);
            }
            other => panic!("Expected NotInserted(TooManyFactors), got {other:?}"),
        }

        // The rejected factor was not persisted.
        let stored = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");
        assert_eq!(stored.metadata.factors.len(), MAX_MAIN_FACTORS_PER_BACKUP);
    }

    #[tokio::test]
    async fn test_add_sync_factor_enforces_max_limit() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Seed the backup one sync factor below the limit.
        let test_backup_id = gen_backup_id();
        let sync_factors: Vec<Factor> = (0..MAX_SYNC_FACTORS_PER_BACKUP - 1)
            .map(|i| Factor::new_ec_keypair(format!("public-key-{i}")))
            .collect();
        backup_storage
            .create(
                vec![1, 2, 3, 4, 5].into(),
                &BackupMetadata {
                    id: test_backup_id.clone(),
                    factors: vec![],
                    sync_factors,
                    keys: vec![],
                    manifest_hash: hex::encode([1u8; 32]),
                    archive_id: None,
                },
            )
            .await
            .unwrap();

        // Adding the sync factor that brings the backup up to the limit succeeds.
        backup_storage
            .add_sync_factor(
                &test_backup_id,
                Factor::new_ec_keypair("public-key-at-limit".to_string()),
                None,
            )
            .await
            .into_result()
            .unwrap();

        // Adding one more distinct sync factor is rejected.
        let result = backup_storage
            .add_sync_factor(
                &test_backup_id,
                Factor::new_ec_keypair("public-key-over-limit".to_string()),
                None,
            )
            .await;
        assert!(result.should_rollback_lookup());
        match result {
            FactorMetadataWrite::NotInserted(BackupManagerError::TooManyFactors { limit }) => {
                assert_eq!(limit, MAX_SYNC_FACTORS_PER_BACKUP);
            }
            other => panic!("Expected NotInserted(TooManyFactors), got {other:?}"),
        }

        // The rejected sync factor was not persisted.
        let stored = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");
        assert_eq!(
            stored.metadata.sync_factors.len(),
            MAX_SYNC_FACTORS_PER_BACKUP
        );
    }

    #[tokio::test]
    async fn test_remove_factor() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Create a test backup with two factors
        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let factor1 = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "12345".to_string(),
                masked_email: "t****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        let factor2 = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "67890".to_string(),
                masked_email: "t2****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        let initial_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![factor1.clone(), factor2.clone()],
            sync_factors: vec![],
            keys: vec![],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };
        backup_storage
            .create(test_backup_data.clone().into(), &initial_metadata)
            .await
            .unwrap();

        // Remove the first factor
        backup_storage
            .remove_factor(&test_backup_id, &factor1.id, None)
            .await
            .unwrap();

        // Get the updated metadata and verify the factor was removed
        let updated_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");

        assert_eq!(updated_backup.metadata.factors.len(), 1);
        assert_eq!(updated_backup.metadata.factors[0].id, factor2.id);

        // Try to remove a non-existent factor - should fail with FactorNotFound
        let result = backup_storage
            .remove_factor(&test_backup_id, "non_existent_factor", None)
            .await;
        assert!(result.is_err());
        match result {
            Err(BackupManagerError::FactorNotFound) => {}
            _ => panic!("Expected FactorNotFound"),
        }

        // Remove the last factor - should delete the backup
        backup_storage
            .remove_factor(&test_backup_id, &factor2.id, None)
            .await
            .unwrap();

        // Verify the backup was deleted
        let result = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap();
        assert!(result.is_none());
    }

    /// OIDC factors (Google or Apple for example) share the same underlying backup encryption key stored in Turnkey,
    /// when removing one of the factors it's important to verify that the backup encryption key is not removed if there is another
    /// OIDC factor remaining. Otherwise, even though the user will be able to authenticate to the backup remote services, they won't
    /// be able to actually decrypt their backup.
    #[tokio::test]
    async fn test_cannot_remove_turnkey_key_with_oidc_factor_remaining() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Create a test backup with two OIDC factors and one Turnkey key
        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let turnkey_key = BackupEncryptionKey::Turnkey {
            encrypted_key: "TURNKEY_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };

        let google_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "12345".to_string(),
                masked_email: "t****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );

        let apple_factor = Factor::new_oidc_account(
            OidcAccountKind::Apple {
                sub: "67890".to_string(),
                masked_email: "t2****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );

        let initial_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![google_factor.clone(), apple_factor.clone()],
            sync_factors: vec![],
            keys: vec![turnkey_key.clone()],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        backup_storage
            .create(test_backup_data.clone().into(), &initial_metadata)
            .await
            .unwrap();

        // Try to remove the first OIDC factor and the Turnkey key while another OIDC factor remains
        // This should fail because the remaining OIDC factor needs the Turnkey key
        let result = backup_storage
            .remove_factor(&test_backup_id, &google_factor.id, Some(&turnkey_key))
            .await;

        assert!(result.is_err());
        match result {
            Err(BackupManagerError::FactorOrphanedFromEncryptionKey) => {
                // Expected error - we cannot remove the Turnkey key while an OIDC factor remains
            }
            _ => panic!("Expected FactorOrphanedFromEncryptionKey"),
        }

        // Verify the backup still has both factors and the key
        let updated_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");

        assert_eq!(updated_backup.metadata.factors.len(), 2);
        assert_eq!(updated_backup.metadata.keys.len(), 1);
    }

    #[tokio::test]
    async fn test_only_one_encryption_key_per_type_allowed() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Create a test backup with one PRF key
        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let initial_prf_key = BackupEncryptionKey::Prf {
            encrypted_key: "INITIAL_PRF_KEY".to_string(),
        };
        let initial_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![],
            sync_factors: vec![],
            keys: vec![initial_prf_key],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        backup_storage
            .create(test_backup_data.clone().into(), &initial_metadata)
            .await
            .unwrap();

        // Try to add a factor with another PRF key - should fail
        let new_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "12345".to_string(),
                masked_email: "t****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );

        let duplicate_prf_key = BackupEncryptionKey::Prf {
            encrypted_key: "DUPLICATE_PRF_KEY".to_string(),
        };

        let result = backup_storage
            .add_factor(&test_backup_id, new_factor.clone(), Some(duplicate_prf_key))
            .await
            .into_result();

        assert!(result.is_err());
        match result {
            Err(BackupManagerError::OnlyOneEncryptionKeyPerTypeAllowed) => {
                // Expected error - cannot add a second PRF key
            }
            _ => panic!("Expected OnlyOneEncryptionKeyPerTypeAllowed"),
        }

        // Verify that adding a different type of key is allowed
        let turnkey_key = BackupEncryptionKey::Turnkey {
            encrypted_key: "TURNKEY_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };

        let result = backup_storage
            .add_factor(&test_backup_id, new_factor.clone(), Some(turnkey_key))
            .await
            .into_result();

        assert!(result.is_ok());

        // Verify the backup now has both PRF and Turnkey keys
        let updated_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");

        assert_eq!(updated_backup.metadata.keys.len(), 2);
        assert!(updated_backup
            .metadata
            .keys
            .iter()
            .any(|k| matches!(k, BackupEncryptionKey::Prf { .. })));
        assert!(updated_backup
            .metadata
            .keys
            .iter()
            .any(|k| matches!(k, BackupEncryptionKey::Turnkey { .. })));
    }

    #[tokio::test]
    async fn test_can_remove_turnkey_key_when_last_oidc_factor_removed() {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        // Create a test backup with one OIDC factor, one Passkey factor, and both Turnkey and PRF keys
        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];

        let turnkey_key = BackupEncryptionKey::Turnkey {
            encrypted_key: "TURNKEY_KEY".to_string(),
            turnkey_account_id: "org_123".to_string(),
            turnkey_user_id: "user_456".to_string(),
            turnkey_private_key_id: "key_789".to_string(),
        };

        let prf_key = BackupEncryptionKey::Prf {
            encrypted_key: "PRF_KEY".to_string(),
        };

        let google_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "12345".to_string(),
                masked_email: "t****@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );

        let test_webauthn_credential = json!({
          "cred": {
            "cred_id": "g967rT-WLv033gKWfMVpfg",
            "cred": {
              "type_": "ES256",
              "key": {
                "EC_EC2": {
                  "curve": "SECP256R1",
                  "x": "JXxTIZGm00nLcAreAWVdxNRaXTtLHn574LZN54Ua9oU",
                  "y": "Excf9w7v519SL8eHA9H5n4V8BcheP59Jz9sHyWs3oDM"
                }
              }
            },
            "counter": 0,
            "transports": null,
            "user_verified": true,
            "backup_eligible": true,
            "backup_state": true,
            "registration_policy": "required",
            "extensions": {
              "cred_protect": "Ignored",
              "hmac_create_secret": "NotRequested",
              "appid": "NotRequested",
              "cred_props": "Ignored"
            },
            "attestation": {
              "data": "None",
              "metadata": "None"
            },
            "attestation_format": "none"
          }
        });

        let passkey_factor = Factor {
            id: Uuid::new_v4().to_string(),
            kind: FactorKind::Passkey {
                webauthn_credential: serde_json::from_value(test_webauthn_credential).unwrap(),
                registration: json!({}),
                label: "Passkey".to_string(),
            },
            created_at: DateTime::default(),
        };

        let initial_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![google_factor.clone(), passkey_factor.clone()],
            sync_factors: vec![],
            keys: vec![turnkey_key.clone(), prf_key.clone()],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        backup_storage
            .create(test_backup_data.clone().into(), &initial_metadata)
            .await
            .unwrap();

        // Remove the last OIDC factor along with the Turnkey key
        // This should succeed because no OIDC factors will remain
        let result = backup_storage
            .remove_factor(&test_backup_id, &google_factor.id, Some(&turnkey_key))
            .await;

        assert!(result.is_ok());
        assert!(matches!(
            result.unwrap(),
            DeletionResult::OnlyFactorDeleted(_)
        ));

        // Verify the backup now has only the Passkey factor and PRF key
        let updated_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");

        assert_eq!(updated_backup.metadata.factors.len(), 1);
        assert_eq!(updated_backup.metadata.factors[0].id, passkey_factor.id);
        assert_eq!(updated_backup.metadata.keys.len(), 1);
        match &updated_backup.metadata.keys[0] {
            BackupEncryptionKey::Prf { .. } => {
                // Expected - only PRF key should remain
            }
            _ => panic!("Expected only PRF key to remain"),
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn test_sse_encryption_with_localstack() {
        dotenvy::from_filename(".env.example").unwrap();

        let kms_key_id =
            "arn:aws:kms:us-east-1:000000000000:key/00000000-f510-7227-9b63-da8e18607616";
        std::env::set_var("BACKUP_S3_BUCKET_KMS_KEY_ARN", kms_key_id);
        let environment = Environment::development(None);
        let kms_client = aws_sdk_kms::Client::new(&environment.aws_config().await);

        kms_client
            .enable_key()
            .key_id(kms_key_id)
            .send()
            .await
            .unwrap();

        let s3_client = Arc::new(S3Client::from_conf(environment.s3_client_config().await));
        let backup_storage = BackupStorage::new(environment, s3_client.clone());

        let test_backup_id = gen_backup_id();
        let test_backup_data = vec![1, 2, 3, 4, 5];
        let test_metadata = BackupMetadata {
            id: test_backup_id.clone(),
            factors: vec![],
            sync_factors: vec![],
            keys: vec![],
            manifest_hash: hex::encode([1u8; 32]),
            archive_id: None,
        };

        // Test 1: Create backup with SSE-KMS
        backup_storage
            .create(test_backup_data.clone().into(), &test_metadata)
            .await
            .unwrap();

        let (stored_metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .unwrap();
        // Verify the object is encrypted with SSE-KMS
        let head_result = s3_client
            .head_object()
            .bucket(environment.s3_bucket())
            .key(get_backup_key(
                &stored_metadata.id,
                stored_metadata.archive_id.as_deref(),
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(
            head_result.server_side_encryption(),
            Some(&aws_sdk_s3::types::ServerSideEncryption::AwsKms)
        );
        assert_eq!(head_result.ssekms_key_id(), Some(kms_key_id));

        // Test 2: Get backup with SSE-KMS (should succeed with correct key)
        let found_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");
        assert_eq!(found_backup.backup, test_backup_data);
        assert_eq!(found_backup.metadata.exported(), test_metadata.exported());

        // Test 3: Get metadata with SSE-KMS
        let (metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Metadata not found");
        assert_eq!(metadata.exported(), test_metadata.exported());

        // Test 4: Update backup with SSE-KMS
        let updated_backup_data = vec![6, 7, 8, 9, 10];
        backup_storage
            .update_backup(
                &test_backup_id,
                updated_backup_data.clone().into(),
                hex::encode([1u8; 32]),
                hex::encode([2u8; 32]),
            )
            .await
            .unwrap();

        let found_backup = backup_storage
            .get_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Backup not found");
        assert_eq!(found_backup.backup, updated_backup_data);
        assert_eq!(found_backup.metadata.manifest_hash, hex::encode([2u8; 32]));

        // Test 5: Add factor with SSE-KMS
        let new_factor = Factor::new_oidc_account(
            OidcAccountKind::Google {
                sub: "12345".to_string(),
                masked_email: "test@example.com".to_string(),
            },
            "turnkey_provider_id".to_string(),
        );
        backup_storage
            .add_factor(&test_backup_id, new_factor.clone(), None)
            .await
            .into_result()
            .unwrap();

        let (metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Metadata not found");
        assert_eq!(metadata.factors.len(), 1);

        // Test 6: Add sync factor with SSE-KMS
        let sync_factor = Factor::new_ec_keypair("public-key".to_string());
        backup_storage
            .add_sync_factor(&test_backup_id, sync_factor.clone(), None)
            .await
            .into_result()
            .unwrap();

        let (metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Metadata not found");
        assert_eq!(metadata.sync_factors.len(), 1);

        // Test 7: Remove sync factor with SSE-KMS
        backup_storage
            .remove_sync_factor(&test_backup_id, &sync_factor.id)
            .await
            .unwrap();

        let (metadata, _) = backup_storage
            .get_metadata_by_backup_id(&test_backup_id)
            .await
            .unwrap()
            .expect("Metadata not found");
        assert_eq!(metadata.sync_factors.len(), 0);

        // Test 8: Head object with SSE-KMS
        let exists = backup_storage
            .does_backup_exist(&test_backup_id)
            .await
            .unwrap();
        assert!(exists);

        // Test 9: Verify encryption is applied to all objects
        let metadata_head_result = s3_client
            .head_object()
            .bucket(environment.s3_bucket())
            .key(get_metadata_key(&test_backup_id))
            .send()
            .await
            .unwrap();
        assert_eq!(
            metadata_head_result.server_side_encryption(),
            Some(&aws_sdk_s3::types::ServerSideEncryption::AwsKms)
        );
        assert_eq!(metadata_head_result.ssekms_key_id(), Some(kms_key_id));
    }

    async fn storage() -> (BackupStorage, S3Client, Environment) {
        dotenvy::from_filename(".env.example").unwrap();
        let environment = Environment::development(None);
        let client = S3Client::from_conf(environment.s3_client_config().await);
        let storage = BackupStorage::new(environment, Arc::new(client.clone()));
        (storage, client, environment)
    }

    fn metadata() -> BackupMetadata {
        BackupMetadata {
            id: gen_backup_id(),
            factors: vec![],
            sync_factors: vec![],
            keys: vec![],
            manifest_hash: "01".repeat(32),
            archive_id: None,
        }
    }

    #[tokio::test]
    async fn legacy_backup_sync_deletes_the_legacy_archive() {
        let (storage, client, environment) = storage().await;
        let original = metadata();
        for (key, body) in [
            (format!("{}/backup", original.id), b"old".to_vec()),
            (
                format!("{}/metadata", original.id),
                serde_json::to_vec(&original).unwrap(),
            ),
        ] {
            client
                .put_object()
                .bucket(environment.s3_bucket())
                .key(key)
                .body(ByteStream::from(body))
                .send()
                .await
                .unwrap();
        }

        storage
            .update_backup(
                &original.id,
                b"new".to_vec().into(),
                "01".repeat(32),
                "02".repeat(32),
            )
            .await
            .unwrap();
        let committed = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(committed.backup, b"new");
        assert_eq!(committed.metadata.manifest_hash, "02".repeat(32));
        assert!(committed.metadata.archive_id.is_some());
        let Err(BackupManagerError::BackupChangedDuringRead) =
            storage.get_backup_by_metadata(&original).await
        else {
            panic!("the legacy archive must be gone after a sync");
        };
        assert!(serde_json::to_value(committed.metadata.exported())
            .unwrap()
            .get("archiveId")
            .is_none());

        let factor = Factor::new_ec_keypair("new-sync-key".into());
        storage
            .add_sync_factor(&original.id, factor.clone(), None)
            .await
            .into_result()
            .unwrap();
        storage
            .remove_sync_factor(&original.id, &factor.id)
            .await
            .unwrap();
        let after = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.backup, committed.backup);
        assert_eq!(after.metadata.archive_id, committed.metadata.archive_id);
        assert_eq!(
            after.metadata.manifest_hash,
            committed.metadata.manifest_hash
        );
    }

    #[tokio::test]
    async fn concurrent_syncs_publish_one_matching_archive_and_hash() {
        let (storage, _, _) = storage().await;
        let original = metadata();
        storage
            .create(b"old".to_vec().into(), &original)
            .await
            .unwrap();
        let snapshot = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        let (first, second) = tokio::join!(
            storage.update_backup(
                &original.id,
                b"first".to_vec().into(),
                "01".repeat(32),
                "02".repeat(32)
            ),
            storage.update_backup(
                &original.id,
                b"second".to_vec().into(),
                "01".repeat(32),
                "03".repeat(32)
            ),
        );
        assert_ne!(first.is_ok(), second.is_ok());
        let (bytes, hash, loser) = if first.is_ok() {
            (b"first".as_slice(), "02".repeat(32), second)
        } else {
            (b"second".as_slice(), "03".repeat(32), first)
        };
        let Err(BackupManagerError::ManifestHashMismatch) = loser else {
            panic!("losing sync must report a conflict");
        };
        let committed = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(committed.backup, bytes);
        assert_eq!(committed.metadata.manifest_hash, hash);
        let Err(BackupManagerError::BackupChangedDuringRead) =
            storage.get_backup_by_metadata(&snapshot.metadata).await
        else {
            panic!("the replaced archive must be gone after a sync");
        };
    }

    #[tokio::test]
    async fn archive_ids_are_uuid_v7() {
        let (storage, _, _) = storage().await;
        let original = metadata();
        storage
            .create(b"old".to_vec().into(), &original)
            .await
            .unwrap();
        let archive_id = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap()
            .metadata
            .archive_id
            .unwrap();
        let uuid = Uuid::parse_str(archive_id.strip_prefix("archive_").unwrap()).unwrap();
        assert_eq!(uuid.get_version(), Some(uuid::Version::SortRand));
    }

    #[tokio::test]
    async fn concurrent_creation_publishes_only_one_backup() {
        let (storage, _, _) = storage().await;
        let first = metadata();
        let mut second = first.clone();
        second.manifest_hash = "02".repeat(32);
        let (first_result, second_result) = tokio::join!(
            storage.create(b"first".to_vec().into(), &first),
            storage.create(b"second".to_vec().into(), &second),
        );
        assert_ne!(first_result.is_ok(), second_result.is_ok());
        let committed = storage.get_by_backup_id(&first.id).await.unwrap().unwrap();
        let (bytes, hash) = if first_result.is_ok() {
            (b"first".as_slice(), first.manifest_hash)
        } else {
            (b"second".as_slice(), second.manifest_hash)
        };
        assert_eq!(committed.backup, bytes);
        assert_eq!(committed.metadata.manifest_hash, hash);
    }

    #[tokio::test]
    async fn orphaned_upload_does_not_reserve_an_account() {
        let (storage, client, environment) = storage().await;
        let original = metadata();
        for key in [
            format!("{}/backup", original.id),
            format!(
                "{}/backups/archive_{}",
                original.id,
                Uuid::new_v4().simple()
            ),
        ] {
            client
                .put_object()
                .bucket(environment.s3_bucket())
                .key(key)
                .body(ByteStream::from_static(b"unpublished"))
                .send()
                .await
                .unwrap();
        }
        assert!(!storage.does_backup_exist(&original.id).await.unwrap());
        storage
            .create(b"new".to_vec().into(), &original)
            .await
            .unwrap();
        let committed = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(committed.backup, b"new");
        assert_eq!(committed.metadata.manifest_hash, original.manifest_hash);
    }

    #[tokio::test]
    async fn concurrent_factor_write_and_sync_preserve_the_selected_archive() {
        let (storage, _, _) = storage().await;
        let original = metadata();
        storage
            .create(b"old".to_vec().into(), &original)
            .await
            .unwrap();
        let factor = Factor::new_ec_keypair("concurrent-sync-key".into());
        let (sync, addition) = tokio::join!(
            storage.update_backup(
                &original.id,
                b"new".to_vec().into(),
                "01".repeat(32),
                "02".repeat(32)
            ),
            storage.add_sync_factor(&original.id, factor.clone(), None),
        );
        let addition = addition.into_result();
        assert!(sync.is_ok() || addition.is_ok());
        let committed = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        let (bytes, hash) = if sync.is_ok() {
            (b"new".as_slice(), "02".repeat(32))
        } else {
            (b"old".as_slice(), "01".repeat(32))
        };
        assert_eq!(committed.backup, bytes);
        assert_eq!(committed.metadata.manifest_hash, hash);
        assert_eq!(
            committed.metadata.sync_factors.contains(&factor),
            addition.is_ok()
        );
    }

    #[tokio::test]
    async fn deletion_removes_the_metadata_and_every_archive() {
        let (storage, client, environment) = storage().await;
        let original = metadata();
        storage
            .create(b"old".to_vec().into(), &original)
            .await
            .unwrap();
        let snapshot = storage
            .get_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        for key in [
            get_backup_key(&original.id, None),
            get_backup_key(&original.id, Some("archive_unpublished")),
        ] {
            client
                .put_object()
                .bucket(environment.s3_bucket())
                .key(key)
                .body(ByteStream::from_static(b"leftover"))
                .send()
                .await
                .unwrap();
        }

        storage.delete_backup(&original.id).await.unwrap();

        let remaining = client
            .list_objects_v2()
            .bucket(environment.s3_bucket())
            .prefix(format!("{}/", original.id))
            .send()
            .await
            .unwrap();
        assert!(remaining.contents().is_empty());
        let Err(BackupManagerError::BackupChangedDuringRead) =
            storage.get_backup_by_metadata(&snapshot.metadata).await
        else {
            panic!("a read racing the deletion must report the change");
        };
    }

    #[tokio::test]
    async fn missing_archive_under_unchanged_metadata_reads_as_none() {
        let (storage, client, environment) = storage().await;
        let original = metadata();
        storage
            .create(b"old".to_vec().into(), &original)
            .await
            .unwrap();
        let (current, _) = storage
            .get_metadata_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();
        client
            .delete_object()
            .bucket(environment.s3_bucket())
            .key(get_backup_key(&original.id, current.archive_id.as_deref()))
            .send()
            .await
            .unwrap();

        assert!(storage
            .get_backup_by_metadata(&current)
            .await
            .unwrap()
            .is_none());
    }

    async fn mock_storage(server: &mockito::Server) -> BackupStorage {
        let environment = Environment::development(None);
        let config = environment
            .s3_client_config()
            .await
            .to_builder()
            .endpoint_url(server.url())
            .retry_config(RetryConfig::disabled())
            .build();
        BackupStorage::new(environment, Arc::new(S3Client::from_conf(config)))
    }

    async fn failing_archive_listing(server: &mut mockito::Server) -> mockito::Mock {
        server
            .mock("GET", Matcher::Regex("^/backup-service-bucket/?$".into()))
            .match_query(Matcher::Regex("list-type=2".into()))
            .with_status(503)
            .with_body("<Error><Code>ServiceUnavailable</Code></Error>")
            .create_async()
            .await
    }

    async fn archive_listing(server: &mut mockito::Server, keys: &[String]) -> mockito::Mock {
        let mut contents = String::new();
        for key in keys {
            contents.push_str("<Contents><Key>");
            contents.push_str(key);
            contents.push_str("</Key></Contents>");
        }
        server
            .mock("GET", Matcher::Regex("^/backup-service-bucket/?$".into()))
            .match_query(Matcher::Regex("list-type=2".into()))
            .with_body(format!(
                "<ListBucketResult><Name>backup-service-bucket</Name><KeyCount>{}</KeyCount>\
                 <IsTruncated>false</IsTruncated>{contents}</ListBucketResult>",
                keys.len()
            ))
            .create_async()
            .await
    }

    fn archive_deletion(server: &mut mockito::Server) -> mockito::Mock {
        server
            .mock("POST", Matcher::Regex("^/backup-service-bucket/?$".into()))
            .match_query(Matcher::Regex("delete".into()))
    }

    #[tokio::test]
    async fn archive_cleanup_deletes_all_but_the_kept_key_and_reports_refusals() {
        let mut server = mockito::Server::new_async().await;
        let storage = mock_storage(&server).await;
        let id = gen_backup_id();
        let (old, kept) = (
            get_backup_key(&id, Some("archive_old")),
            get_backup_key(&id, Some("archive_kept")),
        );
        let listing = archive_listing(&mut server, &[old.clone(), kept.clone()]).await;
        let (deleted, spared) = (old.clone(), kept.clone());
        let deletion = archive_deletion(&mut server)
            .match_request(move |request| {
                let body = request.utf8_lossy_body().unwrap_or_default();
                body.contains(&deleted) && !body.contains(&spared)
            })
            .with_body(format!(
                "<DeleteResult><Error><Key>{old}</Key><Code>AccessDenied</Code>\
                 <Message>Access Denied</Message></Error></DeleteResult>"
            ))
            .create_async()
            .await;

        let error = storage.delete_archives(&id, Some(&kept)).await.unwrap_err();
        assert!(error.to_string().contains("AccessDenied"), "{error}");
        listing.assert_async().await;
        deletion.assert_async().await;
    }

    #[tokio::test]
    async fn deletion_succeeds_once_metadata_is_gone_even_if_archives_remain() {
        let mut server = mockito::Server::new_async().await;
        let storage = mock_storage(&server).await;
        let id = gen_backup_id();
        let metadata = server
            .mock(
                "DELETE",
                format!("/backup-service-bucket/{id}/metadata").as_str(),
            )
            .match_query(Matcher::Any)
            .with_status(204)
            .create_async()
            .await;
        let listing = failing_archive_listing(&mut server).await;

        assert_eq!(
            storage.delete_backup(&id).await.unwrap(),
            DeletionResult::BackupDeleted
        );
        metadata.assert_async().await;
        listing.assert_async().await;
    }

    #[tokio::test]
    async fn sync_succeeds_once_published_even_if_old_archives_remain() {
        let mut server = mockito::Server::new_async().await;
        let storage = mock_storage(&server).await;
        let original = metadata();
        let path = format!("/backup-service-bucket/{}/metadata", original.id);
        let read = server
            .mock("GET", path.as_str())
            .match_query(Matcher::Any)
            .with_header("etag", "\"original\"")
            .with_body(serde_json::to_vec(&original).unwrap())
            .create_async()
            .await;
        let upload = server
            .mock(
                "PUT",
                Matcher::Regex(format!(
                    "^/backup-service-bucket/{}/backups/archive_[0-9a-f]{{32}}$",
                    original.id
                )),
            )
            .match_query(Matcher::Any)
            .create_async()
            .await;
        let publish = server
            .mock("PUT", path.as_str())
            .match_query(Matcher::Any)
            .match_header("if-match", "\"original\"")
            .create_async()
            .await;
        let listing = archive_listing(&mut server, &[get_backup_key(&original.id, None)]).await;
        let deletion = archive_deletion(&mut server)
            .with_status(503)
            .with_body("<Error><Code>ServiceUnavailable</Code></Error>")
            .create_async()
            .await;

        storage
            .update_backup(
                &original.id,
                b"new".to_vec().into(),
                "01".repeat(32),
                "02".repeat(32),
            )
            .await
            .unwrap();
        for mock in [read, upload, publish, listing, deletion] {
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn failed_upload_or_metadata_commit_keeps_the_published_backup() {
        let (storage, _, environment) = storage().await;
        let original = metadata();
        storage
            .create(b"old".to_vec().into(), &original)
            .await
            .unwrap();
        let (snapshot, etag) = storage
            .get_metadata_by_backup_id(&original.id)
            .await
            .unwrap()
            .unwrap();

        for (upload_status, commit_status) in
            [(503, 200), (200, 412), (200, 409), (200, 404), (200, 503)]
        {
            let mut server = mockito::Server::new_async().await;
            let faulty = mock_storage(&server).await;
            let path = format!("/{}/{}/metadata", environment.s3_bucket(), original.id);
            let read = server
                .mock("GET", path.as_str())
                .match_query(Matcher::Any)
                .with_header("etag", etag.as_ref().unwrap())
                .with_body(serde_json::to_vec(&snapshot).unwrap())
                .create_async()
                .await;
            let upload = server
                .mock(
                    "PUT",
                    Matcher::Regex(format!(
                        "^/{}/{}/backups/archive_[0-9a-f]{{32}}$",
                        environment.s3_bucket(),
                        original.id
                    )),
                )
                .match_header("if-none-match", "*")
                .match_query(Matcher::Any)
                .with_status(upload_status)
                .with_body(if upload_status == 200 {
                    ""
                } else {
                    "<Error><Code>ServiceUnavailable</Code></Error>"
                })
                .create_async()
                .await;
            let commit = server
                .mock("PUT", path.as_str())
                .match_query(Matcher::Any)
                .match_header("if-match", etag.as_ref().unwrap().as_str())
                .with_status(commit_status)
                .with_body(if commit_status == 404 {
                    "<Error><Code>NoSuchKey</Code></Error>"
                } else {
                    "<Error><Code>PreconditionFailed</Code></Error>"
                })
                .expect(usize::from(upload_status == 200))
                .create_async()
                .await;
            let cleanup = server
                .mock("GET", Matcher::Regex("^/backup-service-bucket/?$".into()))
                .match_query(Matcher::Regex("list-type=2".into()))
                .expect(0)
                .create_async()
                .await;

            let result = faulty
                .update_backup(
                    &original.id,
                    b"new".to_vec().into(),
                    "01".repeat(32),
                    "02".repeat(32),
                )
                .await;
            let error = ErrorResponse::from(result.unwrap_err());
            let expected = if commit_status == 404 {
                ErrorCode::BackupNotFound
            } else if commit_status == 409 || commit_status == 412 {
                ErrorCode::ManifestHashMismatch
            } else {
                ErrorCode::InternalServerError
            };
            assert_eq!(error.code(), &expected);
            read.assert_async().await;
            upload.assert_async().await;
            commit.assert_async().await;
            cleanup.assert_async().await;
            let committed = storage
                .get_by_backup_id(&original.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(committed.backup, b"old");
            assert_eq!(committed.metadata, snapshot);
        }
    }
}
