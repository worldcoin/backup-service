#![allow(clippy::result_large_err)]

use std::sync::Arc;

use chrono::{NaiveDate, Utc};
use openidconnect::core::CoreIdTokenClaims;
use tracing::Instrument;

use webauthn_rs::prelude::{
    DiscoverableAuthentication, DiscoverableKey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, WebauthnError,
};

use crate::backup_metadata::{BackupMetadata, Factor, FactorKind, OidcAccountKind};
use crate::backup_storage::BackupManagerError;
use crate::challenge_manager::{ChallengeManagerError, ChallengeType};
use crate::environment::Environment;
use crate::factor_lookup::FactorLookupError;
use crate::mask_email;
use crate::oidc_token_verifier::{
    get_and_validate_apple_client_id, OidcTokenVerifier, OidcTokenVerifierError,
};
use crate::redis_cache::{RedisCacheError, RedisLockGuard};
use crate::verify_signature::{verify_signature, VerifySignatureError};
use crate::webauthn::TryFromValue;
use crate::{
    backup_storage::BackupStorage,
    challenge_manager::{ChallengeContext, ChallengeManager},
    factor_lookup::{
        factor_lookup_mutate_lock_id, FactorLookup, FactorToLookup, LookupRecord, ReadConsistency,
        FACTOR_LOOKUP_MUTATE_LOCK_PREFIX, FACTOR_LOOKUP_MUTATE_LOCK_TTL_SECS,
    },
    redis_cache::RedisCacheManager,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use types::{Authorization, FactorScope, OidcToken};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// Very rare case where a backup ID is resolved from the provided factor, but the backup does not actually exist.
    #[error("backup_missing")]
    BackupMissing,

    /// The backup ID cannot be determined from the provided factor (from the `FactorLookup` reverse lookup). A backup may or may not exist.
    #[error("backup_untraceable")]
    BackupUntraceable,

    /// Only returned when the client provides an explicit backup ID to lookup and the backup does not exist.
    #[error("backup_does_not_exist")]
    BackupDoesNotExist,

    /// Only returned when the client provides an explicit backup ID to lookup and the provided ID does not match the ID from the factor lookup.
    #[error("backup_id_mismatch")]
    BackupIdMismatch,

    #[error("factor_not_found")]
    FactorNotFound,
    #[error("invalid_authorization_type")]
    InvalidAuthorizationType,
    #[error("invalid_challenge_context")]
    InvalidChallengeContext,
    #[error("invalid_sync_factor_type")]
    InvalidSyncFactorType,
    #[error("missing_turnkey_provider_id")]
    MissingTurnkeyProviderId,
    #[error("webauthn_invalid_payload")]
    WebauthnInvalidPayload,

    #[error("webauthn_prf_results_not_allowed")]
    WebauthnPrfResultsNotAllowed,

    /// Error serializing/deserializing a passkey credential where it has already been previously verified.
    /// This is a server error and should be fixed.
    #[error("Passkey serialization error: {err}")]
    PasskeySerializationError { err: String },

    /// The provided factor was found in the `FactorLookup` but is no longer authorized for the backup
    /// (metadata is the source of truth). Stale lookup rows are deleted when this is detected.
    #[error("unauthorized_factor")]
    UnauthorizedFactor,

    #[error("missing_email")]
    MissingEmail,
    #[error(transparent)]
    FactorLookupError(#[from] FactorLookupError),
    #[error(transparent)]
    ChallengeManagerError(#[from] ChallengeManagerError),
    #[error(transparent)]
    RedisCacheError(#[from] RedisCacheError),
    #[error(transparent)]
    BackupManagerError(#[from] BackupManagerError),
    #[error(transparent)]
    OidcTokenVerifierError(#[from] OidcTokenVerifierError),
    #[error(transparent)]
    VerifySignatureError(#[from] VerifySignatureError),
    #[error(transparent)]
    WebauthnError(#[from] WebauthnError),
}

#[derive(Debug)]
pub struct ValidationResult {
    pub factor: Factor,
    pub factor_to_lookup: FactorToLookup,
}

pub struct AuthenticationResult<Lock = RedisLockGuard> {
    pub backup_id: String,
    pub backup_metadata: BackupMetadata,
    pub oidc_session: Option<VerifiedOidcSession>,
    pub account_lock: Lock,
}

/// Authentication that ran without the account lock; see [`AuthHandler::verify_without_lock`].
pub struct Unlocked;

/// Takes the account lock, or not, before authentication reads metadata.
trait AccountGuard: Sized {
    async fn acquire(cache: &RedisCacheManager, backup_id: &str) -> Result<Self, AuthError>;
}

impl AccountGuard for RedisLockGuard {
    async fn acquire(cache: &RedisCacheManager, backup_id: &str) -> Result<Self, AuthError> {
        Ok(cache.lock_backup(backup_id).await?)
    }
}

impl AccountGuard for Unlocked {
    async fn acquire(_: &RedisCacheManager, _: &str) -> Result<Self, AuthError> {
        Ok(Self)
    }
}

/// Proof of OIDC authentication, consumed when validating the second factor in the same request.
pub struct VerifiedOidcSession {
    token: OidcToken,
    public_key: String,
    claims: CoreIdTokenClaims,
}

impl VerifiedOidcSession {
    fn into_claims_for(
        self,
        token: &OidcToken,
        public_key: &str,
        environment: &Environment,
    ) -> Result<Option<CoreIdTokenClaims>, OidcTokenVerifierError> {
        if self.public_key != public_key {
            return Ok(None);
        }
        let same_token = match (&self.token, token) {
            (OidcToken::Google { token: existing }, OidcToken::Google { token: new }) => {
                existing == new
            }
            (
                OidcToken::Apple {
                    token: existing, ..
                },
                OidcToken::Apple { token: new, aud },
            ) if existing == new => {
                let client_id = get_and_validate_apple_client_id(environment, aud.as_ref())?;
                if !self
                    .claims
                    .audiences()
                    .iter()
                    .any(|aud| aud.as_str() == client_id.as_str())
                {
                    return Err(OidcTokenVerifierError::TokenVerificationError);
                }
                true
            }
            (OidcToken::Apple { .. }, OidcToken::Apple { .. })
            | (OidcToken::Apple { .. }, OidcToken::Google { .. })
            | (OidcToken::Google { .. }, OidcToken::Apple { .. }) => false,
            _ => return Err(OidcTokenVerifierError::TokenVerificationError),
        };
        Ok(same_token.then_some(self.claims))
    }
}

/// Outcome of `AuthHandler::delete_stale_factor_lookup`, the garbage collector for
/// `FactorLookup` rows that no longer match backup metadata (the source of truth). `FactorLookup` is
/// only a convenience index and the two stores are written non-atomically, so this is the only
/// signal into how often — and how successfully — that drift actually gets cleaned up in production.
const FACTOR_LOOKUP_GC_METRIC: &str = "factor_lookup_gc_total";

#[derive(Clone)]
pub struct AuthHandler {
    backup_storage: Arc<BackupStorage>,
    redis_cache_manager: Arc<RedisCacheManager>,
    challenge_manager: Arc<ChallengeManager>,
    environment: Environment,
    factor_lookup: Arc<FactorLookup>,
    oidc_token_verifier: Arc<OidcTokenVerifier>,
}

impl AuthHandler {
    pub fn new(
        backup_storage: Arc<BackupStorage>,
        redis_cache_manager: Arc<RedisCacheManager>,
        challenge_manager: Arc<ChallengeManager>,
        environment: Environment,
        factor_lookup: Arc<FactorLookup>,
        oidc_token_verifier: Arc<OidcTokenVerifier>,
    ) -> Self {
        Self {
            backup_storage,
            redis_cache_manager,
            challenge_manager,
            environment,
            factor_lookup,
            oidc_token_verifier,
        }
    }

    /// Verifies a request is properly authenticated and authorized for the specific action being performed.
    /// The returned account lock is held from the metadata read onwards.
    ///
    /// # Errors
    /// - Returns an error if the challenge token is not properly authorized (e.g. using a `FactorScope` not supported for the action).
    /// - Returns an error if the request is not properly authenticated (which depends on the `Authorization` type).
    /// - Returns `Locked` if another request holds the account lock.
    pub async fn verify(
        self,
        authorization: &Authorization,
        expected_factor_scope: FactorScope,
        expected_challenge_context: ChallengeContext,
        challenge_token: String,
    ) -> Result<AuthenticationResult, AuthError> {
        self.authenticate(
            authorization,
            expected_factor_scope,
            expected_challenge_context,
            challenge_token,
        )
        .await
    }

    /// Like [`Self::verify`], without the account lock. Only for routes that read nothing but
    /// metadata, which needs no lock (see [`BackupStorage::get_metadata_by_backup_id`]). Routes
    /// that read archives or write anything must use [`Self::verify`].
    ///
    /// # Errors
    /// Same as [`Self::verify`], except it never returns `Locked`.
    pub async fn verify_without_lock(
        self,
        authorization: &Authorization,
        expected_factor_scope: FactorScope,
        expected_challenge_context: ChallengeContext,
        challenge_token: String,
    ) -> Result<AuthenticationResult<Unlocked>, AuthError> {
        self.authenticate(
            authorization,
            expected_factor_scope,
            expected_challenge_context,
            challenge_token,
        )
        .await
    }

    async fn authenticate<L: AccountGuard>(
        self,
        authorization: &Authorization,
        expected_factor_scope: FactorScope,
        expected_challenge_context: ChallengeContext,
        challenge_token: String,
    ) -> Result<AuthenticationResult<L>, AuthError> {
        // Step 1: Verify that the authorization type is supported
        // `ECKeyPair` is the only supported factor type for `Sync` scope, other factors are rejected.
        if expected_factor_scope == FactorScope::Sync {
            match authorization {
                Authorization::Passkey { .. } | Authorization::OidcAccount { .. } => {
                    return Err(AuthError::InvalidAuthorizationType);
                }
                Authorization::EcKeypair { .. } => {}
                _ => return Err(AuthError::InvalidAuthorizationType),
            }
        }

        // Step 2: Extract challenge token (ensures the server actually issued a challenge for the request being performed)
        let (challenge_token_payload, challenge_context) = self
            .challenge_manager
            .extract_token_payload(
                ChallengeType::try_from(authorization)?,
                challenge_token.clone(),
            )
            .await?;

        // Step 3: Verify the challenge context (i.e. the purpose of the challenge is correct)
        if challenge_context != expected_challenge_context {
            return Err(AuthError::InvalidChallengeContext);
        }

        // Step 4: Verify each specific `Authorization` type and retrieve the backup ID and metadata
        let mut oidc_session = None;
        let (backup_id, backup_metadata, account_lock) = match authorization {
            Authorization::Passkey { credential, .. } => {
                self.validate_passkey_authentication::<L>(
                    credential,
                    &challenge_token_payload,
                    expected_factor_scope,
                )
                .await?
            }
            Authorization::OidcAccount {
                oidc_token,
                public_key,
                signature,
            } => {
                let (backup_id, metadata, account_lock, session) = self
                    .validate_oidc_authentication::<L>(
                        oidc_token,
                        public_key,
                        signature,
                        &challenge_token_payload,
                        expected_factor_scope,
                    )
                    .await?;
                oidc_session = Some(session);
                (backup_id, metadata, account_lock)
            }
            Authorization::EcKeypair {
                public_key,
                signature,
            } => {
                self.authenticate_ec_keypair::<L>(
                    public_key,
                    signature,
                    &challenge_token_payload,
                    expected_factor_scope,
                )
                .await?
            }
            _ => return Err(AuthError::InvalidAuthorizationType),
        };

        // Step 5: Track the used challenge to prevent replay attacks. Done after taking the
        // lock, so a request turned away with 423 can retry with the same challenge.
        self.redis_cache_manager
            .use_challenge_token(challenge_token)
            .await?;

        Ok(AuthenticationResult {
            backup_id,
            backup_metadata,
            oidc_session,
            account_lock,
        })
    }

    async fn account_metadata<L: AccountGuard>(
        &self,
        backup_id: &str,
    ) -> Result<(Option<BackupMetadata>, L), AuthError> {
        let account_lock = L::acquire(&self.redis_cache_manager, backup_id).await?;
        // No `RedisLockGuard::run` check for auth's own steps: the lock was taken just now, in
        // this request, so it cannot have expired. Archive reads and writes check it later.
        // Boxed so the S3 read is not inlined into every handler future (clippy::large_futures).
        let metadata = Box::pin(self.backup_storage.get_metadata_by_backup_id(backup_id)).await?;
        Ok((metadata.map(|(metadata, _)| metadata), account_lock))
    }

    /// Validates ownership of a new main or sync factor.
    ///
    /// # Errors
    /// Rejects unsupported factors, invalid or replayed proofs, and failed dependency calls.
    pub async fn validate_factor_registration(
        &self,
        authorization: &Authorization,
        challenge_token: String,
        expected_challenge_context: ChallengeContext,
        turnkey_provider_id: Option<String>,
        is_sync_factor: bool,
        verified_oidc_session: Option<VerifiedOidcSession>,
    ) -> Result<ValidationResult, AuthError> {
        // Step 1: Verify that the authorization type is valid for the factor scope
        // Sync factors must be EC keypairs - passkeys and OIDC accounts are not allowed as sync factors
        if is_sync_factor {
            match authorization {
                Authorization::Passkey { .. } | Authorization::OidcAccount { .. } => {
                    tracing::info!(message = "Invalid sync factor type");
                    return Err(AuthError::InvalidSyncFactorType);
                }
                Authorization::EcKeypair { .. } => {}
                _ => return Err(AuthError::InvalidAuthorizationType),
            }
        }

        // Step 2: Extract and verify the challenge token
        // This ensures the challenge was issued by us and hasn't expired
        let (challenge_token_payload, challenge_context) = self
            .challenge_manager
            .extract_token_payload(
                ChallengeType::try_from(authorization)?,
                challenge_token.clone(),
            )
            .await?;

        // Step 3: Verify the challenge context matches what we expect
        // This ensures the challenge was issued for the correct purpose (Create, AddSyncFactor, etc.)
        if challenge_context != expected_challenge_context {
            return Err(AuthError::InvalidChallengeContext);
        }

        // Step 4: Validate the specific authorization type and create the factor
        // Each factor type has its own validation rules for registration
        let (factor, factor_to_lookup) = match authorization {
            Authorization::Passkey { credential, label } => self.validate_passkey_registration(
                credential,
                &challenge_token_payload,
                label.clone(),
            )?,
            Authorization::OidcAccount {
                oidc_token,
                public_key,
                signature,
            } => {
                self.validate_oidc_registration(
                    oidc_token,
                    public_key,
                    signature,
                    &challenge_token_payload,
                    turnkey_provider_id.ok_or_else(|| AuthError::MissingTurnkeyProviderId)?,
                    verified_oidc_session,
                )
                .await?
            }
            Authorization::EcKeypair {
                public_key,
                signature,
            } => Self::validate_ec_keypair_registration(
                public_key,
                signature,
                &challenge_token_payload,
            )?,
            _ => return Err(AuthError::InvalidAuthorizationType),
        };

        // Step 5: Mark the challenge token as used to prevent replay attacks
        // This ensures each challenge can only be used once
        self.redis_cache_manager
            .use_challenge_token(challenge_token)
            .await?;

        // Step 6: Return the validated factor and its lookup key
        // The caller will use these to store the factor in the backup metadata and lookup table
        Ok(ValidationResult {
            factor,
            factor_to_lookup,
        })
    }

    //------------------------------------------------------------------------------------------------
    // Internal: Passkey Validation
    //------------------------------------------------------------------------------------------------

    /// Validates a **new** passkey is valid for registration as a factor.
    ///
    /// To allow a new passkey to be registered, we check:
    /// - The trusted challenge token we issued is properly signed by the passkey following the `WebAuthn` spec.
    fn validate_passkey_registration(
        &self,
        credential: &serde_json::Value,
        challenge_token_payload: &[u8],
        label: String,
    ) -> Result<(Factor, FactorToLookup), AuthError> {
        let passkey_state: PasskeyRegistration = serde_json::from_slice(challenge_token_payload)
            .map_err(|err| AuthError::PasskeySerializationError {
                err: err.to_string(),
            })?;

        let user_provided_credential: RegisterPublicKeyCredential =
            serde_json::from_value(credential.clone()).map_err(|err| {
                tracing::info!(message = "Failed to deserialize passkey credential", error = ?err);
                AuthError::WebauthnInvalidPayload
            })?;

        let verified_passkey = self
            .environment
            .webauthn_config()
            .finish_passkey_registration(&user_provided_credential, &passkey_state)?;

        let credential_id = verified_passkey.cred_id().clone();
        let factor = Factor::new_passkey(
            verified_passkey,
            serde_json::to_value(credential.clone()).map_err(|err| {
                AuthError::PasskeySerializationError {
                    err: err.to_string(),
                }
            })?,
            label,
        );
        let factor_to_lookup = FactorToLookup::from_passkey(URL_SAFE_NO_PAD.encode(credential_id));

        Ok((factor, factor_to_lookup))
    }

    /// Validates an action is authenticated and authorized for an **existing** backup with a passkey.
    ///
    /// To allow an action to be performed, we check:
    /// - The trusted challenge token we issued is properly signed by the passkey following the `WebAuthn` spec.
    /// - The passkey is in the backup factors (by matching the credential ID).
    async fn validate_passkey_authentication<L: AccountGuard>(
        &self,
        credential: &serde_json::Value,
        challenge_token_payload: &[u8],
        expected_factor_scope: FactorScope,
    ) -> Result<(String, BackupMetadata, L), AuthError> {
        let passkey_state: DiscoverableAuthentication =
            serde_json::from_slice(challenge_token_payload).map_err(|err| {
                AuthError::PasskeySerializationError {
                    err: err.to_string(),
                }
            })?;

        let user_provided_credential = PublicKeyCredential::try_from_value(credential)?;

        let (_not_verified_user_id, not_verified_credential_id) = self
            .environment
            .webauthn_config()
            .identify_discoverable_authentication(&user_provided_credential)?;

        let factor_to_lookup =
            FactorToLookup::from_passkey(URL_SAFE_NO_PAD.encode(not_verified_credential_id));

        let not_verified_backup_id = self
            .factor_lookup
            .lookup(
                expected_factor_scope,
                &factor_to_lookup,
                ReadConsistency::Eventual,
            )
            .await?
            .ok_or(AuthError::BackupUntraceable)?
            .backup_id;

        let (backup_metadata, account_lock) =
            self.account_metadata::<L>(&not_verified_backup_id).await?;
        let Some(backup_metadata) = backup_metadata else {
            self.delete_stale_factor_lookup(expected_factor_scope, &factor_to_lookup)
                .await;
            return Err(AuthError::BackupMissing);
        };

        let reference_credentials: Vec<DiscoverableKey> = backup_metadata
            .factors
            .iter()
            .filter_map(|factor| {
                if let FactorKind::Passkey {
                    webauthn_credential,
                    registration: _,
                    label: _,
                } = &factor.kind
                {
                    Some(webauthn_credential.into())
                } else {
                    None
                }
            })
            .collect();

        let passkey_authorized = backup_metadata.factors.iter().any(|factor| {
            matches!(
                &factor.kind,
                FactorKind::Passkey {
                    webauthn_credential,
                    ..
                } if webauthn_credential.cred_id().as_ref() == not_verified_credential_id
            )
        });

        if !passkey_authorized || reference_credentials.is_empty() {
            self.delete_stale_factor_lookup(expected_factor_scope, &factor_to_lookup)
                .await;
            return Err(AuthError::UnauthorizedFactor);
        }

        let _authentication_result = self
            .environment
            .webauthn_config()
            .finish_discoverable_authentication(
                &user_provided_credential,
                passkey_state,
                &reference_credentials,
            )?;

        // At this point the backup is now authenticated and authorized.
        let verified_backup_id = not_verified_backup_id;

        Ok((verified_backup_id, backup_metadata, account_lock))
    }

    //------------------------------------------------------------------------------------------------
    // Internal: OIDC Account Validation
    //------------------------------------------------------------------------------------------------

    /// Validates a **new** OIDC account is valid for registration as a factor.
    ///
    /// To allow a new OIDC account to be registered, we check:
    /// - The OIDC token is valid (following standard OIDC specs; signature, expiration, etc.)
    /// - The nonce of the OIDC token is equal to the SHA256 hash of the ephemeral "OIDC Session Keypair".
    /// - The trusted challenge token we issued is properly signed by the private key of the ephemeral "OIDC Session Keypair".
    ///
    /// We use an ephemeral keypair so that the user can authenticate once with the OIDC provider for both this service and Turnkey.
    async fn validate_oidc_registration(
        &self,
        oidc_token: &OidcToken,
        public_key: &str,
        signature: &str,
        challenge_token_payload: &[u8],
        turnkey_provider_id: String,
        verified_oidc_session: Option<VerifiedOidcSession>,
    ) -> Result<(Factor, FactorToLookup), AuthError> {
        let claims = match verified_oidc_session {
            Some(session) => session.into_claims_for(oidc_token, public_key, &self.environment)?,
            None => None,
        };
        let claims = match claims {
            Some(claims) => claims,
            None => {
                self.oidc_token_verifier
                    .verify_token(oidc_token, public_key.to_string())
                    .await?
            }
        };

        verify_signature(public_key, signature, challenge_token_payload)?;

        let email = claims
            .email()
            .ok_or_else(|| AuthError::MissingEmail)?
            .to_string();

        let oidc_account = match oidc_token {
            OidcToken::Google { .. } => OidcAccountKind::Google {
                sub: claims.subject().to_string(),
                masked_email: mask_email(&email).unwrap_or_default(),
            },
            OidcToken::Apple { .. } => OidcAccountKind::Apple {
                sub: claims.subject().to_string(),
                masked_email: mask_email(&email).unwrap_or_default(),
            },
            _ => return Err(OidcTokenVerifierError::TokenVerificationError.into()),
        };

        let factor = Factor::new_oidc_account(oidc_account, turnkey_provider_id);
        let factor_to_lookup = FactorToLookup::from_oidc_account(
            claims.issuer().to_string(),
            claims.subject().to_string(),
        );

        Ok((factor, factor_to_lookup))
    }

    /// Validates an action is authenticated and authorized for an **existing** backup with an OIDC account.
    ///
    /// To allow a new OIDC account to be registered, we check:
    /// - The OIDC token is valid (following standard OIDC specs; signature, expiration, etc.)
    /// - The nonce of the OIDC token is equal to the SHA256 hash of the ephemeral "OIDC Session Keypair".
    /// - The trusted challenge token we issued is properly signed by the private key of the ephemeral "OIDC Session Keypair".
    /// - The OIDC account is in the backup factors (by matching the subject and email address).
    async fn validate_oidc_authentication<L: AccountGuard>(
        &self,
        oidc_token: &OidcToken,
        public_key: &str,
        signature: &str,
        challenge_token_payload: &[u8],
        expected_factor_scope: FactorScope,
    ) -> Result<(String, BackupMetadata, L, VerifiedOidcSession), AuthError> {
        let claims = self
            .oidc_token_verifier
            .verify_claims(oidc_token, public_key.to_string())
            .await?;

        verify_signature(public_key, signature, challenge_token_payload)?;

        let oidc_factor = FactorToLookup::from_oidc_account(
            claims.issuer().to_string(),
            claims.subject().to_string(),
        );

        let not_verified_backup_id = self
            .factor_lookup
            .lookup(
                expected_factor_scope,
                &oidc_factor,
                ReadConsistency::Eventual,
            )
            .await?
            .ok_or(AuthError::BackupUntraceable)?
            .backup_id;

        let (backup_metadata, account_lock) =
            self.account_metadata::<L>(&not_verified_backup_id).await?;
        let Some(backup_metadata) = backup_metadata else {
            self.delete_stale_factor_lookup(expected_factor_scope, &oidc_factor)
                .await;
            return Err(AuthError::BackupMissing);
        };

        let is_oidc_account_in_factors = backup_metadata.factors.iter().any(|factor| {
            if let FactorKind::OidcAccount {
                account,
                turnkey_provider_id: _,
            } = &factor.kind
            {
                match account {
                    OidcAccountKind::Google { sub, .. } | OidcAccountKind::Apple { sub, .. } => {
                        sub == &claims.subject().to_string()
                    }
                }
            } else {
                false
            }
        });

        if !is_oidc_account_in_factors {
            self.delete_stale_factor_lookup(expected_factor_scope, &oidc_factor)
                .await;
            return Err(AuthError::UnauthorizedFactor);
        }

        // Consumed only once the lock is held, like the challenge in `authenticate`.
        self.oidc_token_verifier
            .consume_nonce(oidc_token, &claims)
            .await?;

        // At this point the backup is now authenticated and authorized.
        let verified_backup_id = not_verified_backup_id;

        Ok((
            verified_backup_id,
            backup_metadata,
            account_lock,
            VerifiedOidcSession {
                token: oidc_token.clone(),
                public_key: public_key.to_string(),
                claims,
            },
        ))
    }

    //------------------------------------------------------------------------------------------------
    // Internal: Elliptic Curve Keypair Validation
    //------------------------------------------------------------------------------------------------

    /// Validates a **new** EC keypair is valid for registration.
    ///
    /// To allow a new EC keypair to be registered, we check that the issued challenge is properly signed (proving the user holds the private key).
    fn validate_ec_keypair_registration(
        public_key: &str,
        signature: &str,
        challenge_token_payload: &[u8],
    ) -> Result<(Factor, FactorToLookup), AuthError> {
        verify_signature(public_key, signature, challenge_token_payload)?;

        let factor = Factor::new_ec_keypair(public_key.to_string());
        let factor_to_lookup = FactorToLookup::from_ec_keypair(public_key.to_string());

        Ok((factor, factor_to_lookup))
    }

    /// Validates an action is authenticated and authorized for an **existing** backup with an EC keypair.
    ///
    /// To allow an action to be performed, we check that the issued challenge is properly signed by the keypair authorized **in the user's backup**.
    async fn authenticate_ec_keypair<L: AccountGuard>(
        &self,
        public_key: &str,
        signature: &str,
        challenge_token_payload: &[u8],
        expected_factor_scope: FactorScope,
    ) -> Result<(String, BackupMetadata, L), AuthError> {
        verify_signature(public_key, signature, challenge_token_payload)?;

        let factor_to_lookup = FactorToLookup::from_ec_keypair(public_key.to_string());

        let LookupRecord {
            backup_id: not_verified_backup_id,
            last_used,
        } = self
            .factor_lookup
            .lookup(
                expected_factor_scope,
                &factor_to_lookup,
                ReadConsistency::Eventual,
            )
            .await?
            .ok_or(AuthError::BackupUntraceable)?;

        let (backup_metadata, account_lock) =
            self.account_metadata::<L>(&not_verified_backup_id).await?;
        let Some(backup_metadata) = backup_metadata else {
            self.delete_stale_factor_lookup(expected_factor_scope, &factor_to_lookup)
                .await;
            return Err(AuthError::BackupMissing);
        };

        let factors = if expected_factor_scope == FactorScope::Sync {
            &backup_metadata.sync_factors
        } else {
            &backup_metadata.factors
        };

        // Metadata is the source of truth; FactorLookup is only an index.
        let is_public_key_in_factors = factors.iter().any(|factor| {
            if let FactorKind::EcKeypair {
                public_key: factor_public_key,
            } = &factor.kind
            {
                factor_public_key == public_key
            } else {
                false
            }
        });

        if !is_public_key_in_factors {
            self.delete_stale_factor_lookup(expected_factor_scope, &factor_to_lookup)
                .await;
            return Err(AuthError::UnauthorizedFactor);
        }

        // At this point the backup is now authenticated and authorized.
        let verified_backup_id = not_verified_backup_id;

        if expected_factor_scope == FactorScope::Sync {
            self.record_sync_factor_use(factor_to_lookup, &verified_backup_id, last_used);
        }

        Ok((verified_backup_id, backup_metadata, account_lock))
    }

    /// Records that a sync factor was used today, so recovery at the sync-factor cap can replace
    /// the least recently used access. Runs in the background and never affects the request.
    fn record_sync_factor_use(
        &self,
        factor: FactorToLookup,
        backup_id: &str,
        last_used: Option<NaiveDate>,
    ) {
        let today = Utc::now().date_naive();
        if last_used == Some(today) {
            return;
        }
        let factor_lookup = Arc::clone(&self.factor_lookup);
        let backup_id = backup_id.to_string();
        tokio::spawn(
            async move {
                if let Err(err) = factor_lookup
                    .set_last_used(&factor, &backup_id, today)
                    .await
                {
                    tracing::warn!(
                        ?err,
                        backup_id,
                        factor_pk = factor.primary_key(),
                        "Failed to record sync factor last use"
                    );
                }
            }
            .instrument(tracing::Span::current()),
        );
    }

    /// Deletes a `FactorLookup` row that pointed at a backup where the factor is no longer present
    /// (or the backup is gone). Best-effort: errors are logged without changing the caller's result.
    ///
    /// Skips the delete when the factor mutate lock is held (create/add write in flight) so we do
    /// not remove a lookup that is about to be authorized in metadata.
    pub(crate) async fn delete_stale_factor_lookup(
        &self,
        scope: FactorScope,
        factor: &FactorToLookup,
    ) {
        let mut lock_guard = match self
            .redis_cache_manager
            .try_acquire_lock_guard(
                FACTOR_LOOKUP_MUTATE_LOCK_PREFIX,
                factor_lookup_mutate_lock_id(factor),
                Some(FACTOR_LOOKUP_MUTATE_LOCK_TTL_SECS),
            )
            .await
        {
            Ok(guard) => guard,
            Err(RedisCacheError::Locked) => {
                metrics::counter!(FACTOR_LOOKUP_GC_METRIC, "result" => "locked_skip").increment(1);
                tracing::info!(
                    message = "Skipping stale FactorLookup delete; mutate lock held by a writer",
                    scope = %scope,
                    factor_pk = factor.primary_key(),
                );
                return;
            }
            Err(err) => {
                metrics::counter!(FACTOR_LOOKUP_GC_METRIC, "result" => "lock_error_skip")
                    .increment(1);
                tracing::error!(
                    message = "Skipping stale FactorLookup delete; failed to acquire mutate lock",
                    error = ?err,
                    scope = %scope,
                    factor_pk = factor.primary_key(),
                );
                return;
            }
        };

        let cleanup = async {
            let Some(owner) = self
                .factor_lookup
                .lookup(scope, factor, ReadConsistency::Strong)
                .await?
                .map(|record| record.backup_id)
            else {
                return Ok::<&str, AuthError>("missing");
            };
            let metadata = self
                .backup_storage
                .get_metadata_by_backup_id(&owner)
                .await?;
            let present = metadata.is_some_and(|(metadata, _)| {
                let factors = match scope {
                    FactorScope::Main => metadata.factors,
                    FactorScope::Sync => metadata.sync_factors,
                };
                factors.iter().any(|current| {
                    current.as_factor_to_lookup(&self.environment).primary_key()
                        == factor.primary_key()
                })
            });
            if present {
                return Ok("active_skip");
            }
            self.factor_lookup
                .delete_if_maps_to(scope, factor, &owner)
                .await?;
            Ok("deleted")
        }
        .await;
        match cleanup {
            Ok(result) => {
                metrics::counter!(FACTOR_LOOKUP_GC_METRIC, "result" => result).increment(1);
            }
            Err(err) => {
                metrics::counter!(FACTOR_LOOKUP_GC_METRIC, "result" => "delete_failed")
                    .increment(1);
                tracing::error!(?err, scope = %scope, "Failed to clean up stale FactorLookup");
            }
        }

        let _ = lock_guard.release().await;
    }
}

#[cfg(test)]
mod tests {
    use crate::auth::VerifiedOidcSession;
    use crate::environment::Environment;
    use crate::oidc_token_verifier::OidcTokenVerifierError;
    use chrono::{Duration, Utc};
    use openidconnect::core::CoreIdTokenClaims;
    use openidconnect::{
        Audience, EmptyAdditionalClaims, IssuerUrl, StandardClaims, SubjectIdentifier,
    };
    use types::OidcToken;

    fn apple_session(aud: Option<String>) -> VerifiedOidcSession {
        VerifiedOidcSession {
            token: OidcToken::Apple {
                token: "verified-token".to_string(),
                aud,
            },
            public_key: "session-key".to_string(),
            claims: CoreIdTokenClaims::new(
                IssuerUrl::new("https://appleid.apple.com".to_string()).unwrap(),
                vec![Audience::new("org.worldcoin.insight.staging".to_string())],
                Utc::now() + Duration::minutes(5),
                Utc::now(),
                StandardClaims::new(SubjectIdentifier::new("subject".to_string())),
                EmptyAdditionalClaims {},
            ),
        }
    }

    #[test]
    fn verified_session_accepts_default_apple_audience_aliases() {
        let explicit_aud = Some("org.worldcoin.insight.staging".to_string());
        for (existing_aud, new_aud) in [(None, explicit_aud.clone()), (explicit_aud, None)] {
            let claims = apple_session(existing_aud)
                .into_claims_for(
                    &OidcToken::Apple {
                        token: "verified-token".to_string(),
                        aud: new_aud,
                    },
                    "session-key",
                    &Environment::development(None),
                )
                .unwrap()
                .unwrap();
            assert_eq!(claims.subject().as_str(), "subject");
        }
    }

    #[test]
    fn verified_session_rejects_invalid_apple_audience() {
        let result = apple_session(None).into_claims_for(
            &OidcToken::Apple {
                token: "verified-token".to_string(),
                aud: Some("untrusted".to_string()),
            },
            "session-key",
            &Environment::development(None),
        );
        let Err(OidcTokenVerifierError::InvalidAud) = result else {
            panic!("Expected invalid audience, got {result:?}");
        };
    }

    #[test]
    fn verified_session_rejects_allowed_audience_missing_from_token() {
        let result = apple_session(None).into_claims_for(
            &OidcToken::Apple {
                token: "verified-token".to_string(),
                aud: Some("org.world.staging.id".to_string()),
            },
            "session-key",
            &Environment::development(None),
        );
        let Err(OidcTokenVerifierError::TokenVerificationError) = result else {
            panic!("Expected token verification failure, got {result:?}");
        };
    }

    #[test]
    fn verified_session_does_not_authenticate_a_different_token_provider_or_key() {
        for (token, public_key) in [
            (
                OidcToken::Apple {
                    token: "other-token".to_string(),
                    aud: None,
                },
                "session-key",
            ),
            (
                OidcToken::Google {
                    token: "verified-token".to_string(),
                },
                "session-key",
            ),
            (
                OidcToken::Apple {
                    token: "verified-token".to_string(),
                    aud: None,
                },
                "other-key",
            ),
        ] {
            assert!(apple_session(None)
                .into_claims_for(&token, public_key, &Environment::development(None),)
                .unwrap()
                .is_none());
        }
    }
}
