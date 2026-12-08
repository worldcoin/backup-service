use crate::kms_jwe::{Aes256GcmKwJweEncrypter, KmsJwe};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use josekit::jwe::JweHeader;
use josekit::jwt::{decode_with_decrypter, encode_with_encrypter, JwtPayload};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ops::Add;
use std::time::{Duration, SystemTime};
use strum_macros::{Display, EnumString};
use types::Authorization;

/// Number of dot-separated segments in a compact JWE (RFC 7516, section 3.1).
const COMPACT_JWE_SEGMENTS: usize = 5;
/// Length in bytes of the AES-GCM authentication tag of a challenge token (RFC 7518, section 5.3).
const AES_GCM_TAG_LEN: usize = 16;
/// Counts challenge tokens rejected before decryption, labelled by `reason`.
const MALFORMED_CHALLENGE_TOKEN_METRIC: &str = "challenge_token_malformed_total";

/// Checks authenticity of each challenge for keypair and passkeys during the verification
/// using tokens signed with AWS KMS. Note that it does not generate challenges or verify
/// challenge response correctness — that's a job for the factor-specific code.
///
/// Each challenge token can store a payload, which is a byte array. The payload is
/// encrypted with AWS KMS and stored in the token. The client can then send the token back
/// to the server, which can decrypt the payload and verify token authenticity.
///
/// The payload can store:
/// - Raw challenge for keypair challenges
/// - `PasskeyRegistration` object for passkey challenges
///
/// We're using encrypting tokens to minimize amount of state we need to store on the server.
#[derive(Clone)]
pub struct ChallengeManager {
    expires_in: Duration,
    /// AWS KMS + JWT client for encrypting and decrypting challenge tokens
    kms_jwe: KmsJwe,
}

impl ChallengeManager {
    #[must_use]
    pub fn new(expires_in: Duration, kms_jwe: KmsJwe) -> Self {
        Self {
            expires_in,
            kms_jwe,
        }
    }

    /// Generates a challenge JWE.
    ///
    /// The challenge JWE is used to authenticate requests to the server. The JWE will include a challenge (random bytes)
    /// which depending on the factor type, the user _signs_ to send back to the server.
    ///
    /// A JWE is used so that:
    /// - Challenge tokens are stateless. The authenticity is guaranteed from the decryption process (AES-GCM is AEAD).
    /// - Only the server can understand the challenge (it's encrypted).
    ///
    /// # Errors
    /// - `ChallengeManagerError::SetClaim` - if the claim cannot be set in the JWT payload.
    /// - `ChallengeManagerError::EncryptToken` - if the token cannot be encrypted.
    /// - `ChallengeManagerError::TokioError` - if the token cannot be encrypted.
    pub async fn create_challenge_token(
        &self,
        challenge_type: ChallengeType,
        payload: &[u8],
        challenge_context: ChallengeContext,
    ) -> Result<ChallengeToken, ChallengeManagerError> {
        let encoded_payload = STANDARD.encode(payload);

        // Do not put any sensitive information in the header, as it's not encrypted
        let mut jwt_header = JweHeader::new();
        jwt_header.set_content_encryption(Aes256GcmKwJweEncrypter::get_encryption_content().name());

        let mut jwt_payload = JwtPayload::new();
        jwt_payload
            .set_claim("payload", Some(json!(encoded_payload)))
            .map_err(ChallengeManagerError::SetClaim)?;
        jwt_payload
            .set_claim("challenge_type", Some(json!(challenge_type.to_string())))
            .map_err(ChallengeManagerError::SetClaim)?;
        jwt_payload
            .set_claim("challenge_context", Some(json!(challenge_context)))
            .map_err(ChallengeManagerError::SetClaim)?;

        jwt_payload.set_issued_at(&SystemTime::now());
        jwt_payload.set_not_before(&SystemTime::now());
        jwt_payload.set_expires_at(&SystemTime::now().add(self.expires_in));

        let encrypter = self.kms_jwe.encrypter.clone();

        let jwe = tokio::task::spawn_blocking(move || {
            encode_with_encrypter(&jwt_payload, &jwt_header, &*encrypter)
                .map_err(ChallengeManagerError::EncryptToken)
        })
        .await
        .map_err(ChallengeManagerError::TokioError)??;

        Ok(jwe)
    }

    /// Decrypts, decodes and parses a JWE challenge token.
    ///
    /// It will verify the JWE contains the expected payload.
    ///
    /// # Errors
    /// - Will error if the JWE is not valid (completely invalid, not the right encryption, not the right key, etc.)
    /// - Will error if any of the expected claims are missing or invalid.
    /// - Will error if the token is expired or not yet valid.
    pub async fn extract_token_payload(
        &self,
        expected_challenge_type: ChallengeType,
        challenge_token: ChallengeToken,
    ) -> Result<(TokenPayload, ChallengeContext), ChallengeManagerError> {
        ensure_full_length_tag(&challenge_token)?;

        let decrypter = self.kms_jwe.decrypter.clone();
        let (jwt_payload, _header) = tokio::task::spawn_blocking(move || {
            decode_with_decrypter(challenge_token, &*decrypter)
                .map_err(ChallengeManagerError::FailedToDecryptToken)
        })
        .await
        .map_err(ChallengeManagerError::TokioError)??;

        let actual_challenge_type = jwt_payload
            .claim("challenge_type")
            .ok_or(ChallengeManagerError::NoValidChallengeTypeClaim)?
            .as_str()
            .ok_or(ChallengeManagerError::NoValidChallengeTypeClaim)?;

        if actual_challenge_type != expected_challenge_type.to_string() {
            return Err(ChallengeManagerError::UnexpectedChallengeType {
                expected: expected_challenge_type.to_string(),
                actual: actual_challenge_type.to_string(),
            });
        }

        let encoded_payload = jwt_payload
            .claim("payload")
            .ok_or(ChallengeManagerError::NoValidPayloadClaim)?
            .as_str()
            .ok_or(ChallengeManagerError::NoValidPayloadClaim)?;
        let payload = STANDARD
            .decode(encoded_payload.as_bytes())
            .map_err(|_| ChallengeManagerError::NoValidPayloadClaim)?;
        let challenge_context = jwt_payload
            .claim("challenge_context")
            .ok_or(ChallengeManagerError::NoValidChallengeContextClaim)?;
        let challenge_context: ChallengeContext = serde_json::from_value(challenge_context.clone())
            .map_err(|_| ChallengeManagerError::NoValidChallengeContextClaim)?;

        // Check expiration
        let now = SystemTime::now();
        let not_before = jwt_payload
            .not_before()
            .ok_or(ChallengeManagerError::TokenExpiredOrNoExpiration)?;
        let expires_at = jwt_payload
            .expires_at()
            .ok_or(ChallengeManagerError::TokenExpiredOrNoExpiration)?;
        if now < not_before || now > expires_at {
            return Err(ChallengeManagerError::TokenExpiredOrNoExpiration);
        }

        Ok((payload, challenge_context))
    }
}

/// Rejects any token that is not a compact JWE with a full-length AES-GCM authentication tag.
///
/// `josekit` hands the tag to OpenSSL as is, and OpenSSL only compares as many tag bytes as it
/// is given. Without this check a token with a shortened tag decrypts to the same challenge under
/// a different token text (bypassing replay tracking, which is keyed on the token text), and the
/// integrity of the claims is only as strong as the shortest tag accepted.
fn ensure_full_length_tag(challenge_token: &str) -> Result<(), ChallengeManagerError> {
    let reject = |reason: &'static str| {
        metrics::counter!(MALFORMED_CHALLENGE_TOKEN_METRIC, "reason" => reason).increment(1);
        ChallengeManagerError::MalformedToken
    };

    let segments: Vec<&str> = challenge_token.split('.').collect();
    if segments.len() != COMPACT_JWE_SEGMENTS {
        return Err(reject("segment_count"));
    }

    // Same engine `josekit` decodes with: no padding and no non-canonical trailing bits, so a
    // given tag has exactly one accepted encoding.
    let tag = URL_SAFE_NO_PAD
        .decode(segments[COMPACT_JWE_SEGMENTS - 1])
        .map_err(|_| reject("tag_encoding"))?;
    if tag.len() != AES_GCM_TAG_LEN {
        return Err(reject("tag_length"));
    }

    Ok(())
}

#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum ChallengeManagerError {
    #[error("Unsupported authorization type")]
    InvalidAuthorizationType,
    #[error("Error setting claim: {0}")]
    SetClaim(josekit::JoseError),
    #[error("Error encrypting token: {0}")]
    EncryptToken(josekit::JoseError),
    #[error("Failed to decrypt token: {0}")]
    FailedToDecryptToken(josekit::JoseError),
    #[error("Tokio error: {0}")]
    TokioError(#[from] tokio::task::JoinError),
    /// The token is not a compact JWE with a full-length authentication tag.
    #[error("Malformed challenge token")]
    MalformedToken,
    #[error("No valid payload claim in token")]
    NoValidPayloadClaim,
    #[error("No valid challenge type claim in token")]
    NoValidChallengeTypeClaim,
    /// An unexpected challenge type means that the challenge token provided was issued for a different type of challenge.
    #[error("Unexpected challenge type, expected: {expected}, actual: {actual}")]
    UnexpectedChallengeType { expected: String, actual: String },
    #[error("No valid challenge context claim in token")]
    NoValidChallengeContextClaim,
    #[error("No expiration / not before claim in token or token expired")]
    TokenExpiredOrNoExpiration,
}

#[derive(Debug, Clone, Serialize, Deserialize, Display, EnumString)]
#[serde(rename_all = "UPPERCASE")]
#[strum(serialize_all = "UPPERCASE")]
pub enum ChallengeType {
    Passkey,
    Keypair,
}

impl TryFrom<&Authorization> for ChallengeType {
    type Error = ChallengeManagerError;

    fn try_from(value: &Authorization) -> Result<Self, Self::Error> {
        Ok(match value {
            Authorization::Passkey { .. } => Self::Passkey,
            // NOTE: OIDC Accounts also sign a `Keypair` challenge. The keypair is part of the OIDC nonce.
            Authorization::OidcAccount { .. } | Authorization::EcKeypair { .. } => Self::Keypair,
            _ => return Err(ChallengeManagerError::InvalidAuthorizationType),
        })
    }
}

/// Represents the specific method that the challenge is used for. It can also include some
/// fields that user needs to commit. For instance, when deleting a factor challenge context
/// will include the factor ID to delete. This way, a token stolen to delete one factor cannot
/// be used to delete another factor (in addition to replay protection).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "UPPERCASE")]
pub enum ChallengeContext {
    /// Signed by new sync factor when adding it to the backup metadata.
    #[serde(rename_all = "camelCase")]
    AddSyncFactor {},
    /// Signed by first factor of a new backup when creating it.
    #[serde(rename_all = "camelCase")]
    Create {},
    /// Signed by the Backup Account Key when creating a backup, to prove the caller owns the
    /// `backupAccountId` it is claiming. The ID is not carried here: the signature is verified
    /// against the public key that the claimed ID *is*, so it can only ever authorize that ID.
    #[serde(rename_all = "camelCase")]
    CreateBackupAccount {},
    /// Signed by the factor that's used to recover the backup.
    #[serde(rename_all = "camelCase")]
    Retrieve {},
    /// Signed by sync factor when retrieving the backup metadata for rendering a page like settings.
    #[serde(rename_all = "camelCase")]
    RetrieveMetadata {},
    /// Signed by sync factor when updating the ciphertext of the backup.
    #[serde(rename_all = "camelCase")]
    Sync {},
    /// Signed by sync factor when removing an existing factor from backup metadata.
    #[serde(rename_all = "camelCase")]
    DeleteFactor { factor_id: String },
    /// Signed by sync factor when deleting the entire backup.
    #[serde(rename_all = "camelCase")]
    DeleteBackup {},
    /// Signed by the private key corresponding to the `backup_account_id` when resetting the backup.
    /// Used when access to all main and sync factors is lost.
    #[serde(rename_all = "camelCase")]
    Reset { backup_account_id: String },
    /// Challenge used as part of adding a new factor to the backup. This challenge has to be
    /// signed by the existing factor and include reference to the new factor. It allows to verify
    /// that new factor has been "authorized" by the existing factor.
    #[serde(rename_all = "camelCase")]
    AddFactor { new_factor_type: NewFactorType },
    /// Challenge used as part of adding a new factor to the backup. This challenge has to be
    /// signed by the new factor. It allows to verify that user has access to the new factor.
    #[serde(rename_all = "camelCase")]
    AddFactorByNewFactor {},
    /// Signed by a main factor to verify the user's factors without needing to retrieve the whole backup.
    #[serde(rename_all = "camelCase")]
    VerifyFactor {},
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NewFactorType {
    /// Binds the registration state, not the resulting credential, to the existing-factor approval.
    ///
    /// TODO: This is not live yet. Likely binding the registration ceremony won't be necessary.
    #[serde(rename_all = "camelCase")]
    PasskeyRegistration { registration_hash: String },
    #[serde(rename_all = "camelCase")]
    OidcAccount { oidc_token: String },
}

pub type TokenPayload = Vec<u8>;
pub type ChallengeToken = String;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms_jwe::KmsKey;

    async fn get_aws_config() -> aws_config::SdkConfig {
        dotenvy::from_filename(".env.example").unwrap();
        let aws_config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        aws_config
            .into_builder()
            .endpoint_url("http://localhost:4566")
            .build()
    }

    async fn get_kms_jwe() -> KmsJwe {
        let kms_client = aws_sdk_kms::Client::new(&get_aws_config().await);
        KmsJwe::new(
            KmsKey {
                id: "01926dd6-f510-7227-9b63-da8e18607615".to_string(),
                arn: "arn:aws:kms:us-east-1:000000000000:key/01926dd6-f510-7227-9b63-da8e18607615"
                    .to_string(),
            },
            kms_client.clone(),
        )
    }

    #[tokio::test]
    async fn test_create_and_extract_challenge_token() {
        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_mins(1), kms_jwe);

        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Passkey,
                &[1, 2, 3],
                ChallengeContext::AddSyncFactor {},
            )
            .await
            .unwrap();
        let (payload, context) = challenge_manager
            .extract_token_payload(ChallengeType::Passkey, challenge_token.clone())
            .await
            .unwrap();
        assert_eq!(payload, vec![1, 2, 3]);
        assert_eq!(context, ChallengeContext::AddSyncFactor {});

        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Keypair,
                &[4, 5, 6],
                ChallengeContext::Create {},
            )
            .await
            .unwrap();
        let (payload, context) = challenge_manager
            .extract_token_payload(ChallengeType::Keypair, challenge_token.clone())
            .await
            .unwrap();
        assert_eq!(payload, vec![4, 5, 6]);
        assert_eq!(context, ChallengeContext::Create {});
    }

    #[tokio::test]
    async fn test_extract_challenge_token_with_invalid_challenge_type() {
        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_mins(1), kms_jwe);

        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Passkey,
                &[1, 2, 3],
                ChallengeContext::Retrieve {},
            )
            .await
            .unwrap();
        let result = challenge_manager
            .extract_token_payload(ChallengeType::Keypair, challenge_token.clone())
            .await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "Unexpected challenge type, expected: KEYPAIR, actual: PASSKEY"
        );
    }

    #[tokio::test]
    async fn test_extract_challenge_token_with_invalid_payload() {
        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_mins(1), kms_jwe);

        let mut challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Passkey,
                &[1, 2, 3],
                ChallengeContext::Create {},
            )
            .await
            .unwrap();
        challenge_token.push('i');
        let result = challenge_manager
            .extract_token_payload(ChallengeType::Passkey, challenge_token)
            .await;
        assert_eq!(result.unwrap_err().to_string(), "Malformed challenge token");
    }

    #[tokio::test]
    async fn test_extract_challenge_token_with_tampered_authentication_tag() {
        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_mins(1), kms_jwe);

        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Passkey,
                &[1, 2, 3],
                ChallengeContext::Create {},
            )
            .await
            .unwrap();

        // same length, different content: passes the structural check and fails authentication
        let (rest, tag_b64) = challenge_token.rsplit_once('.').unwrap();
        let mut tag = URL_SAFE_NO_PAD.decode(tag_b64).unwrap();
        tag[0] ^= 1;
        let tampered_token = format!("{rest}.{}", URL_SAFE_NO_PAD.encode(&tag));

        let result = challenge_manager
            .extract_token_payload(ChallengeType::Passkey, tampered_token)
            .await;
        assert!(
            matches!(result, Err(ChallengeManagerError::FailedToDecryptToken(_))),
            "tampered tag was not rejected by decryption: {result:?}"
        );
    }

    /// A token whose AES-GCM tag was shortened must be rejected. OpenSSL only compares as many
    /// tag bytes as it is given, so a shortened tag would otherwise decrypt to the same challenge
    /// under a different token text, which defeats replay tracking.
    #[tokio::test]
    async fn test_extract_challenge_token_rejects_truncated_authentication_tag() {
        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_mins(1), kms_jwe);

        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Keypair,
                &[1, 2, 3],
                ChallengeContext::RetrieveMetadata {},
            )
            .await
            .unwrap();

        let (rest, tag_b64) = challenge_token.rsplit_once('.').unwrap();
        let tag = URL_SAFE_NO_PAD.decode(tag_b64).unwrap();
        assert_eq!(tag.len(), AES_GCM_TAG_LEN);

        for tag_len in 1..AES_GCM_TAG_LEN {
            let altered_token = format!("{rest}.{}", URL_SAFE_NO_PAD.encode(&tag[..tag_len]));
            let result = challenge_manager
                .extract_token_payload(ChallengeType::Keypair, altered_token)
                .await;
            assert!(
                matches!(result, Err(ChallengeManagerError::MalformedToken)),
                "tag of {tag_len} bytes was not rejected: {result:?}"
            );
        }

        // the untouched token is still accepted
        challenge_manager
            .extract_token_payload(ChallengeType::Keypair, challenge_token)
            .await
            .unwrap();
    }

    /// A full-length tag has other spellings that lenient base64 decoders map to the same bytes.
    /// Each would be a distinct token text for the same challenge, so all must be rejected.
    #[tokio::test]
    async fn test_extract_challenge_token_rejects_alternate_tag_encodings() {
        use base64::alphabet::URL_SAFE as URL_SAFE_ALPHABET;
        use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE};
        use base64::engine::DecodePaddingMode;

        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_mins(1), kms_jwe);

        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Keypair,
                &[1, 2, 3],
                ChallengeContext::RetrieveMetadata {},
            )
            .await
            .unwrap();
        let (rest, tag_b64) = challenge_token.rsplit_once('.').unwrap();
        let tag = URL_SAFE_NO_PAD.decode(tag_b64).unwrap();

        // 16 bytes leave 4 unused bits in the last character; setting one keeps the same bytes.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = tag_b64.as_bytes()[tag_b64.len() - 1];
        let index = alphabet.iter().position(|&c| c == last).unwrap();
        let trailing_bits = format!(
            "{}{}",
            &tag_b64[..tag_b64.len() - 1],
            alphabet[index ^ 1] as char
        );
        let lenient = GeneralPurpose::new(
            &URL_SAFE_ALPHABET,
            GeneralPurposeConfig::new()
                .with_decode_allow_trailing_bits(true)
                .with_decode_padding_mode(DecodePaddingMode::Indifferent),
        );
        assert_eq!(lenient.decode(&trailing_bits).unwrap(), tag);

        let padded = URL_SAFE.encode(&tag);
        assert_eq!(URL_SAFE.decode(&padded).unwrap(), tag);

        for alternate_tag in [padded, trailing_bits] {
            let result = challenge_manager
                .extract_token_payload(ChallengeType::Keypair, format!("{rest}.{alternate_tag}"))
                .await;
            assert!(
                matches!(result, Err(ChallengeManagerError::MalformedToken)),
                "tag {alternate_tag:?} was not rejected as malformed: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_extract_challenge_token_rejects_malformed_structure() {
        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_mins(1), kms_jwe);

        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Keypair,
                &[1, 2, 3],
                ChallengeContext::RetrieveMetadata {},
            )
            .await
            .unwrap();
        let (rest, tag_b64) = challenge_token.rsplit_once('.').unwrap();

        let malformed_tokens = [
            String::new(),
            "a.b.c.d".to_string(),
            // no tag
            format!("{rest}."),
            // extra segment
            format!("{challenge_token}.{tag_b64}"),
            // tag is not valid base64url
            format!("{rest}.{}", "!".repeat(22)),
            // tag is longer than 16 bytes
            format!("{rest}.{}", URL_SAFE_NO_PAD.encode([0u8; 17])),
        ];

        for token in malformed_tokens {
            let result = challenge_manager
                .extract_token_payload(ChallengeType::Keypair, token.clone())
                .await;
            assert!(
                matches!(result, Err(ChallengeManagerError::MalformedToken)),
                "token {token:?} was not rejected as malformed: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_extract_challenge_token_with_expired_token() {
        let kms_jwe = get_kms_jwe().await;
        let challenge_manager = ChallengeManager::new(Duration::from_secs(0), kms_jwe);
        let challenge_token = challenge_manager
            .create_challenge_token(
                ChallengeType::Passkey,
                &[1, 2, 3],
                ChallengeContext::RetrieveMetadata {},
            )
            .await
            .unwrap();
        let result = challenge_manager
            .extract_token_payload(ChallengeType::Passkey, challenge_token.clone())
            .await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "No expiration / not before claim in token or token expired"
        );
    }
}
