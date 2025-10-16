// FIX 5: Explicitly import necessary items from helpers
use crate::engine::helpers::{KeyGenError, KeyType, NONCE_LENGTH, RedisClient, generate_key};
use crate::engine::models::identity::Identity;
use crate::engine::models::signature::Signature;
use aes_gcm::Nonce;
use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::{Aes256Gcm, Key, aead::KeyInit};
use serde::{Deserialize, Serialize};
use std::env;
use std::env::VarError;
use thiserror::Error;

// 3. IDENTIFIER: The unencrypted database record.
#[derive(Serialize, Deserialize, Debug, Clone)] // Added Clone for handler
pub struct Identifier {
    pub redis_coordinates: String,
    pub ciphertext: Vec<u8>,
}

pub struct IdentifierService;

#[derive(Debug, Error)]
pub enum IdentifierError {
    #[error("IR501: Key Derivation Error: {0}")]
    DerivationError(#[from] KeyGenError),

    #[error("IR502: Data not found for given key.")]
    DataNotFoundError(#[from] redis::RedisError),

    #[error(
        "IR503: Checksum validation failed. This might be due to tampering or incorrect private hash."
    )]
    DecipherError(aes_gcm::Error),

    // This handles cases where the input hash string isn't valid hex.
    #[error("IR504: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),

    #[error("IR504: Invalid Nonce Size: Expected ${NONCE_LENGTH} bytes, got {0}.")]
    InvalidNonceSize(usize),

    // The #[from] attribute automatically implements the From trait,
    // allowing the '?' operator to convert VarError into KeyGenError.
    #[error("IR505: Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),

    #[error("IR506: Json Error: {0}")]
    DeserializationError(#[from] serde_json::Error),
}

impl From<aes_gcm::Error> for IdentifierError {
    fn from(error: aes_gcm::Error) -> Self {
        IdentifierError::DecipherError(error)
    }
}

impl IdentifierService {
    pub async fn push_to_redis(
        identifier: &Identifier,
        redis_client: &RedisClient,
    ) -> Result<(), IdentifierError> {
        // FIX 1: Use ? operator and rely on the new From<RedisError> impl
        redis_client
            .set_value_with_key(&identifier.redis_coordinates, &identifier.ciphertext)
            .await?;
        Ok(())
    }

    #[allow(dead_code)]
    async fn retrieve_identifier(
        redis_client: &RedisClient,
        timestamp_hash: &String,
    ) -> Result<Identifier, IdentifierError> {
        let redis_key = generate_key(timestamp_hash, KeyType::RedisCoordinates)?;
        let redis_coordinates = hex::encode(&redis_key);

        // FIX 2: Use ? operator and rely on the new From<RedisError> impl
        let ciphertext = redis_client.get_value_with_key(&redis_coordinates).await?;

        Ok(Identifier {
            redis_coordinates,
            ciphertext,
        })
    }

    #[allow(dead_code)]
    fn derive_encryption_key(nonce_hash: &str) -> Result<Key<Aes256Gcm>, IdentifierError> {
        let encryption_key_hash = generate_key(nonce_hash, KeyType::EncryptionKey)?;
        // Key::<Aes256Gcm>::from_slice will panic if input length is wrong,
        // but generate_key should ensure correct length (32 bytes for Aes256Gcm).
        let encryption_key: Key<Aes256Gcm> = encryption_key_hash.into();

        Ok(encryption_key)
    }

    pub async fn validate_and_decrypt(
        &self,
        redis_client: &RedisClient,
        signature: &Signature,
    ) -> Result<Identity, IdentifierError> {
        dotenv::dotenv().ok();

        let encryption_key_salt = env::var("ENCRYPTION_KEY_SALT")?;
        let encryption_key_salt_bytes = hex::decode(&encryption_key_salt)?;

        let identifier =
            IdentifierService::retrieve_identifier(redis_client, &signature.timestamp_hash).await?;
        let encryption_key = IdentifierService::derive_encryption_key(&signature.nonce_hash)?;
        let cipher = Aes256Gcm::new(&encryption_key);

        let encrypted_payload = Payload {
            msg: identifier.ciphertext.as_slice(),
            aad: &encryption_key_salt_bytes,
        };
        let nonce_bytes = hex::decode(&signature.nonce_hash)?;

        // FIX 3: Replace .expect() with match/try_into and return specific error
        let nonce_fixed_array: [u8; NONCE_LENGTH] = match nonce_bytes.as_slice().try_into() {
            Ok(arr) => arr,
            Err(e) => {
                // Log the error and return InvalidNonceSize
                eprintln!("Nonce size error: {:?}", e);
                return Err(IdentifierError::InvalidNonceSize(nonce_bytes.len()));
            }
        };

        let nonce = Nonce::from(nonce_fixed_array);

        // Perform decryption, returns a Result<Vec<u8>, Error>
        let plaintext_bytes = cipher
            .decrypt(&nonce, encrypted_payload)
            // If decryption fails, convert the crypto error to IdentifierError
            .map_err(IdentifierError::DecipherError)?;

        // Now that decryption succeeded, proceed to deserialization
        let identity_result: Result<Identity, serde_json::Error> =
            serde_json::from_slice(&plaintext_bytes);

        match identity_result {
            Ok(identity) => Ok(identity),
            Err(e) => Err(IdentifierError::DeserializationError(e)),
        }
    }
}
