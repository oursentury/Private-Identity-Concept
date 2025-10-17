// Explicitly import necessary items from the internal helpers module.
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

/// The primary data structure stored in the persistent database (e.g., Redis).
///
/// This is the unencrypted database record that links a key (coordinates) to the encrypted content.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Identifier {
    /// The key used to locate and retrieve the record in the Redis database.
    /// This is derived from the timestamp hash component of the signature.
    pub redis_coordinates: String,
    /// The encrypted bytes of the `Identity` payload, including the authentication tag.
    pub ciphertext: Vec<u8>,
}

/// A service dedicated to handling the storage, retrieval, and decryption of `Identifier` records.
pub struct IdentifierService;

/// Enumeration defining all possible error states for the `IdentifierService`.
///
/// Each variant includes an internal error code (e.g., IR501) for standardized
/// logging and monitoring in a production environment.
#[derive(Debug, Error)]
pub enum IdentifierError {
    /// Error variant for failures during cryptographic key derivation (KDF).
    #[error("IR501: Key Derivation Error: {0}")]
    DerivationError(#[from] KeyGenError),

    /// Error variant for failures during Redis operations, including data not found.
    /// Uses `#[from]` to allow automatic conversion from `redis::RedisError`.
    #[error("IR502: Data not found for given key.")]
    DataNotFoundError(#[from] redis::RedisError),

    /// Error variant for failures during decryption or authentication tag validation (AES-GCM).
    /// This indicates potential data tampering or an incorrect key/nonce/salt combination.
    #[error(
        "IR503: Checksum validation failed. This might be due to tampering or incorrect private hash."
    )]
    DecipherError(aes_gcm::Error),

    /// Error variant for failures when decoding hexadecimal strings (e.g., hashes or keys).
    #[error("IR504: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),

    /// Error variant for when the decoded nonce length does not match the expected length for the cipher.
    #[error("IR504: Invalid Nonce Size: Expected ${NONCE_LENGTH} bytes, got {0}.")]
    InvalidNonceSize(usize),

    /// Error variant for failures when retrieving necessary environment variables.
    /// Uses `#[from] VarError` to automatically convert `std::env::VarError`.
    #[error("IR505: Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),

    /// Error variant for failures in deserializing the decrypted plaintext bytes into the `Identity` structure.
    #[error("IR506: Json Error: {0}")]
    DeserializationError(#[from] serde_json::Error),
}

/// Implementation of the `From` trait to allow seamless conversion
/// from the underlying `aes_gcm::Error` type to our custom `IdentifierError`.
impl From<aes_gcm::Error> for IdentifierError {
    fn from(error: aes_gcm::Error) -> Self {
        IdentifierError::DecipherError(error)
    }
}

/// Implementation block for the core logic of the `IdentifierService`.
impl IdentifierService {
    /// Persists the `Identifier` record (coordinates and ciphertext) into the Redis database.
    ///
    /// # Arguments
    /// * `identifier`: A reference to the identifier containing the key and value to store.
    /// * `redis_client`: A reference to the asynchronous Redis client connection.
    ///
    /// # Returns
    /// * `Ok(())`: If the data is successfully stored.
    /// * `Err(IdentifierError::DataNotFoundError)`: If a Redis error occurs.
    pub async fn push_to_redis(
        identifier: &Identifier,
        redis_client: &RedisClient,
    ) -> Result<(), IdentifierError> {
        // Use the Redis client's set function, leveraging the `?` operator for error propagation.
        redis_client
            .set_value_with_key(&identifier.redis_coordinates, &identifier.ciphertext)
            .await?;
        Ok(())
    }

    /// Retrieves the `Identifier` record from Redis based on the timestamp hash.
    ///
    /// This is an internal, helper function.
    ///
    /// # Arguments
    /// * `redis_client`: A reference to the asynchronous Redis client connection.
    /// * `timestamp_hash`: The timestamp hash used to derive the Redis key.
    ///
    /// # Returns
    /// * `Ok(Identifier)`: The retrieved identifier structure.
    /// * `Err(IdentifierError)`: If key derivation or Redis retrieval fails.
    #[allow(dead_code)]
    async fn retrieve_identifier(
        redis_client: &RedisClient,
        timestamp_hash: &String,
    ) -> Result<Identifier, IdentifierError> {
        // Derive the exact Redis key/coordinate from the provided timestamp hash.
        let redis_key = generate_key(timestamp_hash, KeyType::RedisCoordinates)?;
        // Convert the raw key bytes to a hex string coordinate.
        let redis_coordinates = hex::encode(&redis_key);

        // Retrieve the ciphertext bytes from Redis using the derived coordinates.
        // The `?` operator converts any `RedisError` into `IdentifierError::DataNotFoundError`.
        let ciphertext = redis_client.get_value_with_key(&redis_coordinates).await?;

        // Construct and return the complete `Identifier` structure.
        Ok(Identifier {
            redis_coordinates,
            ciphertext,
        })
    }

    /// Derives the 256-bit AES-GCM encryption key from the nonce hash component.
    ///
    /// This is an internal, synchronous helper function.
    ///
    /// # Arguments
    /// * `nonce_hash`: The hex-encoded hash of the cryptographic nonce.
    ///
    /// # Returns
    /// * `Ok(Key<Aes256Gcm>)`: The derived encryption key.
    /// * `Err(IdentifierError)`: If key derivation or hex decoding fails.
    #[allow(dead_code)]
    fn derive_encryption_key(nonce_hash: &str) -> Result<Key<Aes256Gcm>, IdentifierError> {
        // Generate the raw 32-byte encryption key using the secure key derivation function.
        let encryption_key_hash = generate_key(nonce_hash, KeyType::EncryptionKey)?;
        // Convert the key bytes into the specific `Aes256Gcm` key wrapper type.
        let encryption_key: Key<Aes256Gcm> = encryption_key_hash.into();

        Ok(encryption_key)
    }

    /// Validates the signature, retrieves the associated ciphertext, and decrypts it into the `Identity` payload.
    ///
    /// This is the primary decryption and integrity verification endpoint.
    ///
    /// # Arguments
    /// * `self`: The service instance.
    /// * `redis_client`: A reference to the asynchronous Redis client.
    /// * `signature`: The structured signature containing the timestamp and nonce hashes.
    ///
    /// # Returns
    /// * `Ok(Identity)`: The successfully decrypted and deserialized payload.
    /// * `Err(IdentifierError)`: An error if any step (retrieval, key derivation, decryption, deserialization) fails.
    pub async fn validate_and_decrypt(
        &self,
        redis_client: &RedisClient,
        signature: &Signature,
    ) -> Result<Identity, IdentifierError> {
        // Load environment variables from a `.env` file, if present.
        dotenv::dotenv().ok();

        // Retrieve the global application salt from the environment for use as Associated Data (AAD).
        let encryption_key_salt = env::var("ENCRYPTION_KEY_SALT")?;
        // Decode the hex-encoded salt string into raw bytes.
        let encryption_key_salt_bytes = hex::decode(&encryption_key_salt)?;

        // Retrieve the `Identifier` structure (coordinates and ciphertext) from Redis.
        let identifier =
            IdentifierService::retrieve_identifier(redis_client, &signature.timestamp_hash).await?;
        // Derive the symmetric encryption key from the signature's nonce hash.
        let encryption_key = IdentifierService::derive_encryption_key(&signature.nonce_hash)?;
        // Initialize the AES-256 GCM cipher with the derived key.
        let cipher = Aes256Gcm::new(&encryption_key);

        // Construct the authenticated payload object for decryption.
        let encrypted_payload = Payload {
            // The message is the ciphertext retrieved from the database.
            msg: identifier.ciphertext.as_slice(),
            // The AAD is the application salt. This is essential for authentication.
            aad: &encryption_key_salt_bytes,
        };
        // Decode the hex-encoded nonce hash from the signature back into raw bytes.
        let nonce_bytes = hex::decode(&signature.nonce_hash)?;

        // Critical safety check: Convert the dynamically sized nonce byte vector into a fixed-size array (`Nonce`).
        let nonce_fixed_array: [u8; NONCE_LENGTH] = match nonce_bytes.as_slice().try_into() {
            // If the conversion is successful, use the array.
            Ok(arr) => arr,
            // If the size is incorrect (e.g., Nonce is corrupted or tampered with), return a specific error.
            Err(e) => {
                // Log the size mismatch error for debugging.
                eprintln!("Nonce size error: {:?}", e);
                // Return a structured error indicating the expected vs. actual nonce length.
                return Err(IdentifierError::InvalidNonceSize(nonce_bytes.len()));
            }
        };

        // Create the `Nonce` object required by the AES-GCM cipher from the fixed-size array.
        let nonce = Nonce::from(nonce_fixed_array);

        // Attempt the AES-GCM decryption operation.
        let plaintext_bytes = cipher
            .decrypt(&nonce, encrypted_payload)
            // If decryption fails (which means the AAD or ciphertext/tag is invalid),
            // map the crypto error to our specific `DecipherError`.
            .map_err(IdentifierError::DecipherError)?;

        // The bytes are decrypted and authenticated; now, deserialize the resulting plaintext into the `Identity` structure.
        let identity_result: Result<Identity, serde_json::Error> =
            serde_json::from_slice(&plaintext_bytes);

        // Handle the final deserialization result.
        match identity_result {
            // If deserialization is successful, return the fully reconstructed identity.
            Ok(identity) => Ok(identity),
            // If deserialization fails (e.g., plaintext is corrupted or schema mismatched),
            // map the `serde_json::Error` to our specific error variant.
            Err(e) => Err(IdentifierError::DeserializationError(e)),
        }
    }
}
