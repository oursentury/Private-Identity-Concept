use crate::engine::helpers::*;
use crate::engine::models::identifier::Identifier;
use crate::engine::models::identifier::IdentifierService;
use crate::engine::models::signature::Signature;
use crate::engine::models::signature::SignatureService;
use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::{
    Aes256Gcm, Key,
    aead::{AeadCore, KeyInit, OsRng},
};
use serde::{Deserialize, Serialize};
use std::env;
use std::env::VarError;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// A structured representation of a subject's place of birth.
///
/// This structure is designed to capture the necessary granular detail for
/// location-based identification and is used within the `Profile` structure.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BirthLocation {
    /// The official name of the hospital or medical facility where the birth occurred.
    pub hospital_name: String,
    /// The street address of the birth location.
    pub street_address: String,
    /// The city or municipality of the birth location.
    pub city: String,
    /// The country of the birth location.
    pub country: String,
    /// The postal code or ZIP code of the birth location.
    pub postal_code: String,
}

/// Enumeration defining the biological sex of the subject at birth.
///
/// Used to standardize the representation of this critical piece of PII.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Gender {
    /// Represents the male sex.
    Male,
    /// Represents the female sex.
    Female,
}

/// The core structure containing all Personally Identifiable Information (PII).
///
/// This is the data that is protected via encryption.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Profile {
    /// The subject's given name(s) (first and middle names).
    pub given_names: String,
    /// The subject's family name (last name).
    pub surname: String,
    /// The day of the month the subject was born.
    /// Note: Stored as a `u8` to save space, but a full date/time object may be preferable
    /// for production systems needing full date context.
    pub date_of_birth: u8,
    /// Detailed location information of the birth event.
    pub place_of_birth: BirthLocation,
    /// The sex assigned to the subject at birth.
    pub sex_at_birth: Gender,
    /// The subject's mother's maiden name, often used for security questions or verification.
    pub mothers_maiden_name: String,
}

/// The complete payload structure that will be serialized and encrypted.
///
/// It combines the sensitive PII (`Profile`) with necessary metadata for
/// integrity checks and key management.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Identity {
    /// The PII data, flattened so its fields appear directly alongside
    /// the metadata fields when serialized to formats like JSON.
    #[serde(flatten)]
    pub profile: Profile,

    /// A high-precision timestamp indicating when this `Identity` record was created.
    /// Used for age-of-record checks and preventing certain replay/reconstruction attacks.
    pub creation_timestamp: u64,
    /// A string representing the unique coordinates or key required to retrieve
    /// the decryption key from the Key Management System (KMS) or a secure store.
    pub kms_coordinates: String,
}

/// The result structure returned after a successful encryption process.
///
/// Contains the data necessary for external systems to retrieve the encrypted
/// record and verify its integrity.
pub struct EncryptionResult {
    /// The resulting identifier object which contains the ciphertext and Redis coordinates.
    pub identifier: Identifier,
    /// The coupled signature string required for subsequent decryption and integrity checks.
    pub signature: String,
}

/// Enumeration defining all possible error states for the `IdentityService`.
///
/// Each variant includes an internal error code (e.g., IY401) for standardized
/// logging and monitoring in a production environment.
#[derive(Debug, Error)]
pub enum IdentityError {
    /// Error variant for failures during the cryptographic key generation or coordinate retrieval.
    #[error("IY401: Coordinates Retrieval Error: {0}")]
    CoordinatesRetrievalError(#[from] KeyGenError),

    /// Error variant for failures in serializing or deserializing the data using `serde_json`.
    #[error("IY402: Json Error: {0}")]
    SerializationError(#[from] serde_json::Error),

    /// Error variant for failures during AES-GCM encryption or decryption operations.
    #[error("IY403: Cipher Error: {0}")]
    CipherError(aes_gcm::Error),

    /// Error variant for failures when decoding hexadecimal strings (e.g., encryption keys or salts).
    #[error("IY404: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),

    /// Error variant for failures when retrieving necessary environment variables.
    /// This uses `#[from] VarError` to automatically convert `std::env::VarError`.
    #[error("iY405; Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),
}

/// Implementation of the `From` trait to allow seamless conversion
/// from the underlying `aes_gcm::Error` type to our custom `IdentityError`.
///
/// This simplifies error handling using the `?` operator within functions.
impl From<aes_gcm::Error> for IdentityError {
    fn from(error: aes_gcm::Error) -> Self {
        IdentityError::CipherError(error)
    }
}

/// The service structure responsible for all core identity operations,
/// specifically focusing on encryption and data storage preparation.
#[derive(Debug, Clone)]
pub struct IdentityService;

/// Implementation block for the core logic of the `IdentityService`.
impl IdentityService {
    /// Performs the end-to-end process of encrypting an `Identity` payload,
    /// generating necessary identifiers and signatures, and pushing coordinates to Redis.
    ///
    /// # Arguments
    /// * `self`: The service instance (consumed, allowing for future stateful operations).
    /// * `identity`: The structured PII and metadata to be encrypted.
    /// * `redis_client`: A client connection object used for persisting data/coordinates.
    ///
    /// # Returns
    /// * `Ok(EncryptionResult)`: The identifier and signature needed for retrieval.
    /// * `Err(IdentityError)`: An error if any step in the process fails.
    pub async fn encrypt(
        self,
        identity: Identity,
        redis_client: RedisClient,
    ) -> Result<EncryptionResult, IdentityError> {
        // Load environment variables from a `.env` file, if present.
        dotenv::dotenv().ok();
        // Retrieve the global, application-wide salt used in key derivation from the environment.
        let encryption_key_salt = env::var("ENCRYPTION_KEY_SALT")?;
        // Decode the hex-encoded salt string into raw bytes for cryptographic use.
        let encryption_key_salt_bytes = hex::decode(&encryption_key_salt)?;
        // Calculate the current system time since the Unix epoch, converting it to nanoseconds.
        let timestamp_in_nanoseconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Generate a cryptographically secure hash of the timestamp. This is one component of the signature.
        let timestamp_hash = generate_timestamp_hash(&timestamp_in_nanoseconds);
        // Derive a unique key for storing the coordinates in Redis, based on the timestamp hash.
        let redis_key = generate_key(&timestamp_hash, KeyType::RedisCoordinates)?;
        // Encode the raw Redis key bytes into a hex string for use as the coordinate/lookup value.
        let redis_coordinates = hex::encode(&redis_key);

        // Generate a cryptographically secure random Nonce (Number Used Once) for the AES-GCM cipher.
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        // Encode the raw Nonce bytes into a hex string. This is the second component of the signature.
        let nonce_hash = hex::encode(&nonce);
        // Derive the final 256-bit encryption key using the Nonce hash and a secure key derivation function.
        let encryption_key_hash = generate_key(&nonce_hash, KeyType::EncryptionKey)?;
        // Convert the derived key bytes into the specific `Aes256Gcm` key type required by the cipher.
        let encryption_key: &Key<Aes256Gcm> = &encryption_key_hash.into();
        // Initialize the AES-256 GCM cipher instance with the derived encryption key.
        let cipher = Aes256Gcm::new(encryption_key);

        // Define the associated authenticated data (AAD) for the AES-GCM operation.
        // This is typically the application salt, ensuring the ciphertext can only be
        // decrypted if the correct salt is also known/used.
        let associated_data: &[u8] = &encryption_key_salt_bytes;

        // Serialize the structured `identity` payload into a byte vector (plaintext).
        let plaintext = serde_json::to_vec(&identity)?;
        // Construct the payload object, linking the plaintext message and the associated data.
        let identity_payload = Payload {
            msg: &plaintext,
            aad: associated_data,
        };
        // Perform the AES-GCM encryption, resulting in the ciphertext and the authentication tag.
        let ciphertext = cipher.encrypt(&nonce, identity_payload)?;
        // Create the final `Identifier` object, which holds the encrypted data and its location.
        let identifier = Identifier {
            redis_coordinates: redis_coordinates.clone(),
            ciphertext: ciphertext.clone(),
        };
        // Assemble the two hash components into the structured `Signature` object.
        let signature = Signature {
            nonce_hash: nonce_hash.clone(),
            timestamp_hash: timestamp_hash.clone(),
        };

        // Asynchronously store the `Identifier` (ciphertext and coordinates) in the Redis database.
        // The result of the push operation is ignored (`let _ = ...`), assuming Redis is non-critical
        // or errors are handled elsewhere in the Redis client's implementation.
        let _ = IdentifierService::push_to_redis(&identifier, &redis_client).await;
        // Convert the structured signature components into the standardized, coupled string format.
        let coupled_signature = SignatureService::couple(&signature);

        // Return the final successful result containing the identifier and the coupled signature.
        Ok(EncryptionResult {
            identifier: identifier,
            signature: coupled_signature,
        })
    }
}
