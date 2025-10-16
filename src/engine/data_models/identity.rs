use crate::engine::data_models::identifier::Identifier;
use crate::engine::data_models::signature::Signature;
use crate::engine::helper_functions;
use crate::engine::helper_functions::*;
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

#[derive(Serialize, Deserialize, Debug, Clone)]
struct BirthLocation {
    pub hospital_name: String,
    pub street_address: String,
    pub city: String,
    pub country: String,
    pub postal_code: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
enum Gender {
    Male,
    Female,
}

// 1. IDENTITY: Contains ONLY the PII data.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Profile {
    pub given_names: String,
    pub surname: String,
    pub date_of_birth: u8,
    pub place_of_birth: BirthLocation,
    pub sex_at_birth: Gender,
    pub mothers_maiden_name: String,
}

// 2. ENCRYPTED CONTENT: The actual payload to be encrypted.
// Includes PII + critical metadata for checksum integrity.
#[derive(Serialize, Deserialize, Debug)]
pub struct Identity {
    #[serde(flatten)] // Flatten the Identity fields directly into this structure's JSON output
    pub profile: Profile,

    pub creation_timestamp: u64,
    pub kms_coordinates: String,
}

type EncryptionKey = [u8; KEY_LENGTH];
pub struct EncryptionResult {
    pub identifier: Identifier,
    pub signature: Signature,
}
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("IY401: Key length must be greater than zero.")]
    InvalidKeyLength,

    #[error("IY402: Coordinates Retrieval Error: {0}")]
    CoordinatesRetrievalError(#[from] helper_functions::KeyGenError),

    #[error("IY403: Json Error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error("IY404: Cipher Error: {0}")]
    CipherError(aes_gcm::Error),

    // This handles cases where the input hash string isn't valid hex.
    #[error("IY405: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),

    // The #[from] attribute automatically implements the From trait,
    // allowing the '?' operator to convert VarError into KeyGenError.
    #[error("iY406; Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),
}

impl From<aes_gcm::Error> for IdentityError {
    fn from(error: aes_gcm::Error) -> Self {
        IdentityError::CipherError(error)
    }
}

impl Identity {
    pub fn encrypt(&self) -> Result<EncryptionResult, IdentityError> {
        dotenv::dotenv().ok();
        let encryption_key_salt = env::var("ENCRYPTION_KEY_SALT")?;
        let encryption_key_salt_bytes = hex::decode(&encryption_key_salt)?;
        let timestamp_in_nanoseconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let timestamp_hash = generate_timestamp_hash(&timestamp_in_nanoseconds);
        let redis_key = generate_key(&timestamp_hash, KeyType::RedisCoordinates)?;
        let redis_coordinates = hex::encode(&redis_key);

        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let nonce_hash = hex::encode(&nonce);
        let encryption_key_hash = generate_key(&nonce_hash, KeyType::EncryptionKey)?;
        let encryption_key: &Key<Aes256Gcm> = &encryption_key_hash.into();
        let cipher = Aes256Gcm::new(encryption_key);

        let associated_data: &[u8] = &encryption_key_salt_bytes;

        let plaintext = serde_json::to_vec(&self)?;
        let identity_payload = Payload {
            msg: &plaintext,
            aad: associated_data,
        };
        let ciphertext = cipher.encrypt(&nonce, identity_payload)?;
        let identifier = Identifier {
            redis_coordinates: redis_coordinates.clone(),
            ciphertext: ciphertext.clone(),
        };
        let signature = Signature {
            nonce_hash: nonce_hash.clone(),
            timestamp_hash: timestamp_hash.clone(),
        };

        Ok(EncryptionResult {
            identifier: identifier,
            signature: signature,
        })
    }
}
