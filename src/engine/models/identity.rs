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

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BirthLocation {
    pub hospital_name: String,
    pub street_address: String,
    pub city: String,
    pub country: String,
    pub postal_code: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Gender {
    Male,
    Female,
}

// 1. IDENTITY: Contains ONLY the PII data.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Profile {
    pub given_names: String,
    pub surname: String,
    pub date_of_birth: u8,
    pub place_of_birth: BirthLocation,
    pub sex_at_birth: Gender,
    pub mothers_maiden_name: String,
}

// 2. ENCRYPTED CONTENT: The actual payload to be encrypted.
// Includes PII + critical metadata for checksum integrity.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Identity {
    #[serde(flatten)] // Flatten the Identity fields directly into this structure's JSON output
    pub profile: Profile,

    pub creation_timestamp: u64,
    pub kms_coordinates: String,
}

pub struct EncryptionResult {
    pub identifier: Identifier,
    pub signature: String,
}
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("IY401: Coordinates Retrieval Error: {0}")]
    CoordinatesRetrievalError(#[from] KeyGenError),

    #[error("IY402: Json Error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error("IY403: Cipher Error: {0}")]
    CipherError(aes_gcm::Error),

    // This handles cases where the input hash string isn't valid hex.
    #[error("IY404: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),

    // The #[from] attribute automatically implements the From trait,
    // allowing the '?' operator to convert VarError into KeyGenError.
    #[error("iY405; Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),
}

impl From<aes_gcm::Error> for IdentityError {
    fn from(error: aes_gcm::Error) -> Self {
        IdentityError::CipherError(error)
    }
}

#[derive(Debug, Clone)]
pub struct IdentityService;

impl IdentityService {
    pub async fn encrypt(
        self,
        identity: Identity,
        redis_client: RedisClient,
    ) -> Result<EncryptionResult, IdentityError> {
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

        let plaintext = serde_json::to_vec(&identity)?;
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

        let _ = IdentifierService::push_to_redis(&identifier, &redis_client).await;
        let coupled_signature = SignatureService::couple(&signature);

        Ok(EncryptionResult {
            identifier: identifier,
            signature: coupled_signature,
        })
    }
}
