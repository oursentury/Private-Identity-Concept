use crate::engine::data_models::identity::Identity;
use crate::engine::data_models::signature::Signature;
use crate::engine::helper_functions;
use crate::engine::helper_functions::*;
use aes_gcm::Nonce;
use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::{Aes256Gcm, Key, aead::KeyInit};
use serde::{Deserialize, Serialize};
use std::env;
use std::env::VarError;
use thiserror::Error;

// 3. IDENTIFIER: The unencrypted database record.
#[derive(Serialize, Deserialize, Debug)]
pub struct Identifier {
    pub redis_coordinates: String, // 9 chars - DB record locator (PK)
    pub ciphertext: Vec<u8>,
}

// Type alias for the Encryption Key

#[derive(Debug, Error)]
pub enum IdentifierError {
    #[error("IR501: Key Derivation Error: {0}")]
    DerivationError(#[from] helper_functions::KeyGenError),

    #[error(
        "IR502: The NPI engine has been unable to communicate with the target datastore. Please check your network connection or try again later."
    )]
    CommunicationError,
    #[error(
        "IR503: Checksum validation failed. This might be due to tampering or incorrect private hash."
    )]
    DecipherError(aes_gcm::Error),

    // This handles cases where the input hash string isn't valid hex.
    #[error("IR504: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),

    // The #[from] attribute automatically implements the From trait,
    // allowing the '?' operator to convert VarError into KeyGenError.
    #[error("iR505; Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),

    #[error("IR506: Json Error: {0}")]
    DeserializationError(#[from] serde_json::Error),
}

impl From<aes_gcm::Error> for IdentifierError {
    fn from(error: aes_gcm::Error) -> Self {
        IdentifierError::DecipherError(error)
    }
}

impl Identifier {
    pub fn push(&self) {}
    // (TO-DO) Implement the function to return a identifier data from redis
    #[allow(dead_code)]
    fn retrieve_identifier(timestamp_hash: &str) -> Result<Self, IdentifierError> {
        let redis_coordinates = generate_key(&timestamp_hash, KeyType::RedisCoordinates)?;
        Ok(timestamp_hash.to_string())
    }

    #[allow(dead_code)]
    fn retrieve_encryption_key(nonce_hash: &str) -> Result<Key<Aes256Gcm>, IdentifierError> {
        let encryption_key_hash = generate_key(&nonce_hash, KeyType::EncryptionKey)?;
        let encryption_key: Key<Aes256Gcm> = encryption_key_hash.into();

        Ok(encryption_key)
    }

    pub fn decrypt(signature: &Signature) -> Result<Identity, IdentifierError> {
        dotenv::dotenv().ok();

        let encryption_key_salt = env::var("ENCRYPTION_KEY_SALT")?;
        let encryption_key_salt_bytes = hex::decode(&encryption_key_salt)?;

        let identifier = Identifier::retrieve_identifier(&signature.timestamp_hash)?;
        let encryption_key = Identifier::retrieve_encryption_key(&signature.nonce_hash)?;
        let cipher = Aes256Gcm::new(&encryption_key);

        let encrypted_payload = Payload {
            msg: identifier.ciphertext.as_slice(),
            aad: &encryption_key_salt_bytes,
        };
        let nonce_bytes = hex::decode(&signature.nonce_hash)?;
        const NONCE_SIZE: usize = 12;

        let nonce_fixed_array: [u8; NONCE_SIZE] = nonce_bytes
            .as_slice() // Get a slice reference (&[u8])
            .try_into() // Try to convert to the fixed-size array
            .expect("Decoded nonce is the wrong size (must be 12 bytes)"); // Handles size error

        // C. Convert the fixed array into the Nonce type alias
        let nonce = Nonce::from(nonce_fixed_array);

        let decipher_results = match cipher.decrypt(&nonce, encrypted_payload) {
            Ok(plaintxet_bytes) => Ok(plaintxet_bytes),
            Err(e) => Err(IdentifierError::DecipherError(e)),
        };

        let plaintext_bytes = decipher_results.unwrap();

        let identity_result: Result<Identity, serde_json::Error> =
            serde_json::from_slice(&plaintext_bytes);

        match identity_result {
            Ok(identity) => Ok(identity),
            Err(e) => Err(IdentifierError::DeserializationError(e)),
        }
    }
}
