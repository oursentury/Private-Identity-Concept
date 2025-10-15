use crate::engine::data_models::*;
use crate::engine::helper_functions;
use crate::engine::helper_functions::*;
use aes_gcm::Error as AesGcmError;
use aes_gcm::aead::Aead;
use aes_gcm::aead::Payload;
use aes_gcm::{
    Aes256Gcm,
    Nonce, // Or `Aes128Gcm`
    aead::{AeadCore, AeadInPlace, KeyInit, OsRng},
};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

use rand::{Rng, thread_rng};
use std::error::Error;

// Type alias for the Encryption Key
type EncryptionKey = [u8; KEY_LENGTH];
pub struct EncryptionResult {
    pub Identifier: Identifier,
    pub Signature: Signature,
}
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("IY301: Key length must be greater than zero.")]
    InvalidKeyLength,

    #[error("IY302: Coordinates Retrieval Error: {0}")]
    CoordinatesRetrievalError(#[from] helper_functions::KeyGenError),

    #[error("IY303: Json Error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("IY304: Cipher Error: {0}")]
    CipherError(aes_gcm::Error),
}

impl From<aes_gcm::Error> for IdentityError {
    fn from(error: aes_gcm::Error) -> Self {
        IdentityError::CipherError(error)
    }
}

impl Identity {
    pub fn encrypt(&self) -> Result<EncryptionResult, IdentityError> {
        let timestamp_in_nanoseconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let timestamp_hash = generate_timestamp_hash(&timestamp_in_nanoseconds);
        let redis_key = generate_key(&timestamp_hash, KeyType::RedisCoordinates)?;
        let redis_coordinates = hex::encode(&redis_key);

        let key = Aes256Gcm::generate_key(&mut OsRng);
        let cipher = Aes256Gcm::new(&key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let nonce_hash = hex::encode(&nonce);
        let kms_coordinates = generate_key(&nonce_hash, KeyType::KmsCoordinates)?;

        let associated_data: &[u8] = &kms_coordinates;
        let associated_data_hash = hex::encode(&associated_data);

        let plaintext = serde_json::to_vec(&self)?;
        let identity_payload = Payload {
            msg: &plaintext,
            aad: associated_data.clone(),
        };
        let ciphertext = cipher.encrypt(&nonce, identity_payload)?;
        let identifier = Identifier {
            redis_coordinates: redis_coordinates.clone(),
            ciphertext: ciphertext.clone(),
        };
        let signature = Signature {
            nonce_hash: nonce_hash.clone(),
            timestamp_hash: timestamp_hash.clone(),
            associated_data_hash: associated_data_hash.clone(),
        };

        // (TO-DO) Implement KMS Store Logic

        Ok(EncryptionResult {
            Identifier: identifier,
            Signature: signature,
        })
    }
}

impl Identifier {
    pub fn decrypt(signature: &Signature) -> Result<String, IdentityError> {
        // Implementation of decryption logic
        Ok(String::from("decrypted identity"))
    }
}

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("S601: Invalid signature format")]
    InvalidSignature,
}

impl Signature {
    pub fn decouple(coupled_signature: &str) -> Result<Self, SignatureError> {
        const PREFIX: &str = "NPI::SIG::";
        const SEPARATOR: char = ':';

        match coupled_signature.strip_prefix(PREFIX) {
            Some(stripped_signature) => {
                let parts: Vec<&str> = stripped_signature.split(SEPARATOR).collect();
                if parts.len() != 3 {
                    return Err(SignatureError::InvalidSignature);
                }
                let timestamp_hash = parts[0].to_string();
                let nonce_hash = parts[1].to_string();
                let associated_data_hash = parts[2].to_string();
                Ok(Signature {
                    nonce_hash,
                    timestamp_hash,
                    associated_data_hash,
                })
            }
            None => Err(SignatureError::InvalidSignature),
        }
    }

    pub fn couple(&self) -> String {
        let coupled_signature = format!(
            "NPI::SIG::{}:{}:{}",
            self.timestamp_hash, self.nonce_hash, self.associated_data_hash
        );

        coupled_signature
    }
}
