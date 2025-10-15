use argon2::Argon2;
use hex;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::env;
use std::env::VarError;
use thiserror::Error;

// Define all possible error states for your key generation module
#[derive(Debug, Error)]
pub enum KeyGenError {
    // 1. Errors from the environment (e.g., .env file or system vars)
    // The #[from] attribute automatically implements the From trait,
    // allowing the '?' operator to convert VarError into KeyGenError.
    #[error("Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),

    // 2. Errors from Argon2 key derivation
    // This allows you to propagate the specific Argon2 errors.
    #[error("Key Derivation failed: {0}")]
    KdfError(#[from] argon2::Error),

    // 3. Errors from Hex decoding
    // This handles cases where the input hash string isn't valid hex.
    #[error("Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),

    // 4. Custom, non-propagated errors (e.g., missing parameter logic)
    // This is for errors you create directly.
    #[error("Key length must be greater than zero.")]
    InvalidKeyLength,
}

// Define the desired key length (e.g., 32 bytes for an AES-256 key)
pub const KEY_LENGTH: usize = 32;
// This is the size of the Nonce/IV (12 bytes)
pub const NONCE_LENGTH: usize = 12;

pub enum KeyType {
    RedisCoordinates,
    KmsCoordinates,
}

/// Generates a strong cryptographic key using Argon2 KDF.
///
/// The `public_hash` acts as the secret, and a unique, application-specific
/// salt is pulled from environment variables.
pub fn generate_key(public_hash: &str, key_type: KeyType) -> Result<[u8; KEY_LENGTH], KeyGenError> {
    dotenv::dotenv().ok();

    // 1. Retrieve the unique, secret application salt
    // NOTE: This salt is a secret that should be long and randomly generated once.
    let dotenv_salt = match key_type {
        KeyType::RedisCoordinates => env::var("REDIS_KEY_COORDINATES_SALT")?,
        KeyType::KmsCoordinates => env::var("KMS_KEY_COORDINATES_SALT")?,
    };

    // 2. Decode the inputs from hex (this is where you use your HexDecodeError)
    let secret_bytes = hex::decode(public_hash)?;
    let salt_bytes = hex::decode(dotenv_salt)?;

    let mut generated_key = [0u8; KEY_LENGTH];
    let kdf_result =
        Argon2::default().hash_password_into(&secret_bytes, &salt_bytes, &mut generated_key);

    match kdf_result {
        Ok(_) => Ok(generated_key),
        Err(e) => Err(KeyGenError::KdfError(e)),
    }
}

pub fn generate_timestamp_hash(timestamp_in_nanoseconds: &u128) -> String {
    let random_seed: u128 = rand::thread_rng().r#gen();

    // Combine the bytes of both inputs
    let mut combined_input = timestamp_in_nanoseconds.to_be_bytes().to_vec();
    combined_input.extend_from_slice(&random_seed.to_be_bytes());

    // Hash the large combined input
    let mut hasher = Sha256::new();
    hasher.update(&combined_input);

    hex::encode(hasher.finalize())
}
