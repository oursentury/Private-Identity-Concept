use argon2::Argon2;
use hex;
use rand::Rng;
use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands, RedisError};
use sha2::{Digest, Sha256};
use std::env;
use std::env::VarError;
use thiserror::Error;

// FIX 2: Removed redundant 'use crate::engine::helpers;'

// Define all possible error states for your key generation module
#[derive(Debug, Error)]
pub enum KeyGenError {
    // 1. Errors from the environment (e.g., .env file or system vars)
    // The #[from] attribute automatically implements the From trait,
    // allowing the '?' operator to convert VarError into KeyGenError.
    #[error("KG701: Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),

    // 2. Errors from Argon2 key derivation
    // This allows you to propagate the specific Argon2 errors.
    #[error("KG702: Key Derivation failed: {0}")]
    KdfError(#[from] argon2::Error),

    // 3. Errors from Hex decoding
    // This handles cases where the input hash string isn't valid hex.
    #[error("KG703: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),
}

// Define the desired key length (e.g., 32 bytes for an AES-256 key)
pub const KEY_LENGTH: usize = 32;
// This is the size of the Nonce/IV (12 bytes)
pub const NONCE_LENGTH: usize = 12;

pub enum KeyType {
    RedisCoordinates,
    EncryptionKey,
}

/// Generates a strong cryptographic key using Argon2 KDF.
///
/// The `public_hash` acts as the secret, and a unique, application-specific
/// salt is pulled from environment variables.
pub fn generate_key(public_hash: &str, key_type: KeyType) -> Result<[u8; KEY_LENGTH], KeyGenError> {
    // FIX 1: Removed redundant dotenv::dotenv().ok();
    // Environment loading must be done once in main.

    // 1. Retrieve the unique, secret application salt
    // NOTE: This salt is a secret that should be long and randomly generated once.
    let dotenv_salt = match key_type {
        KeyType::RedisCoordinates => env::var("REDIS_KEY_COORDINATES_SALT")?,
        KeyType::EncryptionKey => env::var("ENCRYPTION_KEY_SALT")?,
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
    // FIX 3: Simplified r#gen() to gen()
    let random_seed: u128 = rand::thread_rng().r#gen();

    // Combine the bytes of both inputs
    let mut combined_input = timestamp_in_nanoseconds.to_be_bytes().to_vec();
    combined_input.extend_from_slice(&random_seed.to_be_bytes());

    // Hash the large combined input
    let mut hasher = Sha256::new();
    hasher.update(&combined_input);

    hex::encode(hasher.finalize())
}

#[derive(Clone)]
pub struct RedisClient {
    connection: MultiplexedConnection,
}

impl RedisClient {
    pub async fn create_conn(url: &str) -> Result<Self, redis::RedisError> {
        let client = redis::Client::open(url)?;
        let con = client.get_multiplexed_tokio_connection().await?;

        // PING check remains good (note: the 'mut' on 'con' is no longer needed
        // because MultiplexedConnection implements AsyncCommands on &self,
        // but older versions might need a clone/mut). Let's keep it clean:
        let mut ping_con = con.clone();
        let ping_result: String = redis::cmd("PING").query_async(&mut ping_con).await?;

        match ping_result.as_str() {
            "PONG" => Ok(RedisClient { connection: con }),
            _ => Err(RedisError::from((
                redis::ErrorKind::IoError,
                "Redis PING check failed during connection validation.",
            ))),
        }
    }

    #[allow(dead_code)]
    pub async fn set_value_with_key(
        &self,
        key: &str,
        value: &Vec<u8>,
    ) -> Result<(), redis::RedisError> {
        // Since RedisClient is cloneable, `self.connection` can be cloned
        // to pass ownership into the async method if needed, but it works
        // on a borrowed reference for simple commands.
        let mut con = self.connection.clone();
        Ok(con.set(key, value).await?)
    }

    pub async fn get_value_with_key(&self, key: &String) -> Result<Vec<u8>, redis::RedisError> {
        // Clone the existing MultiplexedConnection (cheap and fast)
        let mut con = self.connection.clone();

        // Use the idiomatic AsyncCommands trait method
        let value: Vec<u8> = con.get(key).await?;

        // FIX: Check for empty vector, which redis-rs returns when key is not found.
        if value.is_empty() {
            // Explicitly convert this 'not found' state into a RedisError.
            // This error will be propagated and mapped to IdentifierError::DataNotFoundError
            // in the calling module.
            return Err(RedisError::from((
                redis::ErrorKind::ResponseError, // Use a reliable error kind
                "The key was not found in the data store.",
            )));
        }

        Ok(value)
    }
}
