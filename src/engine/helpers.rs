use argon2::Argon2;
use hex;
use rand::Rng;
use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands, RedisError};
use sha2::{Digest, Sha256};
use std::env;
use std::env::VarError;
use thiserror::Error;

/// Enumeration defining all possible error states that can occur during key generation (KDF) processes.
#[derive(Debug, Error)]
pub enum KeyGenError {
    /// Error variant for failures when retrieving environment variables (e.g., salts).
    ///
    /// The `#[from]` attribute enables automatic conversion from `std::env::VarError`
    /// when using the `?` operator.
    #[error("KG701: Environment variable error: {0}")]
    EnvironmentError(#[from] VarError),

    /// Error variant for failures during the cryptographic key derivation function (Argon2).
    ///
    /// The `#[from]` attribute allows automatic conversion from `argon2::Error`.
    #[error("KG702: Key Derivation failed: {0}")]
    KdfError(#[from] argon2::Error),

    /// Error variant for failures when decoding hexadecimal strings into raw bytes.
    ///
    /// This handles cases where input hashes or salts are malformed.
    #[error("KG703: Invalid hex input: {0}")]
    HexDecodeError(#[from] hex::FromHexError),
}

/// Defines the mandatory output length for derived cryptographic keys in bytes (e.g., 32 bytes for AES-256).
pub const KEY_LENGTH: usize = 32;
/// Defines the standard length for the AES-GCM Nonce (Initialization Vector) in bytes (12 bytes).
pub const NONCE_LENGTH: usize = 12;

/// Enumeration defining the purpose of the key being generated, which dictates the salt used.
pub enum KeyType {
    /// Key used as the coordinate/lookup key in the Redis database.
    RedisCoordinates,
    /// Key used as the symmetric encryption key (e.g., for AES-256 GCM).
    EncryptionKey,
}

/// Generates a strong cryptographic key using the Argon2 Key Derivation Function (KDF).
///
/// This function is deterministic for a given `public_hash` and the application's environment-defined salt.
///
/// # Arguments
/// * `public_hash`: A secret hash (e.g., nonce hash or timestamp hash) that acts as the password input.
/// * `key_type`: Specifies the intended use of the key, which selects the appropriate application salt.
///
/// # Returns
/// * `Ok([u8; KEY_LENGTH])`: The derived key as a fixed-size byte array.
/// * `Err(KeyGenError)`: If environment variables are missing, hex decoding fails, or Argon2 encounters an error.
pub fn generate_key(public_hash: &str, key_type: KeyType) -> Result<[u8; KEY_LENGTH], KeyGenError> {
    // 1. Retrieve the unique, secret application salt based on the `KeyType`.
    let dotenv_salt = match key_type {
        // Use a salt specific to deriving Redis lookup keys.
        KeyType::RedisCoordinates => env::var("REDIS_KEY_COORDINATES_SALT")?,
        // Use a salt specific to deriving the actual encryption key.
        KeyType::EncryptionKey => env::var("ENCRYPTION_KEY_SALT")?,
    };

    // 2. Decode the hex-encoded inputs into raw bytes.
    // The `?` operator handles `hex::FromHexError`, converting it to `KeyGenError::HexDecodeError`.
    let secret_bytes = hex::decode(public_hash)?;
    let salt_bytes = hex::decode(dotenv_salt)?;

    // 3. Perform the Key Derivation Function (KDF) using Argon2.
    // Initialize the output buffer with zeros.
    let mut generated_key = [0u8; KEY_LENGTH];
    // Execute the Argon2 hashing with default parameters. The `secret_bytes` acts as the password.
    let kdf_result =
        Argon2::default().hash_password_into(&secret_bytes, &salt_bytes, &mut generated_key);

    // 4. Handle the result of the KDF operation.
    match kdf_result {
        Ok(_) => Ok(generated_key),
        // Propagate any specific Argon2 error as a `KeyGenError::KdfError`.
        Err(e) => Err(KeyGenError::KdfError(e)),
    }
}

/// Generates a unique, cryptographically secure hash derived from a high-precision timestamp
/// and a random seed.
///
/// This hash is used as one component of the signature for replay attack mitigation and key derivation.
///
/// # Arguments
/// * `timestamp_in_nanoseconds`: The current system time since epoch in nanoseconds.
///
/// # Returns
/// * `String`: The resulting SHA-256 hash encoded as a hexadecimal string.
pub fn generate_timestamp_hash(timestamp_in_nanoseconds: &u128) -> String {
    // Generate a random 128-bit seed from the thread-local cryptographically secure random number generator.
    let random_seed: u128 = rand::thread_rng().r#gen();

    // 1. Combine the timestamp and the random seed bytes.
    let mut combined_input = timestamp_in_nanoseconds.to_be_bytes().to_vec();
    // Append the random seed bytes to ensure the hash is non-deterministic for the same time window.
    combined_input.extend_from_slice(&random_seed.to_be_bytes());

    // 2. Hash the combined input using SHA-256.
    let mut hasher = Sha256::new();
    hasher.update(&combined_input);

    // 3. Encode the final hash digest as a hexadecimal string.
    hex::encode(hasher.finalize())
}

/// A wrapper struct for the Redis client connection, providing thread-safe and idiomatic access.
#[derive(Clone)]
pub struct RedisClient {
    /// The asynchronous, multiplexed connection, allowing concurrent operations on a single connection.
    connection: MultiplexedConnection,
}

/// Implementation of core Redis functionalities for the application.
impl RedisClient {
    /// Creates a new `RedisClient` connection, opens the client, and validates the connection.
    ///
    /// # Arguments
    /// * `url`: The connection string for the Redis instance (e.g., "redis://127.0.0.1/").
    ///
    /// # Returns
    /// * `Ok(Self)`: A validated `RedisClient` instance.
    /// * `Err(redis::RedisError)`: If connection fails or the PING check returns an unexpected response.
    pub async fn create_conn(url: &str) -> Result<Self, redis::RedisError> {
        // 1. Open the Redis client.
        let client = redis::Client::open(url)?;
        // 2. Obtain the multiplexed, asynchronous Tokio connection.
        let con = client.get_multiplexed_tokio_connection().await?;

        // 3. Connection Validation: Perform an asynchronous PING check.
        // A clone is needed to pass a mutable reference to `query_async` in this specific setup,
        // although `MultiplexedConnection` usually allows `&self` for simple commands.
        let mut ping_con = con.clone();
        let ping_result: String = redis::cmd("PING").query_async(&mut ping_con).await?;

        // 4. Verify the PING response.
        match ping_result.as_str() {
            "PONG" => Ok(RedisClient { connection: con }),
            // If the response is anything other than "PONG", return a custom error.
            _ => Err(RedisError::from((
                redis::ErrorKind::IoError,
                "Redis PING check failed during connection validation.",
            ))),
        }
    }

    /// Asynchronously sets a key-value pair in Redis.
    ///
    /// # Arguments
    /// * `key`: The Redis key (the Redis coordinate string).
    /// * `value`: The ciphertext byte vector to be stored.
    ///
    /// # Returns
    /// * `Ok(())`: If the value is successfully set.
    /// * `Err(redis::RedisError)`: If a Redis operation fails.
    #[allow(dead_code)]
    pub async fn set_value_with_key(
        &self,
        key: &str,
        value: &Vec<u8>,
    ) -> Result<(), redis::RedisError> {
        // Clone the connection for an asynchronous command execution.
        let mut con = self.connection.clone();
        // Use the `set` command provided by `AsyncCommands`.
        Ok(con.set(key, value).await?)
    }

    /// Asynchronously retrieves a value from Redis using a key.
    ///
    /// # Arguments
    /// * `key`: The Redis key (the Redis coordinate string).
    ///
    /// # Returns
    /// * `Ok(Vec<u8>)`: The retrieved value as a byte vector.
    /// * `Err(redis::RedisError)`: If Redis communication fails or the key is not found.
    pub async fn get_value_with_key(&self, key: &String) -> Result<Vec<u8>, redis::RedisError> {
        // Clone the connection for an asynchronous command execution.
        let mut con = self.connection.clone();

        // Use the `get` command provided by `AsyncCommands`.
        let value: Vec<u8> = con.get(key).await?;

        // Critical Check: Redis returns an empty vector (`[]`) for keys that do not exist.
        if value.is_empty() {
            // Explicitly convert the "key not found" state into a structured `RedisError`.
            // This error will be specifically caught and mapped to `IdentifierError::DataNotFoundError`
            // in the calling `IdentifierService` module.
            return Err(RedisError::from((
                // Use `ResponseError` as the kind for a semantic error from the server.
                redis::ErrorKind::ResponseError,
                "The key was not found in the data store.",
            )));
        }

        Ok(value)
    }
}
