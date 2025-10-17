use crate::engine::api::exposed::*; // Assuming this includes EncryptRequest, DecryptRequest, etc.
use crate::engine::helpers::RedisClient;
use crate::engine::models::identifier::{IdentifierError, IdentifierService};
use crate::engine::models::identity::{Identity, IdentityError, IdentityService};
use crate::engine::models::signature::{Signature, SignatureError, SignatureService};
use axum::{Json, extract::State, http::StatusCode};
use futures_util::future::TryFutureExt;
use serde::Serialize;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::task;

// --- Central State and Boilerplate ---

/// A container structure holding all necessary service instances and client connections.
///
/// This state object is shared across all request handlers using `Arc` and Axum's `State` extractor.
pub struct InfinityStates {
    /// Service responsible for encrypting data and building the Identity payload.
    pub identity_service: IdentityService,
    /// Service responsible for storing, retrieving, and decrypting Identifier records.
    pub identifier_service: IdentifierService,
    /// Service responsible for coupling and decoupling the standard signature string format.
    pub signature_service: SignatureService,
    /// The asynchronous client connection pool for the Redis database.
    pub redis_service: RedisClient,
}

/// A standardized error response structure for API endpoints.
///
/// Ensures a consistent JSON response format for all application errors.
#[derive(Serialize)]
pub struct ApiError {
    /// The HTTP status code of the error response (e.g., 400, 500).
    pub code: u16,
    /// A detailed, human-readable message describing the error, often including the internal error code.
    pub message: String,
}

/// Type alias for the shared, thread-safe application state.
///
/// Uses `Arc` (Atomically Reference Counted) to enable safe sharing across asynchronous tasks.
type SharedState = Arc<InfinityStates>;

/// Generic handler to convert any service error into a standardized HTTP 500 response.
///
/// This is used as a safety net for unexpected errors that don't fit specific mapped types.
///
/// # Arguments
/// * `e`: The error object implementing `std::fmt::Display`.
///
/// # Returns
/// A tuple containing the HTTP status code and the JSON error response.
#[allow(dead_code)]
fn handle_service_error<E>(e: E) -> (StatusCode, Json<ApiError>)
where
    E: std::fmt::Display,
{
    // Default to Internal Server Error (500) for unhandled service failures.
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("Service failed: {}", e),
    };
    (status, Json(error_response))
}

// --- Specific Error Handlers ---

/// Maps specific `IdentityError` variants to appropriate HTTP status codes.
///
/// This is primarily used by the encryption endpoint (`create_identity_handler`).
fn handle_identity_error(e: IdentityError) -> (StatusCode, Json<ApiError>) {
    let status = match e {
        // Environment errors (e.g., missing secrets) indicate the server cannot function correctly.
        IdentityError::EnvironmentError(_) => StatusCode::SERVICE_UNAVAILABLE,
        // Serialization, cipher errors, or invalid hex input typically mean malformed client input or configuration.
        IdentityError::SerializationError(_)
        | IdentityError::CipherError(_)
        | IdentityError::HexDecodeError(_)
        | IdentityError::CoordinatesRetrievalError(_) => StatusCode::BAD_REQUEST,
    };
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("{}", e),
    };
    (status, Json(error_response))
}

/// Maps specific `IdentifierError` variants to appropriate HTTP status codes.
///
/// This is primarily used by the decryption endpoint (`retrieve_and_decrypt_handler`).
fn handle_identifier_error(e: IdentifierError) -> (StatusCode, Json<ApiError>) {
    let status = match e {
        // Data not found in Redis.
        IdentifierError::DataNotFoundError(_) => StatusCode::NOT_FOUND,
        // Decipher failure (IR503) strongly suggests tampering or incorrect credentials (signature).
        IdentifierError::DecipherError(_) => StatusCode::UNAUTHORIZED,
        // Other errors (key derivation, invalid nonce size, hex decode) indicate bad client input or server configuration issues.
        _ => StatusCode::BAD_REQUEST,
    };
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("{}", e),
    };
    (status, Json(error_response))
}

/// Maps specific `SignatureError` variants to appropriate HTTP status codes.
///
/// This is used by the decoupling endpoint (`decouple_signature_handler`).
fn handle_signature_error(e: SignatureError) -> (StatusCode, Json<ApiError>) {
    // `InvalidSignature` (S601) is the only defined error and maps directly to client-side input validation failure.
    let status = StatusCode::BAD_REQUEST;
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("{}", e),
    };
    (status, Json(error_response))
}

// --- HANDLERS ---

/// API handler for the `/encrypt` endpoint. Encrypts PII and stores the coordinates.
///
/// This function utilizes `tokio::task::spawn_blocking` because the cryptographic and key derivation
/// operations are CPU-bound and should not block the main asynchronous runtime thread.
///
/// # Arguments
/// * `core`: Shared application state containing all services.
/// * `payload`: The PII and KMS coordinates from the client request.
///
/// # Returns
/// `Ok(Json<EncryptResponse>)` on success, or an error tuple on failure.
pub async fn create_identity_handler(
    State(core): State<SharedState>,
    Json(payload): Json<EncryptRequest>,
) -> Result<Json<EncryptResponse>, (StatusCode, Json<ApiError>)> {
    // Clone the IdentityService instance to move it safely into the blocking thread.
    let identity_controller = core.identity_service.clone();
    // Clone the RedisClient reference to move it safely into the blocking thread.
    let redis_client = core.redis_service.clone();

    // 1. Construct the complete `Identity` structure from the request payload.
    let identity = Identity {
        profile: payload.profile,
        // Calculate the creation timestamp in seconds since the Unix epoch.
        creation_timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            // Use `unwrap_or_default()` as a fallback in case the system clock is set before the epoch.
            .unwrap_or_default()
            .as_secs(),
        kms_coordinates: payload.kms_coordinates,
    };

    // 2. Execute the CPU-intensive encryption logic on a dedicated thread pool.
    let join_result = task::spawn_blocking(move || {
        // The service call is non-async, requiring `spawn_blocking`.
        identity_controller.encrypt(identity.clone(), redis_client)
    })
    .await;

    // 3. Process the result from the blocking thread.

    // 3a. Handle `tokio::task::JoinError` (thread panic or failure).
    let service_result = join_result.map_err(|e| {
        eprintln!("Blocking thread panicked or failed: {:?}", e);
        // Map the thread panic/failure to a generic service error for consistent handling.
        IdentityError::EnvironmentError(std::env::VarError::NotPresent)
    });

    // 3b. Handle the outer error (from JoinError) using the identity error handler.
    let inner_result = service_result.map_err(handle_identity_error)?;

    // 3c. Handle the inner result (the `Result` returned by `identity_controller.encrypt`).
    // The `TryFutureExt` trait (via `.await` and `?`) is used here to ensure
    // the inner result is handled correctly by the error map.
    let result = inner_result.map_err(handle_identity_error).await?;

    // 4. Map the final successful result to the API response model.
    Ok(Json(EncryptResponse {
        identifier: result.identifier,
        signature: result.signature,
    }))
}

/// API handler for the `/decrypt` endpoint. Retrieves and decrypts the identity record.
///
/// This function calls the core decryption logic, which handles async Redis retrieval and
/// synchronous cryptographic operations within the service itself.
///
/// # Arguments
/// * `core`: Shared application state containing all services.
/// * `payload`: The signature required for validation and key derivation.
///
/// # Returns
/// `Ok(Json<DecryptResponse>)` on successful decryption, or an error tuple on failure.
pub async fn retrieve_and_decrypt_handler(
    State(core): State<SharedState>,
    Json(payload): Json<DecryptRequest>,
) -> Result<Json<DecryptResponse>, (StatusCode, Json<ApiError>)> {
    // 1. Get a reference to the Redis Client and the IdentifierService.
    let redis_client = &core.redis_service;

    // 2. Call the asynchronous core logic to validate the signature, retrieve the data, and decrypt.
    let identity = core
        .identifier_service
        .validate_and_decrypt(redis_client, &payload.signature)
        .await
        .map_err(handle_identifier_error)?; // Propagate IdentifierError using the custom handler.

    // 3. Return the decrypted identity wrapped in the response model.
    Ok(Json(DecryptResponse { identity }))
}

/// API handler for the `/decouple` endpoint. Parses a raw signature string into its components.
///
/// This operation is synchronous (CPU-bound string manipulation) and is executed on the blocking thread pool.
///
/// # Arguments
/// * `_core`: Shared application state (used here primarily to access the service instance).
/// * `payload`: The raw coupled signature string.
///
/// # Returns
/// `Ok(Json<Signature>)` on successful parsing, or an error tuple on failure.
pub async fn decouple_signature_handler(
    // State is required by Axum for handler consistency, even if only part of it is used.
    State(core): State<SharedState>,
    Json(payload): Json<DecoupleRequest>,
) -> Result<Json<Signature>, (StatusCode, Json<ApiError>)> {
    // 1. Clone the signature service instance and the coupled signature string to move into the thread.
    let signature_service = core.signature_service.clone();
    let coupled_signature = payload.coupled_signature;

    // 2. Execute the synchronous string parsing logic on a dedicated thread pool.
    let join_result =
        task::spawn_blocking(move || signature_service.decouple(&coupled_signature)).await;

    // 2a. Handle `tokio::task::JoinError` (thread panic/failure).
    let service_result = join_result.map_err(|_| SignatureError::InvalidSignature);

    // 2b. Handle the outer error (from JoinError) using the signature error handler.
    let inner_result = service_result.map_err(handle_signature_error)?;

    // 2c. Handle the inner result (the `Result` returned by `signature_service.decouple`).
    let result = inner_result.map_err(handle_signature_error)?;

    // 3. Return the parsed Signature struct.
    Ok(Json(result))
}
