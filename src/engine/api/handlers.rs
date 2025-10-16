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

// Relying on the 'use' statements above to bring IdentityService, IdentifierService,
// and SignatureService into scope.

pub struct InfinityStates {
    pub identity_service: IdentityService,
    pub identifier_service: IdentifierService,
    pub signature_service: SignatureService,
    pub redis_service: RedisClient,
}

#[derive(Serialize)]
pub struct ApiError {
    pub code: u16,
    pub message: String,
}

type SharedState = Arc<InfinityStates>;

// Function to convert generic service errors into HTTP response
#[allow(dead_code)]
fn handle_service_error<E>(e: E) -> (StatusCode, Json<ApiError>)
where
    E: std::fmt::Display,
{
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("Service failed: {}", e),
    };
    (status, Json(error_response))
}

// --- Specific Error Handlers ---

fn handle_identity_error(e: IdentityError) -> (StatusCode, Json<ApiError>) {
    let status = match e {
        // Example: Map environment errors to Service Unavailable
        IdentityError::EnvironmentError(_) => StatusCode::SERVICE_UNAVAILABLE,
        // Example: Map serialization/cipher errors to Bad Request
        _ => StatusCode::BAD_REQUEST,
    };
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("{}", e),
    };
    (status, Json(error_response))
}

fn handle_identifier_error(e: IdentifierError) -> (StatusCode, Json<ApiError>) {
    let status = match e {
        IdentifierError::DataNotFoundError(_) => StatusCode::NOT_FOUND,
        IdentifierError::DecipherError(_) => StatusCode::UNAUTHORIZED, // IR503 Tampering/Bad Hash
        _ => StatusCode::BAD_REQUEST,
    };
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("{}", e),
    };
    (status, Json(error_response))
}

fn handle_signature_error(e: SignatureError) -> (StatusCode, Json<ApiError>) {
    // InvalidSignature (S601) usually maps to a 400 Bad Request
    let status = StatusCode::BAD_REQUEST;
    let error_response = ApiError {
        code: status.as_u16(),
        message: format!("{}", e),
    };
    (status, Json(error_response))
}

// --- HANDLERS ---

// Encrypt Endpoint: IdentityService
pub async fn create_identity_handler(
    // FIX 1: Use 'core' instead of '_core' so we can access its fields
    State(core): State<SharedState>,
    Json(payload): Json<EncryptRequest>,
) -> Result<Json<EncryptResponse>, (StatusCode, Json<ApiError>)> {
    // FIX 1: Clone the Arc<InfinityStates> reference to move it into the spawn_blocking closure
    let identity_controller = core.identity_service.clone();
    // 1. Access the Redis Client from the shared state
    let redis_client = core.redis_service.clone();

    // 2. Build the Identity struct from the request and internal data
    let identity = Identity {
        profile: payload.profile,
        creation_timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            // Use unwrap_or_default() for safer handling of time errors
            .unwrap_or_default()
            .as_secs(),
        kms_coordinates: payload.kms_coordinates,
    };

    // 3. Execute the synchronous/blocking encryption logic on a thread pool
    let join_result = task::spawn_blocking(move || {
        // FIX 2: Call the service via the cloned instance
        identity_controller.encrypt(identity.clone(), redis_client)
    })
    .await;

    // 3a. Handle the JoinError (if thread panicked/failed), mapping to IdentityError
    let service_result = join_result.map_err(|e| {
        eprintln!("Blocking thread panicked or failed: {:?}", e);
        IdentityError::EnvironmentError(std::env::VarError::NotPresent)
    });

    // 3b. Convert the outer IdentityError (from JoinError) to the Axum response
    let inner_result = service_result.map_err(handle_identity_error)?;

    // 3c. Handle the inner IdentityError (from the service logic)
    // FIX 2: Propagate the inner error using the handler
    let result = inner_result.map_err(handle_identity_error).await?;

    // 4. Map the result to the response model and return 201 Created
    Ok(Json(EncryptResponse {
        identifier: result.identifier,
        signature: result.signature,
    }))
}

// Decrypt Endpoint: IdentifierService
pub async fn retrieve_and_decrypt_handler(
    State(core): State<SharedState>,
    Json(payload): Json<DecryptRequest>,
) -> Result<Json<DecryptResponse>, (StatusCode, Json<ApiError>)> {
    // 1. Access the Redis Client from the shared state
    let redis_client = &core.redis_service;

    // 2. Call the core logic function (already async)
    let identity = core
        .identifier_service
        .validate_and_decrypt(redis_client, &payload.signature)
        .await
        .map_err(handle_identifier_error)?; // Propagate errors using the custom handler

    // 3. Return the decrypted identity wrapped in the response model
    Ok(Json(DecryptResponse { identity }))
}

// Decouple Endpoint: SignatureService
pub async fn decouple_signature_handler(
    // State is included even if not used, for consistency across handlers
    State(_core): State<SharedState>,
    Json(payload): Json<DecoupleRequest>,
) -> Result<Json<Signature>, (StatusCode, Json<ApiError>)> {
    // 1. Capture the synchronous logic for blocking thread pool
    let coupled_signature = payload.coupled_signature;

    // 2. Execute the synchronous/blocking logic on a thread pool
    let join_result =
        task::spawn_blocking(move || _core.signature_service.decouple(&coupled_signature)).await;

    // 2a. Handle the JoinError (if thread panicked/failed), mapping to SignatureError
    let service_result = join_result.map_err(|_| SignatureError::InvalidSignature);

    // 2b. Convert the outer SignatureError (from JoinError) to the Axum response
    let inner_result = service_result.map_err(handle_signature_error)?;

    // 2c. Handle the inner SignatureError (from the service logic)
    // FIX 3: Propagate the inner error using the handler (removed the panicking .unwrap())
    let result = inner_result.map_err(handle_signature_error)?;

    // 3. Return the parsed Signature struct
    Ok(Json(result))
}
