// Declares the internal engine module, making its contents available to the crate root.
mod engine;

use axum::{Router, routing::post};
use std::env;
use std::process;
use std::sync::Arc;
use tokio::net::TcpListener;

// Import specific handlers and services from the defined modules.
use crate::engine::api::handlers::*;
use crate::engine::helpers::RedisClient;
use crate::engine::models::identifier::IdentifierService;
use crate::engine::models::identity::IdentityService;
use crate::engine::models::signature::SignatureService;

/// The asynchronous main entry point for the application.
///
/// This function handles environment setup, resource initialization, router definition,
/// and starting the Axum server.
#[tokio::main]
async fn main() {
    // 1. Load environment variables.
    // Loads variables from the optional `.env` file into the environment.
    dotenv::dotenv().ok();

    // 2. Load configuration with safe fallbacks.

    // Retrieve the Redis connection URL, providing a warning and a default if not found.
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| {
        eprintln!("WARNING: REDIS_URL not set. Defaulting to 'redis://127.0.0.1/'");
        "redis://127.0.0.1/".to_string()
    });

    // Retrieve the network address for the server to listen on, providing a warning and a default.
    let listen_address = env::var("LISTEN_ADDRESS").unwrap_or_else(|_| {
        eprintln!("WARNING: LISTEN_ADDRESS not set. Defaulting to '0.0.0.0:3000'");
        "0.0.0.0:3000".to_string()
    });

    // 3. Initialize critical resources.

    // Attempt to establish a connection to Redis. This is a crucial dependency.
    // If connection fails, the application cannot run, so a fatal error is triggered.
    let redis_service = RedisClient::create_conn(&redis_url)
        .await
        .expect("FATAL ERROR: Failed to establish Redis connection. Please check the REDIS_URL and ensure the server is running.");

    // Create the central, immutable state object containing all services and clients.
    // Wrap it in an `Arc` (Atomic Reference Counted) for thread-safe sharing across all request handlers.
    let shared_states = Arc::new(InfinityStates {
        // Services are typically unit structs, so they are initialized without arguments.
        identity_service: IdentityService {},
        identifier_service: IdentifierService {},
        signature_service: SignatureService {},
        // The initialized Redis connection is moved into the shared state.
        redis_service: redis_service,
    });

    // 4. Define the Axum Router and API endpoints.
    let npie_engine = Router::new()
        // POST /v1/identity/encrypt: Endpoint for encrypting PII and generating a new record.
        .route("/v1/identity/encrypt", post(create_identity_handler))
        // POST /v1/identity/decrypt: Endpoint for retrieving and decrypting an existing record using a signature.
        .route("/v1/identity/decrypt", post(retrieve_and_decrypt_handler))
        // POST /v1/signature/decouple: Endpoint for parsing a raw signature string into its components.
        .route("/v1/signature/decouple", post(decouple_signature_handler))
        // Attach the shared application state to the router, making it available to all handlers.
        .with_state(shared_states);

    // 5. Bind the TCP Listener.

    // Attempt to bind the socket to the configured address.
    let listener = TcpListener::bind(&listen_address)
        .await
        .unwrap_or_else(|e| {
            // If binding fails (e.g., address already in use, invalid port), log the error.
            eprintln!(
                "FATAL ERROR: Failed to bind to address {}: {}",
                listen_address, e
            );
            // Exit the process immediately with a non-zero exit code (1) to signal failure.
            process::exit(1);
        });

    // 6. Serve the Application.

    // Log the successful startup address to the console.
    println!(
        "🚀 Server successfully launched on http://{}",
        listen_address
    );
    // Start the Axum server, passing the bound listener and the configured router.
    axum::serve(listener, npie_engine)
        .await
        .expect("FATAL ERROR: Axum server failed to start/run");
}
