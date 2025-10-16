// Entry point for the Infinity NPI Engine
mod engine;

use axum::{Router, routing::post};
use std::env;
use std::process;
use std::sync::Arc;
use tokio::net::TcpListener; // Used for controlled exit on fatal startup error

use crate::engine::api::handlers::*;
use crate::engine::helpers::RedisClient;
use crate::engine::models::identifier::IdentifierService;
use crate::engine::models::identity::IdentityService;
use crate::engine::models::signature::SignatureService;

#[tokio::main]
async fn main() {
    // 1. Load environment variables (crucial for salts and URLs)
    dotenv::dotenv().ok();

    // 2. Load configuration with safe fallbacks
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| {
        eprintln!("WARNING: REDIS_URL not set. Defaulting to 'redis://127.0.0.1/'");
        "redis://127.0.0.1/".to_string()
    });

    let listen_address = env::var("LISTEN_ADDRESS").unwrap_or_else(|_| {
        eprintln!("WARNING: LISTEN_ADDRESS not set. Defaulting to '0.0.0.0:3000'");
        "0.0.0.0:3000".to_string()
    });

    // 3. Initialize critical resources (Fails on unwrap/expect if resource is unavailable)
    let redis_service = RedisClient::create_conn(&redis_url)
        .await
        .expect("FATAL ERROR: Failed to establish Redis connection. Please check the REDIS_URL and ensure the server is running.");

    let shared_states = Arc::new(InfinityStates {
        // Services are unit structs, so they are initialized simply
        identity_service: IdentityService {},
        identifier_service: IdentifierService {},
        signature_service: SignatureService {},
        redis_service: redis_service,
    });

    // 4. Define the Axum Router
    let npie_engine = Router::new()
        .route("/v1/identity/encrypt", post(create_identity_handler))
        .route("/v1/identity/decrypt", post(retrieve_and_decrypt_handler))
        .route("/v1/signature/decouple", post(decouple_signature_handler))
        .with_state(shared_states);

    // 5. Bind the TCP Listener (Handles failure gracefully with controlled exit)
    let listener = TcpListener::bind(&listen_address)
        .await
        .unwrap_or_else(|e| {
            eprintln!(
                "FATAL ERROR: Failed to bind to address {}: {}",
                listen_address, e
            );
            process::exit(1); // Controlled process exit
        });

    // 6. Serve the Application
    println!(
        "🚀 Server successfully launched on http://{}",
        listen_address
    );
    axum::serve(listener, npie_engine)
        .await
        .expect("FATAL ERROR: Axum server failed to start/run");
}
