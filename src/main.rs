mod engine;

use axum::{Router, routing::post};
use std::sync::Arc;
use tokio::net::TcpListener;
// Assuming dotenv is correctly available from main scope

use crate::engine::api::handlers::*;
use crate::engine::helpers::*;
use crate::engine::models::identifier::IdentifierService;
use crate::engine::models::identity::IdentityService;
use crate::engine::models::signature::SignatureService;

#[tokio::main]
async fn main() {
    dotenv::dotenv().ok();

    // FIX: Replaced unwrap() with expect() for safe startup handling.
    let redis_service = RedisClient::create_conn("redis://127.0.0.1/")
        .await
        .expect("FATAL ERROR: Failed to establish Redis connection. Please check the server and connection string.");

    let shared_states = Arc::new(InfinityStates {
        // Assuming IdentityService, IdentifierService, and SignatureService are unit structs
        identity_service: IdentityService {},
        identifier_service: IdentifierService {},
        signature_service: SignatureService {},
        redis_service: redis_service,
    });

    let npie_engine = Router::new()
        .route("/v1/identity/encrypt", post(create_identity_handler))
        .route("/v1/identity/decrypt", post(retrieve_and_decrypt_handler))
        .route("/v1/signature/decouple", post(decouple_signature_handler))
        .with_state(shared_states);

    let listener = match TcpListener::bind("0.0.0.0:3000").await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind to port 3000: {}", e);
            return;
        }
    };

    println!("🚀 Server successfully launched on http://0.0.0.0:3000");
    axum::serve(listener, npie_engine)
        .await
        .expect("Server failed to start");
}
