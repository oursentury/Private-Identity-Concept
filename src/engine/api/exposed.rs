use crate::engine::models::identifier::Identifier;
use crate::engine::models::identity::*;
use crate::engine::models::signature::Signature;
use serde::{Deserialize, Serialize};

// The data the user POSTs to the API
#[derive(Deserialize)]
pub struct EncryptRequest {
    // Contains all the PII fields
    #[serde(flatten)]
    pub profile: Profile,

    // The user might supply the KMS coordinates, otherwise it's internally generated.
    // For this example, let's include it in the request.
    pub kms_coordinates: String,
}

#[derive(Serialize)]
pub struct EncryptResponse {
    pub identifier: Identifier,
    pub signature: String,
}

#[derive(serde::Deserialize)]
pub struct DecryptRequest {
    // We expect the user to send the full signature object
    pub signature: Signature,
}

#[derive(serde::Serialize)]
pub struct DecryptResponse {
    // Return the decrypted Identity object
    pub identity: Identity,
}

// The data the user POSTs to the API
#[derive(Deserialize)]
pub struct DecoupleRequest {
    // The raw string provided by the user (e.g., "NPI::SIG::hash1:hash2")
    pub coupled_signature: String,
}
