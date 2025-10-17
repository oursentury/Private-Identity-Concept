use crate::engine::models::identifier::Identifier;
use crate::engine::models::identity::*;
use crate::engine::models::signature::Signature;
use serde::{Deserialize, Serialize};

/// Data transfer object (DTO) representing the request payload for the encryption endpoint.
///
/// This structure captures the necessary data from the client to create a new encrypted identity record.
#[derive(Deserialize)]
pub struct EncryptRequest {
    /// The core Personally Identifiable Information (PII) of the subject.
    ///
    /// The `#[serde(flatten)]` attribute ensures that all fields within the `Profile`
    /// structure are treated as top-level fields in the incoming JSON/API request.
    pub profile: Profile,

    /// The unique coordinates or key required to later access the encryption key from a Key Management System (KMS).
    ///
    /// This is provided by the client, though in a real-world scenario, it might be
    /// derived server-side or handled as a separate, secret key identifier.
    pub kms_coordinates: String,
}

/// Data transfer object (DTO) representing the successful response payload from the encryption endpoint.
///
/// This structure provides the client with the necessary tokens and data to retrieve the record later.
#[derive(Serialize)]
pub struct EncryptResponse {
    /// The unencrypted identifier record, which contains the database coordinates and the ciphertext.
    pub identifier: Identifier,
    /// The standardized, coupled signature string (e.g., "PREFIX::hash1:hash2") required for decryption/validation.
    pub signature: String,
}

/// Data transfer object (DTO) representing the request payload for the decryption endpoint.
///
/// This structure expects the client to provide the proof of identity/ownership via the signature.
#[derive(serde::Deserialize)]
pub struct DecryptRequest {
    /// The structured signature object containing the timestamp hash and nonce hash.
    ///
    /// This is the primary credential used to locate the ciphertext and derive the decryption key.
    pub signature: Signature,
}

/// Data transfer object (DTO) representing the successful response payload from the decryption endpoint.
///
/// This structure contains the original PII and metadata after successful decryption.
#[derive(serde::Serialize)]
pub struct DecryptResponse {
    /// The fully decrypted and deserialized payload, including PII and creation metadata.
    pub identity: Identity,
}

/// Data transfer object (DTO) representing the request payload for a dedicated signature decoupling endpoint.
///
/// This endpoint allows a client to explicitly parse a raw signature string into its components.
#[derive(Deserialize)]
pub struct DecoupleRequest {
    /// The raw, coupled signature string provided by the user (e.g., "NPI::SIG::hash1:hash2").
    ///
    /// This input is expected to conform to the system's standardized signature format.
    pub coupled_signature: String,
}
