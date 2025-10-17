use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Defines the mandatory, fixed string prefix for all standard signatures.
///
/// This prefix acts as a simple versioning or identification header for the
/// signature scheme, ensuring that any payload lacking this exact header
/// is immediately rejected as malformed or non-compliant.
const PREFIX: &str = "NPI::SIG::";
/// Defines the single character used to delimit the two primary components
/// (timestamp hash and nonce hash) within the signature string.
const SEPARATOR: char = ':';

/// A data structure representing the two cryptographic components of a decoupled signature.
///
/// This structure is designed to hold the parsed and verified elements of a signature
/// received from a client, enabling easier processing and verification steps.
///
/// The use of `Debug` trait is essential for logging and debugging purposes.
/// `Serialize` and `Deserialize` traits enable easy conversion to/from common
/// data interchange formats like JSON, which is crucial for API interaction.
/// `Clone` allows for easy duplication of the signature object when necessary.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Signature {
    /// The cryptographic hash of the request timestamp.
    ///
    /// This component is typically used for replay attack mitigation via
    /// time-based validity checks. Stored as a `String` representing the
    /// hexadecimal or base64 encoding of the underlying hash.
    pub timestamp_hash: String,
    /// The cryptographic hash of the nonce (number used once).
    ///
    /// This component is crucial for ensuring message uniqueness and preventing
    /// replay attacks, usually by cross-referencing against a database of used nonces.
    /// Stored as a `String` for the same reasons as `timestamp_hash`.
    pub nonce_hash: String,
}

/// Enumeration of all possible production-grade errors that can occur during
/// signature processing, specifically during the decoupling (parsing) phase.
#[derive(Debug, Error)]
pub enum SignatureError {
    /// Error variant indicating the input signature string did not conform to
    /// the expected format (e.g., missing prefix, incorrect separator count, or empty components).
    ///
    /// The associated error code "S601" is a standard internal code for easy
    /// logging and client-side error handling documentation.
    #[error("S601: Invalid signature format")]
    InvalidSignature,
}

/// A service responsible for converting signatures between their coupled string
/// representation and their decoupled structured form.
///
/// This service encapsulates the business logic for parsing and formatting the
/// standardized signature string, promoting code cleanliness and testability.
#[derive(Debug, Clone)]
pub struct SignatureService;

/// Implementation block for the `SignatureService` providing the core coupling/decoupling logic.
impl SignatureService {
    /// Attempts to parse a coupled signature string into a structured `Signature` object.
    ///
    /// This function performs strict validation on the input format.
    ///
    /// # Arguments
    /// * `coupled_signature`: A string slice containing the full signature, e.g., "NPI::SIG::hash1:hash2".
    ///
    /// # Returns
    /// * `Ok(Signature)`: If the string is correctly formatted and parsed.
    /// * `Err(SignatureError::InvalidSignature)`: If any format validation fails.
    pub fn decouple(&self, coupled_signature: &str) -> Result<Signature, SignatureError> {
        // 1. Validate and strip the mandatory `PREFIX`.
        // If the prefix is not found, the `strip_prefix` returns `None`, indicating an invalid format.
        match coupled_signature.strip_prefix(PREFIX) {
            Some(stripped_signature) => {
                // The remaining string is split by the `SEPARATOR` character.
                let parts: Vec<&str> = stripped_signature.split(SEPARATOR).collect();

                // 2. Critical format check: The signature must contain exactly two components:
                // `timestamp_hash` and `nonce_hash`.
                if parts.len() != 2 {
                    // This handles cases like "NPI::SIG::hash1:hash2:hash3" or "NPI::SIG::hash1".
                    return Err(SignatureError::InvalidSignature);
                }

                // 3. Extract and cache the individual components for subsequent checks.
                let timestamp_hash = parts[0];
                let nonce_hash = parts[1];

                // 4. Component content check: Ensure neither hash component is an empty string.
                // This handles cases like "NPI::SIG::hash1:" or "NPI::SIG:::hash2" or "NPI::SIG:::" (after stripping prefix).
                if timestamp_hash.is_empty() || nonce_hash.is_empty() {
                    return Err(SignatureError::InvalidSignature);
                }

                // 5. Successful parsing: Convert the validated string slices to owned `String`s
                // for storage in the `Signature` struct.
                Ok(Signature {
                    nonce_hash: nonce_hash.to_string(),
                    timestamp_hash: timestamp_hash.to_string(),
                })
            }
            // Fallback for when the required `PREFIX` is missing from the input string.
            None => Err(SignatureError::InvalidSignature),
        }
    }

    /// Converts a structured `Signature` object back into its standardized,
    /// coupled string representation.
    ///
    /// # Arguments
    /// * `signature`: A reference to the structured `Signature` object to be serialized.
    ///
    /// # Returns
    /// * `String`: The fully formatted signature string, e.g., "NPI::SIG::hash1:hash2".
    pub fn couple(signature: &Signature) -> String {
        // Construct the final string using `format!` for efficient string building.
        let coupled_signature = format!(
            "{}{}{}{}",
            // 1. Prepend the mandatory system prefix.
            PREFIX,
            // 2. Insert the timestamp hash component.
            signature.timestamp_hash,
            // 3. Insert the required component separator.
            SEPARATOR,
            // 4. Append the nonce hash component.
            signature.nonce_hash,
        );

        coupled_signature
    }
}
