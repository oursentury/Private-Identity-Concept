use serde::{Deserialize, Serialize};
use thiserror::Error;

// Constants defined outside the function for efficiency and clarity
const PREFIX: &str = "NPI::SIG::";
const SEPARATOR: char = ':';

// 4. SIGNATURE COMPONENTS: Parsed from the user-provided signature.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Signature {
    pub timestamp_hash: String,
    pub nonce_hash: String,
}

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("S601: Invalid signature format")]
    InvalidSignature,
}

pub struct SignatureService;

impl SignatureService {
    pub fn decouple(&self, coupled_signature: &str) -> Result<Signature, SignatureError> {
        match coupled_signature.strip_prefix(PREFIX) {
            Some(stripped_signature) => {
                let parts: Vec<&str> = stripped_signature.split(SEPARATOR).collect();

                // 1. Check for exactly two parts.
                if parts.len() != 2 {
                    return Err(SignatureError::InvalidSignature);
                }

                // 2. Check that neither part is empty (e.g., handles "hash1:" or ":hash2").
                let timestamp_hash = parts[0];
                let nonce_hash = parts[1];

                if timestamp_hash.is_empty() || nonce_hash.is_empty() {
                    return Err(SignatureError::InvalidSignature);
                }

                Ok(Signature {
                    nonce_hash: nonce_hash.to_string(),
                    timestamp_hash: timestamp_hash.to_string(),
                })
            }
            None => Err(SignatureError::InvalidSignature),
        }
    }

    pub fn couple(signature: &Signature) -> String {
        let coupled_signature = format!(
            "{}{}{}{}",
            PREFIX,
            signature.timestamp_hash,
            SEPARATOR,
            signature.nonce_hash,
            // Note: If you want to include the SEPARATOR after the nonce as well (e.g., NPI::SIG::hash1:hash2:),
            // you'd add another SEPARATOR here, but the current format is cleaner.
        );

        coupled_signature
    }
}
