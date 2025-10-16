use thiserror::Error;

// 4. SIGNATURE COMPONENTS: Parsed from the user-provided signature.
#[derive(Debug)]
pub struct Signature {
    pub timestamp_hash: String,
    pub nonce_hash: String,
}

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("S601: Invalid signature format")]
    InvalidSignature,
}

impl Signature {
    pub fn decouple(coupled_signature: &str) -> Result<Self, SignatureError> {
        const PREFIX: &str = "NPI::SIG::";
        const SEPARATOR: char = ':';

        match coupled_signature.strip_prefix(PREFIX) {
            Some(stripped_signature) => {
                let parts: Vec<&str> = stripped_signature.split(SEPARATOR).collect();
                if parts.len() != 2 {
                    return Err(SignatureError::InvalidSignature);
                }
                let timestamp_hash = parts[0].to_string();
                let nonce_hash = parts[1].to_string();
                Ok(Signature {
                    nonce_hash,
                    timestamp_hash,
                })
            }
            None => Err(SignatureError::InvalidSignature),
        }
    }

    pub fn couple(&self) -> String {
        let coupled_signature = format!("NPI::SIG::{}:{}", self.timestamp_hash, self.nonce_hash);

        coupled_signature
    }
}
