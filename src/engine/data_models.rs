use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BirthLocation {
    pub hospital_name: String,
    pub street_address: String,
    pub city: String,
    pub country: String,
    pub postal_code: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Gender {
    Male,
    Female,
}

// 1. IDENTITY: Contains ONLY the PII data.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Profile {
    pub given_names: String,
    pub surname: String,
    pub date_of_birth: u8,
    pub place_of_birth: BirthLocation,
    pub sex_at_birth: Gender,
    pub mothers_maiden_name: String,
}

// 2. ENCRYPTED CONTENT: The actual payload to be encrypted.
// Includes PII + critical metadata for checksum integrity.
#[derive(Serialize, Deserialize, Debug)]
pub struct Identity {
    #[serde(flatten)] // Flatten the Identity fields directly into this structure's JSON output
    pub profile: Profile,

    pub creation_timestamp: u64,
    pub kms_coordinates: String,
}

// 3. IDENTIFIER: The unencrypted database record.
#[derive(Serialize, Deserialize, Debug)]
pub struct Identifier {
    pub redis_coordinates: String, // 9 chars - DB record locator (PK)
    pub ciphertext: Vec<u8>,
}

// 4. SIGNATURE COMPONENTS: Parsed from the user-provided signature.
#[derive(Debug)]
pub struct Signature {
    pub timestamp_hash: String,
    pub nonce_hash: String,
    pub associated_data_hash: String,
}
