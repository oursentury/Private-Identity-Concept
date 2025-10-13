use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct Location {
    pub country: String,
    pub city: String,
    pub postal_code: String,
    pub street_address: String,
}

#[derive(Serialize, Deserialize, Debug)]
enum Gender {
    Male,
    Female,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Identity {
    pub given_names: String,
    pub surname: String,
    pub date_of_birth: u8,
    pub place_of_birth: Location,
    pub sex_at_birth: Gender,
    pub mothers_maiden_name: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Identifier {
    pub digital_signature: String,
    pub locator: String,
    pub key_reference: String,
    pub ciphertext: Vec<u8>,
    pub encryption_nonce: Vec<u8>,
}
