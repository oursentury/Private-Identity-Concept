use crate::engine::models::Identity;

impl Identity {
    pub fn parse(&self) -> Result<Vec<u8>, String> {
        Ok(self.date_of_birth.into_bytes())
    }
}
