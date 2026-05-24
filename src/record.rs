use serde::{Deserialize, Serialize};

use crate::crypto::NONCE_LEN;

/// An encrypted value as stored on disk: per-record nonce + ciphertext (GCM tag appended).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}
