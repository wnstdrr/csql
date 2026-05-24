use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit};
use argon2::Argon2;
use rand::TryRng;
use rand::rngs::SysRng;

use crate::error::{Error, Result};

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// Fill `buf` with crypto secure random bytes from the OS.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    SysRng.try_fill_bytes(buf).map_err(Error::Rng)
}

/// Derive a 32-byte key from a password and salt using `Argon2id` (default params).
pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    Argon2::default().hash_password_into(password.as_bytes(), salt, &mut key)?;
    Ok(key)
}

/// AES-256-GCM cipher bound to a derived key.
pub struct Cipher(Aes256Gcm);

impl Cipher {
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        Cipher(Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)))
    }

    /// Encrypt `plaintext`, binding `aad` (the record's key name) into the tag.
    /// Returns the random nonce and ciphertext (tag appended).
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        random_bytes(&mut nonce_bytes)?;
        let nonce = GenericArray::from_slice(&nonce_bytes);
        let ciphertext = self
            .0
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        Ok((nonce_bytes, ciphertext))
    }

    /// Decrypt `ciphertext` for the given `nonce` and `aad`. Fails if the tag
    /// does not verify (wrong key, wrong aad, or tampering).
    pub fn decrypt(
        &self,
        aad: &[u8],
        nonce_bytes: &[u8; NONCE_LEN],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = GenericArray::from_slice(nonce_bytes);
        self.0
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto)
    }
}
