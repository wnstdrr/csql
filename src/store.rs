use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::crypto::{self, Cipher, SALT_LEN};
use crate::error::Result;
use crate::persist;
use crate::record::Record;

/// AAD and plaintext for the password-verification token.
const VERIFY_AAD: &[u8] = b"__csql_verify__";
const VERIFY_MSG: &[u8] = b"__csql_v1__";

/// On-disk representation: everything that gets serialized. Contains no key material.
#[derive(Debug, Serialize, Deserialize)]
struct Vault {
    salt: [u8; SALT_LEN],
    verifier: Record,
    entries: HashMap<String, Record>,
}

/// An encrypted key→value store. Keys are plaintext; values are AES-256-GCM
/// encrypted with the key name bound in as associated data.
pub struct Store {
    vault: Vault,
    cipher: Cipher,
}

impl Store {
    /// Create a fresh, empty store protected by `password`.
    pub fn create(password: &str) -> Result<Store> {
        let mut salt = [0u8; SALT_LEN];
        crypto::random_bytes(&mut salt)?;

        let key = crypto::derive_key(password, &salt)?;
        let cipher = Cipher::new(&key);

        let (nonce, ciphertext) = cipher.encrypt(VERIFY_AAD, VERIFY_MSG)?;
        let verifier = Record { nonce, ciphertext };

        Ok(Store {
            vault: Vault {
                salt,
                verifier,
                entries: HashMap::new(),
            },
            cipher,
        })
    }

    /// Open a store from a serialized blob, verifying `password`.
    pub fn open(bytes: &[u8], password: &str) -> Result<Store> {
        let vault: Vault = postcard::from_bytes(bytes)?;

        let key = crypto::derive_key(password, &vault.salt)?;
        let cipher = Cipher::new(&key);

        // Reject a wrong password up front via the verifier token.
        cipher.decrypt(
            VERIFY_AAD,
            &vault.verifier.nonce,
            &vault.verifier.ciphertext,
        )?;

        Ok(Store { vault, cipher })
    }

    /// Load and open a store from a file on disk.
    pub fn open_file(path: &Path, password: &str) -> Result<Store> {
        let bytes = persist::read_file(path)?;
        Store::open(&bytes, password)
    }

    /// Serialize the store to a portable encrypted blob.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(postcard::to_stdvec(&self.vault)?)
    }

    /// Write the store to a file on disk.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = self.to_bytes()?;
        persist::write_file(path, &bytes)
    }

    /// Insert or replace the value for `key`.
    pub fn set(&mut self, key: &str, value: &[u8]) -> Result<()> {
        let (nonce, ciphertext) = self.cipher.encrypt(key.as_bytes(), value)?;
        self.vault
            .entries
            .insert(key.to_owned(), Record { nonce, ciphertext });
        Ok(())
    }

    /// Decrypt and return the value for `key`, or `None` if absent.
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match self.vault.entries.get(key) {
            Some(record) => {
                let plaintext =
                    self.cipher
                        .decrypt(key.as_bytes(), &record.nonce, &record.ciphertext)?;
                Ok(Some(plaintext))
            }
            None => Ok(None),
        }
    }

    /// Remove `key`. Returns `true` if it was present.
    pub fn delete(&mut self, key: &str) -> bool {
        self.vault.entries.remove(key).is_some()
    }

    /// Whether `key` exists in the store.
    pub fn exists(&self, key: &str) -> bool {
        self.vault.entries.contains_key(key)
    }

    /// Iterate over all key names.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.vault.entries.keys().map(String::as_str)
    }
}
