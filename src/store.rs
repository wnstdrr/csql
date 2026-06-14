use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::crypto::{self, Cipher, NONCE_LEN, SALT_LEN};
use crate::error::Result;
use crate::persist;

type Entries = HashMap<String, Vec<u8>>;

/// On-disk representation. The entries map - key names and values - lives
/// entirely inside `blob` as a single AES-256-GCM ciphertext.
#[derive(Debug, Serialize, Deserialize)]
struct Vault {
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    blob: Vec<u8>,
}

/// An encrypted key→value store. Key names and values are held in plaintext in
/// memory and encrypted together as one authenticated blob at rest.
pub struct Store {
    salt: [u8; SALT_LEN],
    cipher: Cipher,
    entries: Entries,
}

impl Store {
    /// Create a fresh, empty store protected by `password`.
    pub fn create(password: &str) -> Result<Store> {
        let mut salt = [0u8; SALT_LEN];
        crypto::random_bytes(&mut salt)?;

        let key = crypto::derive_key(password, &salt)?;
        let cipher = Cipher::new(&key);

        Ok(Store {
            salt,
            cipher,
            entries: HashMap::new(),
        })
    }

    /// Open a store from a serialized blob. A wrong password fails the blob's
    /// authentication tag, surfacing as [`Error::Crypto`](crate::Error::Crypto).
    pub fn open(bytes: &[u8], password: &str) -> Result<Store> {
        let vault: Vault = postcard::from_bytes(bytes)?;

        let key = crypto::derive_key(password, &vault.salt)?;
        let cipher = Cipher::new(&key);

        let plaintext = cipher.decrypt(&vault.salt, &vault.nonce, &vault.blob)?;
        let entries: Entries = postcard::from_bytes(&plaintext)?;

        Ok(Store {
            salt: vault.salt,
            cipher,
            entries,
        })
    }

    /// Load and open a store from a file on disk.
    pub fn open_file(path: &Path, password: &str) -> Result<Store> {
        let bytes = persist::read_file(path)?;
        Store::open(&bytes, password)
    }

    /// Serialize the store to a portable encrypted blob.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let plaintext = postcard::to_stdvec(&self.entries)?;
        let (nonce, blob) = self.cipher.encrypt(&self.salt, &plaintext)?;
        Ok(postcard::to_stdvec(&Vault {
            salt: self.salt,
            nonce,
            blob,
        })?)
    }

    /// Write the store to a file on disk.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = self.to_bytes()?;
        persist::write_file(path, &bytes)
    }

    /// Insert or replace the value for `key`.
    pub fn set(&mut self, key: &str, value: &[u8]) {
        self.entries.insert(key.to_owned(), value.to_vec());
    }

    /// Return the value for `key`, or `None` if absent.
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    /// Remove `key`. Returns `true` if it was present.
    pub fn delete(&mut self, key: &str) -> bool {
        self.entries.remove(key).is_some()
    }

    /// Whether `key` exists in the store.
    pub fn exists(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    /// Iterate over all key names.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
}
