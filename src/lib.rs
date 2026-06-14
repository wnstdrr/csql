//! csql - encrypted key value store.
//!
//! Key names and values are encrypted at rest together as a single
//! AES-256-GCM blob; the master key is derived from a password via `Argon2id`.

mod crypto;
mod error;
mod persist;
mod store;

pub use error::{Error, Result};
pub use store::Store;
