//! csql - encrypted key value store.
//!
//! Values are encrypted at rest with AES-256-GCM. The master key is derived
//! from a password via `Argon2id`. Key names are plaintext and bound into each
//! value's GCM tag as associated data.

mod crypto;
mod error;
mod persist;
mod record;
mod store;

pub use error::{Error, Result};
pub use store::Store;
