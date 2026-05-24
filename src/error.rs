use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    /// AEAD authentication or decryption failed.
    Crypto,
    /// Argon2 key derivation failed.
    Kdf(argon2::Error),
    /// OS random number generator failed.
    Rng(rand::rngs::SysError),
    /// postcard deserialization failed.
    Serde(postcard::Error),
    /// Filesystem I/O failed.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Crypto => write!(f, "decryption failed: wrong password or corrupted data"),
            Error::Kdf(e) => write!(f, "key derivation failed: {e}"),
            Error::Rng(e) => write!(f, "random generation failed: {e}"),
            Error::Serde(e) => write!(f, "serialization failed: {e}"),
            Error::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Rng(e) => Some(e),
            Error::Serde(e) => Some(e),
            Error::Io(e) => Some(e),
            // argon2::Error does not implement std::error::Error.
            Error::Kdf(_) | Error::Crypto => None,
        }
    }
}

impl From<argon2::Error> for Error {
    fn from(e: argon2::Error) -> Self {
        Error::Kdf(e)
    }
}

impl From<rand::rngs::SysError> for Error {
    fn from(e: rand::rngs::SysError) -> Self {
        Error::Rng(e)
    }
}

impl From<postcard::Error> for Error {
    fn from(e: postcard::Error) -> Self {
        Error::Serde(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
