use thiserror::Error;

pub type Result<T> = std::result::Result<T, ArcError>;

#[derive(Error, Debug)]
pub enum ArcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid archive: {0}")]
    InvalidArchive(&'static str),

    #[error("invalid method: {0}")]
    InvalidMethod(String),

    #[error("unsupported codec: {0}")]
    UnsupportedCodec(String),

    #[error("codec error in {codec}: {message}")]
    Codec {
        codec: &'static str,
        message: String,
    },

    #[error("checksum mismatch: expected {expected:#x}, got {actual:#x}")]
    ChecksumMismatch { expected: u32, actual: u32 },

    #[error("password required")]
    PasswordRequired,

    #[error("wrong password or corrupted encrypted data")]
    CryptoVerificationFailed,

    #[error("operation cancelled")]
    Cancelled,

    #[error("extraction limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("entry not found: {0}")]
    EntryNotFound(String),

    #[error("{0}")]
    Archive(String),
}

impl ArcError {
    /// Convert an internal `anyhow::Error` into a typed public [`ArcError`]
    /// without exposing `anyhow` in the public API.
    pub(crate) fn from_anyhow(err: anyhow::Error) -> Self {
        match err.downcast::<ArcError>() {
            Ok(arc_err) => arc_err,
            Err(err) => match err.downcast::<crate::core::crypto::CryptoError>() {
                Ok(crate::core::crypto::CryptoError::InvalidPassword) => {
                    ArcError::CryptoVerificationFailed
                }
                Ok(other) => ArcError::Archive(other.to_string()),
                Err(err) => match err.downcast::<std::io::Error>() {
                    Ok(io_err) => ArcError::Io(io_err),
                    Err(err) => ArcError::Archive(format!("{err:#}")),
                },
            },
        }
    }
}

impl From<crate::srep::SrepError> for ArcError {
    fn from(err: crate::srep::SrepError) -> Self {
        ArcError::Codec {
            codec: "srep",
            message: err.to_string(),
        }
    }
}
