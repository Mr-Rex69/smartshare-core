use thiserror::Error;

pub type Result<T> = std::result::Result<T, SmartShareError>;

#[derive(Debug, Error)]
pub enum SmartShareError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("QUIC error: {0}")]
    Quic(String),

    #[error("Discovery error: {0}")]
    Discovery(String),

    #[error("Identity/crypto error: {0}")]
    Crypto(String),

    #[error("Pairing error: {0}")]
    Pairing(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Transfer error: {0}")]
    Transfer(String),

    #[error("Unsafe relative path rejected: {0}")]
    UnsafePath(String),

    #[error("Integrity mismatch for {file}: expected {expected}, got {actual}")]
    IntegrityMismatch {
        file: String,
        expected: String,
        actual: String,
    },

    #[error("Peer rejected request: {0}")]
    Rejected(String),

    #[error("Device not paired: {0}")]
    NotPaired(String),

    #[error("Device not found: {0}")]
    NotFound(String),
}
