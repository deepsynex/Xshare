//! Cryptographic identity, pairing, TLS 1.3 binding, replay guard, and path sanitization.

pub mod identity;
pub mod pairing;
pub mod path_guard;
pub mod replay;
pub mod tls;

pub use identity::{DeviceIdentity, TrustedDeviceRecord, TrustStore};
pub use pairing::{derive_sas_code, PairingSession};
pub use path_guard::{resolve_safe_destination, validate_safe_relative_path};
pub use replay::ReplayGuard;
pub use tls::{build_tls_client_config, build_tls_server_config, TlsCertificateBundle};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("Invalid signature or cryptographic verification failed")]
    CryptoVerificationFailed,
    #[error("Replay attack detected: duplicate message id")]
    ReplayDetected,
    #[error("Timestamp outside acceptable skew window")]
    ClockSkewExceeded,
    #[error("Unsafe relative path rejected: {0}")]
    UnsafePath(String),
    #[error("TLS configuration failure: {0}")]
    TlsConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
