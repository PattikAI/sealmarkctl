//! Errors thrown by the verification core.
//!
//! The core crate never performs I/O and never panics on malformed input;
//! everything is reported through [`Error`].

use thiserror::Error;

/// Errors produced by signature, hash, or parse operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// A byte slice that should be hex or base64 could not be decoded.
    #[error("hex/base64 decode: {0}")]
    Decoding(String),

    /// JSON could not be parsed or serialized.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    /// A ledger or manifest was structurally invalid.
    #[error("structure: {0}")]
    Structure(String),

    /// The stored root hash does not match the recomputed root.
    #[error("root mismatch: expected {expected}, computed {actual}")]
    RootMismatch { expected: String, actual: String },

    /// One or more signatures failed verification.
    #[error("signature verification failed: {0}")]
    Signature(String),

    /// The public keys are malformed (wrong length, wrong encoding).
    #[error("key material: {0}")]
    KeyMaterial(String),

    /// The OS random number generator failed.
    #[error("rng: {0}")]
    Rng(String),

    /// Ledger records failed chain verification.
    #[error("ledger: {0}")]
    Ledger(String),

    /// A record hash recomputed from its content differs from its stored hash.
    #[error("hash mismatch: stored {stored}, recomputed {recomputed}")]
    HashMismatch { stored: String, recomputed: String },
}

/// Crate-wide result type.
pub type Result<T> = std::result::Result<T, Error>;
