//! Streaming chunked file I/O, SHA-256 integrity verification, resume bitmap, and adaptive concurrency.

pub mod bitmap;
pub mod chunk_io;
pub mod hash;

pub use bitmap::{ChunkBitmap, ResumeJournal};
pub use chunk_io::{
    build_offer_entries, compute_total_chunks, read_chunk_at, write_chunk_at, AdaptiveTuning,
    TransferSourceFile,
};
pub use hash::sha256_file_streaming;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FileTransferError {
    #[error("Security error: {0}")]
    Security(#[from] xsp_security::SecurityError),
    #[error("Chunk SHA-256 verification failed at chunk {0}")]
    ChunkHashMismatch(u64),
    #[error("Full-file SHA-256 verification failed")]
    FileHashMismatch,
    #[error("Missing chunks before completion")]
    IncompleteFile,
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
