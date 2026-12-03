use crate::FileTransferError;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkBitmap {
    pub total_chunks: u64,
    pub bytes: Vec<u8>,
}

impl ChunkBitmap {
    pub fn new(total_chunks: u64) -> Self {
        let len = total_chunks.div_ceil(8) as usize;
        Self {
            total_chunks,
            bytes: vec![0u8; len],
        }
    }

    pub fn from_raw(total_chunks: u64, bytes: Vec<u8>) -> Self {
        let needed = total_chunks.div_ceil(8) as usize;
        let mut padded = bytes;
        padded.resize(needed, 0);
        Self { total_chunks, bytes: padded }
    }

    pub fn is_set(&self, chunk_index: u64) -> bool {
        if chunk_index >= self.total_chunks {
            return false;
        }
        let byte_idx = (chunk_index / 8) as usize;
        let bit = (chunk_index % 8) as u8;
        (self.bytes[byte_idx] & (1u8 << bit)) != 0
    }

    pub fn mark(&mut self, chunk_index: u64) -> bool {
        if chunk_index >= self.total_chunks {
            return false;
        }
        let byte_idx = (chunk_index / 8) as usize;
        let bit = (chunk_index % 8) as u8;
        let mask = 1u8 << bit;
        let already = (self.bytes[byte_idx] & mask) != 0;
        self.bytes[byte_idx] |= mask;
        !already
    }

    pub fn is_complete(&self) -> bool {
        (0..self.total_chunks).all(|i| self.is_set(i))
    }

    pub fn completed_chunks(&self) -> u64 {
        (0..self.total_chunks).filter(|&i| self.is_set(i)).count() as u64
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeJournal {
    pub transfer_id_hex: String,
    pub file_id: u32,
    pub expected_sha256_hex: String,
    pub size_bytes: u64,
    pub chunk_size: u32,
    pub bitmap: ChunkBitmap,
}

impl ResumeJournal {
    pub fn load(path: &Path) -> Result<Option<Self>, FileTransferError> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(Some(serde_json::from_str(&raw)?))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), FileTransferError> {
        let tmp = path.with_extension("tmpstate");
        std::fs::write(&tmp, serde_json::to_vec(self)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_prevents_duplicates_and_tracks_completion() {
        let mut bm = ChunkBitmap::new(10);
        assert!(!bm.is_complete());
        assert!(bm.mark(0));
        assert!(!bm.mark(0)); // duplicate returns false
        for i in 1..10 {
            assert!(bm.mark(i));
        }
        assert!(bm.is_complete());
        assert_eq!(bm.completed_chunks(), 10);
    }
}
