use crate::hash::{sha256_bytes, sha256_file_streaming};
use crate::FileTransferError;
use bytes::Bytes;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use xsp_protocol::FileOfferEntry;
use xsp_security::validate_safe_relative_path;

#[derive(Debug, Clone)]
pub struct TransferSourceFile {
    pub file_id: u32,
    pub disk_path: PathBuf,
    pub relative_path: String,
    pub size_bytes: u64,
    pub mtime_ms: u64,
    pub is_dir: bool,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct AdaptiveTuning {
    pub chunk_size: u32,
    pub parallel_streams: usize,
    pub window_credits: u32,
}

impl AdaptiveTuning {
    pub fn for_total_bytes(total_bytes: u64, max_streams: u16, max_chunk: u32) -> Self {
        let chunk_size = if total_bytes < 4 * 1024 * 1024 {
            128 * 1024
        } else if total_bytes < 128 * 1024 * 1024 {
            512 * 1024
        } else {
            1024 * 1024
        }
        .min(max_chunk.max(65536));

        let parallel_streams = if total_bytes < 1024 * 1024 {
            1
        } else if total_bytes < 64 * 1024 * 1024 {
            4
        } else {
            8
        }
        .min(max_streams.max(1) as usize);

        Self {
            chunk_size,
            parallel_streams,
            window_credits: (parallel_streams as u32) * 4,
        }
    }
}

pub fn compute_total_chunks(size_bytes: u64, chunk_size: u32) -> u64 {
    if size_bytes == 0 {
        0
    } else {
        size_bytes.div_ceil(chunk_size as u64)
    }
}

pub async fn build_offer_entries(
    paths: &[PathBuf],
) -> Result<(Vec<TransferSourceFile>, Vec<FileOfferEntry>), FileTransferError> {
    let mut sources = Vec::new();
    let mut offers = Vec::new();
    let mut next_id = 0u32;

    for root in paths {
        let meta = fs::metadata(root).await?;
        let base_name = root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shared_item")
            .to_owned();
        if meta.is_dir() {
            collect_dir(root, &base_name, &mut next_id, &mut sources, &mut offers).await?;
        } else {
            push_file(root, &base_name, &mut next_id, &mut sources, &mut offers).await?;
        }
    }
    Ok((sources, offers))
}

fn collect_dir<'a>(
    dir: &'a Path,
    rel_prefix: &'a str,
    next_id: &'a mut u32,
    sources: &'a mut Vec<TransferSourceFile>,
    offers: &'a mut Vec<FileOfferEntry>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), FileTransferError>> + Send + 'a>>
{
    Box::pin(async move {
        let mut rd = fs::read_dir(dir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = format!("{rel_prefix}/{name}");
            let meta = entry.metadata().await?;
            if meta.is_dir() {
                collect_dir(&entry.path(), &rel, next_id, sources, offers).await?;
            } else {
                push_file(&entry.path(), &rel, next_id, sources, offers).await?;
            }
        }
        Ok(())
    })
}

async fn push_file(
    disk_path: &Path,
    rel_path: &str,
    next_id: &mut u32,
    sources: &mut Vec<TransferSourceFile>,
    offers: &mut Vec<FileOfferEntry>,
) -> Result<(), FileTransferError> {
    validate_safe_relative_path(rel_path)?;
    let meta = fs::metadata(disk_path).await?;
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let sha256 = sha256_file_streaming(disk_path).await?;
    let file_id = *next_id;
    *next_id += 1;

    sources.push(TransferSourceFile {
        file_id,
        disk_path: disk_path.to_path_buf(),
        relative_path: rel_path.to_owned(),
        size_bytes: meta.len(),
        mtime_ms,
        is_dir: false,
        sha256,
    });
    offers.push(FileOfferEntry {
        file_id,
        size_bytes: meta.len(),
        mtime_ms,
        is_dir: false,
        sha256,
        relative_path: rel_path.to_owned(),
        mime_type: "application/octet-stream".to_owned(),
    });
    Ok(())
}

pub async fn read_chunk_at(
    path: &Path,
    offset: u64,
    chunk_size: u32,
) -> Result<(Bytes, [u8; 32]), FileTransferError> {
    let mut file = File::open(path).await?;
    file.seek(SeekFrom::Start(offset)).await?;
    let mut buf = vec![0u8; chunk_size as usize];
    let mut total_read = 0usize;
    while total_read < buf.len() {
        let n = file.read(&mut buf[total_read..]).await?;
        if n == 0 {
            break;
        }
        total_read += n;
    }
    buf.truncate(total_read);
    let hash = sha256_bytes(&buf);
    Ok((Bytes::from(buf), hash))
}

pub async fn write_chunk_at(
    part_path: &Path,
    offset: u64,
    data: &[u8],
    expected_sha256: &[u8; 32],
    chunk_index: u64,
) -> Result<(), FileTransferError> {
    if sha256_bytes(data) != *expected_sha256 {
        return Err(FileTransferError::ChunkHashMismatch(chunk_index));
    }
    if let Some(parent) = part_path.parent() {
        fs::create_dir_all(parent).await?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .read(true)
        .open(part_path)
        .await?;
    file.seek(SeekFrom::Start(offset)).await?;
    file.write_all(data).await?;
    Ok(())
}
