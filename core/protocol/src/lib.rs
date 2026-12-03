//! XSP (XShare Protocol) v1.0 wire framing, message codec, and validation.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const XSP_MAGIC: [u8; 4] = *b"XSP1";
pub const XSP_VERSION_1_0: u16 = 0x0100;
pub const XSP_HEADER_SIZE: usize = 72;
pub const XSP_MAX_PAYLOAD_SIZE: usize = 16 * 1024 * 1024; // 16 MiB
pub const XSP_DEFAULT_CHUNK_SIZE: u32 = 512 * 1024;       // 512 KiB

pub const FLAG_ACK_REQUESTED: u16 = 0x0001;
pub const FLAG_ENCRYPTED_ENVELOPE: u16 = 0x0004;
pub const FLAG_FINAL_ITEM: u16 = 0x0008;

pub const TRANSPORT_QUIC_LAN: u32 = 1 << 0;
pub const TRANSPORT_TCP_TLS: u32 = 1 << 1;
pub const TRANSPORT_BLE: u32 = 1 << 2;
pub const TRANSPORT_WIFI_DIRECT: u32 = 1 << 3;
pub const TRANSPORT_WIFI_AWARE: u32 = 1 << 4;
pub const TRANSPORT_RELAY: u32 = 1 << 5;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("Invalid XSP magic bytes or unsupported major version {0:#06x}")]
    InvalidMagicOrVersion(u16),
    #[error("Payload size {0} exceeds maximum {XSP_MAX_PAYLOAD_SIZE}")]
    PayloadTooLarge(usize),
    #[error("Truncated or malformed frame payload: {0}")]
    MalformedFrame(&'static str),
    #[error("Unknown message type opcode: {0:#06x}")]
    UnknownMessageType(u16),
    #[error("UTF-8 decode failure: {0}")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum OsType {
    Unknown = 0,
    Android = 1,
    Windows = 2,
    MacOs = 3,
    Ios = 4,
    Linux = 5,
}

impl From<u8> for OsType {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Android,
            2 => Self::Windows,
            3 => Self::MacOs,
            4 => Self::Ios,
            5 => Self::Linux,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum MessageType {
    DiscoveryAnnounce = 0x0001,
    DiscoveryQuery = 0x0002,
    Hello = 0x0003,
    HelloAck = 0x0004,
    PairRequest = 0x0005,
    PairVerify = 0x0006,
    PairComplete = 0x0007,
    TransferOffer = 0x0010,
    TransferAccept = 0x0011,
    TransferReject = 0x0012,
    FileMetadata = 0x0013,
    DataChunk = 0x0020,
    ChunkAck = 0x0021,
    FileComplete = 0x0022,
    FileVerified = 0x0023,
    TransferPause = 0x0030,
    TransferResume = 0x0031,
    TransferCancel = 0x0032,
    TransferComplete = 0x0033,
    Ping = 0x0040,
    Pong = 0x0041,
    Error = 0x00FF,
}

impl TryFrom<u16> for MessageType {
    type Error = ProtocolError;

    fn try_from(value: u16) -> Result<Self, ProtocolError> {
        match value {
            0x0001 => Ok(Self::DiscoveryAnnounce),
            0x0002 => Ok(Self::DiscoveryQuery),
            0x0003 => Ok(Self::Hello),
            0x0004 => Ok(Self::HelloAck),
            0x0005 => Ok(Self::PairRequest),
            0x0006 => Ok(Self::PairVerify),
            0x0007 => Ok(Self::PairComplete),
            0x0010 => Ok(Self::TransferOffer),
            0x0011 => Ok(Self::TransferAccept),
            0x0012 => Ok(Self::TransferReject),
            0x0013 => Ok(Self::FileMetadata),
            0x0020 => Ok(Self::DataChunk),
            0x0021 => Ok(Self::ChunkAck),
            0x0022 => Ok(Self::FileComplete),
            0x0023 => Ok(Self::FileVerified),
            0x0030 => Ok(Self::TransferPause),
            0x0031 => Ok(Self::TransferResume),
            0x0032 => Ok(Self::TransferCancel),
            0x0033 => Ok(Self::TransferComplete),
            0x0040 => Ok(Self::Ping),
            0x0041 => Ok(Self::Pong),
            0x00FF => Ok(Self::Error),
            other => Err(ProtocolError::UnknownMessageType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XspHeader {
    pub version: u16,
    pub msg_type: MessageType,
    pub flags: u16,
    pub reserved: u16,
    pub message_id: [u8; 16],
    pub sender_device_id: [u8; 16],
    pub receiver_device_id: [u8; 16],
    pub timestamp_ms: u64,
    pub payload_len: u32,
}

impl XspHeader {
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_slice(&XSP_MAGIC);
        out.put_u16(self.version);
        out.put_u16(self.msg_type as u16);
        out.put_u16(self.flags);
        out.put_u16(self.reserved);
        out.put_slice(&self.message_id);
        out.put_slice(&self.sender_device_id);
        out.put_slice(&self.receiver_device_id);
        out.put_u64(self.timestamp_ms);
        out.put_u32(self.payload_len);
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < XSP_HEADER_SIZE {
            return Err(ProtocolError::MalformedFrame("header shorter than 72 bytes"));
        }
        let mut magic = [0u8; 4];
        buf.copy_to_slice(&mut magic);
        let version = buf.get_u16();
        if magic != XSP_MAGIC || (version >> 8) != 1 {
            return Err(ProtocolError::InvalidMagicOrVersion(version));
        }
        let msg_type = MessageType::try_from(buf.get_u16())?;
        let flags = buf.get_u16();
        let reserved = buf.get_u16();
        let mut message_id = [0u8; 16];
        let mut sender_device_id = [0u8; 16];
        let mut receiver_device_id = [0u8; 16];
        buf.copy_to_slice(&mut message_id);
        buf.copy_to_slice(&mut sender_device_id);
        buf.copy_to_slice(&mut receiver_device_id);
        let timestamp_ms = buf.get_u64();
        let payload_len = buf.get_u32();
        if payload_len as usize > XSP_MAX_PAYLOAD_SIZE {
            return Err(ProtocolError::PayloadTooLarge(payload_len as usize));
        }
        Ok(Self {
            version,
            msg_type,
            flags,
            reserved,
            message_id,
            sender_device_id,
            receiver_device_id,
            timestamp_ms,
            payload_len,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryAnnouncePayload {
    pub os_type: OsType,
    pub transport_mask: u32,
    pub quic_port: u16,
    pub tcp_port: u16,
    pub max_streams: u16,
    pub max_chunk_size: u32,
    pub ed25519_pubkey: [u8; 32],
    pub device_name: String,
    pub device_model: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloPayload {
    pub min_version: u16,
    pub max_version: u16,
    pub selected_version: u16,
    pub transport_mask: u32,
    pub max_parallel_streams: u16,
    pub preferred_chunk_size: u32,
    pub nonce: [u8; 32],
    pub x25519_ephemeral_pubkey: [u8; 32],
    pub ed25519_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairRequestPayload {
    pub pairing_id: [u8; 16],
    pub sas_commitment_sha256: [u8; 32],
    pub initiator_nonce: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairVerifyPayload {
    pub pairing_id: [u8; 16],
    pub responder_nonce: [u8; 32],
    pub user_confirmed: bool,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCompletePayload {
    pub pairing_id: [u8; 16],
    pub status: u8,
    pub trusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOfferEntry {
    pub file_id: u32,
    pub size_bytes: u64,
    pub mtime_ms: u64,
    pub is_dir: bool,
    pub sha256: [u8; 32],
    pub relative_path: String,
    pub mime_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOfferPayload {
    pub transfer_id: [u8; 16],
    pub expires_at_ms: u64,
    pub total_files: u32,
    pub total_bytes: u64,
    pub preferred_chunk_size: u32,
    pub sender_name: String,
    pub files: Vec<FileOfferEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeFileEntry {
    pub file_id: u32,
    pub confirmed_bytes: u64,
    pub bitmap: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferAcceptPayload {
    pub transfer_id: [u8; 16],
    pub negotiated_chunk_size: u32,
    pub max_parallel_streams: u16,
    pub resume_entries: Vec<ResumeFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRejectPayload {
    pub transfer_id: [u8; 16],
    pub reason_code: u16,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadataPayload {
    pub transfer_id: [u8; 16],
    pub file_id: u32,
    pub size_bytes: u64,
    pub chunk_size: u32,
    pub total_chunks: u64,
    pub mtime_ms: u64,
    pub is_directory: bool,
    pub sha256: [u8; 32],
    pub relative_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChunkPayload {
    pub transfer_id: [u8; 16],
    pub file_id: u32,
    pub chunk_index: u64,
    pub offset: u64,
    pub chunk_sha256: [u8; 32],
    pub data: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChunkAckStatus {
    Accepted = 0,
    DuplicateIgnored = 1,
    HashMismatchRetry = 2,
    WriteError = 3,
}

impl From<u8> for ChunkAckStatus {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::Accepted,
            1 => Self::DuplicateIgnored,
            2 => Self::HashMismatchRetry,
            _ => Self::WriteError,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkAckPayload {
    pub transfer_id: [u8; 16],
    pub file_id: u32,
    pub chunk_index: u64,
    pub status: ChunkAckStatus,
    pub window_credits: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCompletePayload {
    pub transfer_id: [u8; 16],
    pub file_id: u32,
    pub expected_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVerifiedPayload {
    pub transfer_id: [u8; 16],
    pub file_id: u32,
    pub status: u8,
    pub actual_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferControlPayload {
    pub transfer_id: [u8; 16],
    pub reason_code: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPayload {
    pub error_code: u16,
    pub fatal: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XspPayload {
    DiscoveryAnnounce(DiscoveryAnnouncePayload),
    DiscoveryQuery { os_type: OsType, transport_mask: u32 },
    Hello(HelloPayload),
    HelloAck(HelloPayload),
    PairRequest(PairRequestPayload),
    PairVerify(PairVerifyPayload),
    PairComplete(PairCompletePayload),
    TransferOffer(TransferOfferPayload),
    TransferAccept(TransferAcceptPayload),
    TransferReject(TransferRejectPayload),
    FileMetadata(FileMetadataPayload),
    DataChunk(DataChunkPayload),
    ChunkAck(ChunkAckPayload),
    FileComplete(FileCompletePayload),
    FileVerified(FileVerifiedPayload),
    TransferPause(TransferControlPayload),
    TransferResume(TransferAcceptPayload),
    TransferCancel(TransferControlPayload),
    TransferComplete { transfer_id: [u8; 16], status: u8 },
    Ping(u64),
    Pong(u64),
    Error(ErrorPayload),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XspFrame {
    pub header: XspHeader,
    pub payload: XspPayload,
}

fn put_str16(out: &mut BytesMut, s: &str) -> Result<(), ProtocolError> {
    let bytes = s.as_bytes();
    if bytes.len() > u16::MAX as usize {
        return Err(ProtocolError::PayloadTooLarge(bytes.len()));
    }
    out.put_u16(bytes.len() as u16);
    out.put_slice(bytes);
    Ok(())
}

fn get_str16(buf: &mut &[u8]) -> Result<String, ProtocolError> {
    if buf.remaining() < 2 {
        return Err(ProtocolError::MalformedFrame("missing str16 length"));
    }
    let len = buf.get_u16() as usize;
    if buf.remaining() < len {
        return Err(ProtocolError::MalformedFrame("truncated str16 bytes"));
    }
    let slice = &buf[..len];
    buf.advance(len);
    Ok(std::str::from_utf8(slice)?.to_owned())
}

fn get_exact<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N], ProtocolError> {
    if buf.remaining() < N {
        return Err(ProtocolError::MalformedFrame("truncated fixed byte array"));
    }
    let mut arr = [0u8; N];
    buf.copy_to_slice(&mut arr);
    Ok(arr)
}

impl XspPayload {
    pub fn msg_type(&self) -> MessageType {
        match self {
            Self::DiscoveryAnnounce(_) => MessageType::DiscoveryAnnounce,
            Self::DiscoveryQuery { .. } => MessageType::DiscoveryQuery,
            Self::Hello(_) => MessageType::Hello,
            Self::HelloAck(_) => MessageType::HelloAck,
            Self::PairRequest(_) => MessageType::PairRequest,
            Self::PairVerify(_) => MessageType::PairVerify,
            Self::PairComplete(_) => MessageType::PairComplete,
            Self::TransferOffer(_) => MessageType::TransferOffer,
            Self::TransferAccept(_) => MessageType::TransferAccept,
            Self::TransferReject(_) => MessageType::TransferReject,
            Self::FileMetadata(_) => MessageType::FileMetadata,
            Self::DataChunk(_) => MessageType::DataChunk,
            Self::ChunkAck(_) => MessageType::ChunkAck,
            Self::FileComplete(_) => MessageType::FileComplete,
            Self::FileVerified(_) => MessageType::FileVerified,
            Self::TransferPause(_) => MessageType::TransferPause,
            Self::TransferResume(_) => MessageType::TransferResume,
            Self::TransferCancel(_) => MessageType::TransferCancel,
            Self::TransferComplete { .. } => MessageType::TransferComplete,
            Self::Ping(_) => MessageType::Ping,
            Self::Pong(_) => MessageType::Pong,
            Self::Error(_) => MessageType::Error,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) -> Result<(), ProtocolError> {
        match self {
            Self::DiscoveryAnnounce(p) => {
                out.put_u8(p.os_type as u8);
                out.put_u32(p.transport_mask);
                out.put_u16(p.quic_port);
                out.put_u16(p.tcp_port);
                out.put_u16(p.max_streams);
                out.put_u32(p.max_chunk_size);
                out.put_slice(&p.ed25519_pubkey);
                put_str16(out, &p.device_name)?;
                put_str16(out, &p.device_model)?;
            }
            Self::DiscoveryQuery { os_type, transport_mask } => {
                out.put_u8(*os_type as u8);
                out.put_u32(*transport_mask);
            }
            Self::Hello(h) | Self::HelloAck(h) => {
                out.put_u16(h.min_version);
                out.put_u16(h.max_version);
                out.put_u16(h.selected_version);
                out.put_u32(h.transport_mask);
                out.put_u16(h.max_parallel_streams);
                out.put_u32(h.preferred_chunk_size);
                out.put_slice(&h.nonce);
                out.put_slice(&h.x25519_ephemeral_pubkey);
                out.put_slice(&h.ed25519_pubkey);
                out.put_slice(&h.signature);
            }
            Self::PairRequest(p) => {
                out.put_slice(&p.pairing_id);
                out.put_slice(&p.sas_commitment_sha256);
                out.put_slice(&p.initiator_nonce);
                out.put_slice(&p.signature);
            }
            Self::PairVerify(p) => {
                out.put_slice(&p.pairing_id);
                out.put_slice(&p.responder_nonce);
                out.put_u8(u8::from(p.user_confirmed));
                out.put_slice(&p.signature);
            }
            Self::PairComplete(p) => {
                out.put_slice(&p.pairing_id);
                out.put_u8(p.status);
                out.put_u8(u8::from(p.trusted));
            }
            Self::TransferOffer(o) => {
                out.put_slice(&o.transfer_id);
                out.put_u64(o.expires_at_ms);
                out.put_u32(o.total_files);
                out.put_u64(o.total_bytes);
                out.put_u32(o.preferred_chunk_size);
                put_str16(out, &o.sender_name)?;
                for f in &o.files {
                    out.put_u32(f.file_id);
                    out.put_u64(f.size_bytes);
                    out.put_u64(f.mtime_ms);
                    out.put_u8(u8::from(f.is_dir));
                    out.put_slice(&f.sha256);
                    put_str16(out, &f.relative_path)?;
                    put_str16(out, &f.mime_type)?;
                }
            }
            Self::TransferAccept(a) | Self::TransferResume(a) => {
                out.put_slice(&a.transfer_id);
                out.put_u32(a.negotiated_chunk_size);
                out.put_u16(a.max_parallel_streams);
                out.put_u32(a.resume_entries.len() as u32);
                for r in &a.resume_entries {
                    out.put_u32(r.file_id);
                    out.put_u64(r.confirmed_bytes);
                    out.put_u32(r.bitmap.len() as u32);
                    out.put_slice(&r.bitmap);
                }
            }
            Self::TransferReject(r) => {
                out.put_slice(&r.transfer_id);
                out.put_u16(r.reason_code);
                put_str16(out, &r.reason)?;
            }
            Self::FileMetadata(m) => {
                out.put_slice(&m.transfer_id);
                out.put_u32(m.file_id);
                out.put_u64(m.size_bytes);
                out.put_u32(m.chunk_size);
                out.put_u64(m.total_chunks);
                out.put_u64(m.mtime_ms);
                out.put_u8(u8::from(m.is_directory));
                out.put_slice(&m.sha256);
                put_str16(out, &m.relative_path)?;
            }
            Self::DataChunk(c) => {
                out.put_slice(&c.transfer_id);
                out.put_u32(c.file_id);
                out.put_u64(c.chunk_index);
                out.put_u64(c.offset);
                out.put_u32(c.data.len() as u32);
                out.put_slice(&c.chunk_sha256);
                out.put_slice(&c.data);
            }
            Self::ChunkAck(a) => {
                out.put_slice(&a.transfer_id);
                out.put_u32(a.file_id);
                out.put_u64(a.chunk_index);
                out.put_u8(a.status as u8);
                out.put_u32(a.window_credits);
            }
            Self::FileComplete(c) => {
                out.put_slice(&c.transfer_id);
                out.put_u32(c.file_id);
                out.put_slice(&c.expected_sha256);
            }
            Self::FileVerified(v) => {
                out.put_slice(&v.transfer_id);
                out.put_u32(v.file_id);
                out.put_u8(v.status);
                out.put_slice(&v.actual_sha256);
            }
            Self::TransferPause(c) | Self::TransferCancel(c) => {
                out.put_slice(&c.transfer_id);
                out.put_u16(c.reason_code);
            }
            Self::TransferComplete { transfer_id, status } => {
                out.put_slice(transfer_id);
                out.put_u8(*status);
            }
            Self::Ping(n) | Self::Pong(n) => out.put_u64(*n),
            Self::Error(e) => {
                out.put_u16(e.error_code);
                out.put_u8(u8::from(e.fatal));
                put_str16(out, &e.message)?;
            }
        }
        Ok(())
    }

    pub fn decode(msg_type: MessageType, mut buf: &[u8]) -> Result<Self, ProtocolError> {
        let payload = match msg_type {
            MessageType::DiscoveryAnnounce => {
                if buf.remaining() < 15 + 32 {
                    return Err(ProtocolError::MalformedFrame("DiscoveryAnnounce too short"));
                }
                let os_type = OsType::from(buf.get_u8());
                let transport_mask = buf.get_u32();
                let quic_port = buf.get_u16();
                let tcp_port = buf.get_u16();
                let max_streams = buf.get_u16();
                let max_chunk_size = buf.get_u32();
                let ed25519_pubkey = get_exact::<32>(&mut buf)?;
                let device_name = get_str16(&mut buf)?;
                let device_model = get_str16(&mut buf)?;
                Self::DiscoveryAnnounce(DiscoveryAnnouncePayload {
                    os_type,
                    transport_mask,
                    quic_port,
                    tcp_port,
                    max_streams,
                    max_chunk_size,
                    ed25519_pubkey,
                    device_name,
                    device_model,
                })
            }
            MessageType::DiscoveryQuery => {
                if buf.remaining() < 5 {
                    return Err(ProtocolError::MalformedFrame("DiscoveryQuery too short"));
                }
                Self::DiscoveryQuery {
                    os_type: OsType::from(buf.get_u8()),
                    transport_mask: buf.get_u32(),
                }
            }
            MessageType::Hello | MessageType::HelloAck => {
                if buf.remaining() < 16 + 32 + 32 + 32 + 64 {
                    return Err(ProtocolError::MalformedFrame("Hello payload too short"));
                }
                let h = HelloPayload {
                    min_version: buf.get_u16(),
                    max_version: buf.get_u16(),
                    selected_version: buf.get_u16(),
                    transport_mask: buf.get_u32(),
                    max_parallel_streams: buf.get_u16(),
                    preferred_chunk_size: buf.get_u32(),
                    nonce: get_exact::<32>(&mut buf)?,
                    x25519_ephemeral_pubkey: get_exact::<32>(&mut buf)?,
                    ed25519_pubkey: get_exact::<32>(&mut buf)?,
                    signature: get_exact::<64>(&mut buf)?,
                };
                if msg_type == MessageType::Hello {
                    Self::Hello(h)
                } else {
                    Self::HelloAck(h)
                }
            }
            MessageType::PairRequest => Self::PairRequest(PairRequestPayload {
                pairing_id: get_exact::<16>(&mut buf)?,
                sas_commitment_sha256: get_exact::<32>(&mut buf)?,
                initiator_nonce: get_exact::<32>(&mut buf)?,
                signature: get_exact::<64>(&mut buf)?,
            }),
            MessageType::PairVerify => {
                let pairing_id = get_exact::<16>(&mut buf)?;
                let responder_nonce = get_exact::<32>(&mut buf)?;
                if buf.remaining() < 1 {
                    return Err(ProtocolError::MalformedFrame("PairVerify missing flag"));
                }
                let user_confirmed = buf.get_u8() != 0;
                let signature = get_exact::<64>(&mut buf)?;
                Self::PairVerify(PairVerifyPayload {
                    pairing_id,
                    responder_nonce,
                    user_confirmed,
                    signature,
                })
            }
            MessageType::PairComplete => {
                let pairing_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 2 {
                    return Err(ProtocolError::MalformedFrame("PairComplete too short"));
                }
                Self::PairComplete(PairCompletePayload {
                    pairing_id,
                    status: buf.get_u8(),
                    trusted: buf.get_u8() != 0,
                })
            }
            MessageType::TransferOffer => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 24 {
                    return Err(ProtocolError::MalformedFrame("TransferOffer header too short"));
                }
                let expires_at_ms = buf.get_u64();
                let total_files = buf.get_u32();
                let total_bytes = buf.get_u64();
                let preferred_chunk_size = buf.get_u32();
                let sender_name = get_str16(&mut buf)?;
                if total_files > 100_000 {
                    return Err(ProtocolError::PayloadTooLarge(total_files as usize));
                }
                let mut files = Vec::with_capacity(total_files as usize);
                for _ in 0..total_files {
                    if buf.remaining() < 21 {
                        return Err(ProtocolError::MalformedFrame("TransferOffer entry too short"));
                    }
                    let file_id = buf.get_u32();
                    let size_bytes = buf.get_u64();
                    let mtime_ms = buf.get_u64();
                    let is_dir = buf.get_u8() != 0;
                    let sha256 = get_exact::<32>(&mut buf)?;
                    let relative_path = get_str16(&mut buf)?;
                    let mime_type = get_str16(&mut buf)?;
                    files.push(FileOfferEntry {
                        file_id,
                        size_bytes,
                        mtime_ms,
                        is_dir,
                        sha256,
                        relative_path,
                        mime_type,
                    });
                }
                Self::TransferOffer(TransferOfferPayload {
                    transfer_id,
                    expires_at_ms,
                    total_files,
                    total_bytes,
                    preferred_chunk_size,
                    sender_name,
                    files,
                })
            }
            MessageType::TransferAccept | MessageType::TransferResume => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 10 {
                    return Err(ProtocolError::MalformedFrame("TransferAccept too short"));
                }
                let negotiated_chunk_size = buf.get_u32();
                let max_parallel_streams = buf.get_u16();
                let count = buf.get_u32();
                if count > 100_000 {
                    return Err(ProtocolError::PayloadTooLarge(count as usize));
                }
                let mut resume_entries = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    if buf.remaining() < 16 {
                        return Err(ProtocolError::MalformedFrame("Resume entry too short"));
                    }
                    let file_id = buf.get_u32();
                    let confirmed_bytes = buf.get_u64();
                    let bitmap_len = buf.get_u32() as usize;
                    if buf.remaining() < bitmap_len {
                        return Err(ProtocolError::MalformedFrame("Truncated resume bitmap"));
                    }
                    let mut bitmap = vec![0u8; bitmap_len];
                    buf.copy_to_slice(&mut bitmap);
                    resume_entries.push(ResumeFileEntry {
                        file_id,
                        confirmed_bytes,
                        bitmap,
                    });
                }
                let val = TransferAcceptPayload {
                    transfer_id,
                    negotiated_chunk_size,
                    max_parallel_streams,
                    resume_entries,
                };
                if msg_type == MessageType::TransferAccept {
                    Self::TransferAccept(val)
                } else {
                    Self::TransferResume(val)
                }
            }
            MessageType::TransferReject => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 2 {
                    return Err(ProtocolError::MalformedFrame("TransferReject missing code"));
                }
                let reason_code = buf.get_u16();
                let reason = get_str16(&mut buf)?;
                Self::TransferReject(TransferRejectPayload {
                    transfer_id,
                    reason_code,
                    reason,
                })
            }
            MessageType::FileMetadata => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 33 {
                    return Err(ProtocolError::MalformedFrame("FileMetadata too short"));
                }
                let file_id = buf.get_u32();
                let size_bytes = buf.get_u64();
                let chunk_size = buf.get_u32();
                let total_chunks = buf.get_u64();
                let mtime_ms = buf.get_u64();
                let is_directory = buf.get_u8() != 0;
                let sha256 = get_exact::<32>(&mut buf)?;
                let relative_path = get_str16(&mut buf)?;
                Self::FileMetadata(FileMetadataPayload {
                    transfer_id,
                    file_id,
                    size_bytes,
                    chunk_size,
                    total_chunks,
                    mtime_ms,
                    is_directory,
                    sha256,
                    relative_path,
                })
            }
            MessageType::DataChunk => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 24 {
                    return Err(ProtocolError::MalformedFrame("DataChunk header too short"));
                }
                let file_id = buf.get_u32();
                let chunk_index = buf.get_u64();
                let offset = buf.get_u64();
                let data_len = buf.get_u32() as usize;
                let chunk_sha256 = get_exact::<32>(&mut buf)?;
                if buf.remaining() < data_len {
                    return Err(ProtocolError::MalformedFrame("DataChunk data truncated"));
                }
                let data = Bytes::copy_from_slice(&buf[..data_len]);
                buf.advance(data_len);
                Self::DataChunk(DataChunkPayload {
                    transfer_id,
                    file_id,
                    chunk_index,
                    offset,
                    chunk_sha256,
                    data,
                })
            }
            MessageType::ChunkAck => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 17 {
                    return Err(ProtocolError::MalformedFrame("ChunkAck too short"));
                }
                Self::ChunkAck(ChunkAckPayload {
                    transfer_id,
                    file_id: buf.get_u32(),
                    chunk_index: buf.get_u64(),
                    status: ChunkAckStatus::from(buf.get_u8()),
                    window_credits: buf.get_u32(),
                })
            }
            MessageType::FileComplete => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 4 {
                    return Err(ProtocolError::MalformedFrame("FileComplete missing file_id"));
                }
                let file_id = buf.get_u32();
                let expected_sha256 = get_exact::<32>(&mut buf)?;
                Self::FileComplete(FileCompletePayload {
                    transfer_id,
                    file_id,
                    expected_sha256,
                })
            }
            MessageType::FileVerified => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 5 {
                    return Err(ProtocolError::MalformedFrame("FileVerified too short"));
                }
                let file_id = buf.get_u32();
                let status = buf.get_u8();
                let actual_sha256 = get_exact::<32>(&mut buf)?;
                Self::FileVerified(FileVerifiedPayload {
                    transfer_id,
                    file_id,
                    status,
                    actual_sha256,
                })
            }
            MessageType::TransferPause | MessageType::TransferCancel => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 2 {
                    return Err(ProtocolError::MalformedFrame("TransferControl missing code"));
                }
                let ctrl = TransferControlPayload {
                    transfer_id,
                    reason_code: buf.get_u16(),
                };
                if msg_type == MessageType::TransferPause {
                    Self::TransferPause(ctrl)
                } else {
                    Self::TransferCancel(ctrl)
                }
            }
            MessageType::TransferComplete => {
                let transfer_id = get_exact::<16>(&mut buf)?;
                if buf.remaining() < 1 {
                    return Err(ProtocolError::MalformedFrame("TransferComplete missing status"));
                }
                Self::TransferComplete {
                    transfer_id,
                    status: buf.get_u8(),
                }
            }
            MessageType::Ping => {
                if buf.remaining() < 8 {
                    return Err(ProtocolError::MalformedFrame("Ping missing nonce"));
                }
                Self::Ping(buf.get_u64())
            }
            MessageType::Pong => {
                if buf.remaining() < 8 {
                    return Err(ProtocolError::MalformedFrame("Pong missing nonce"));
                }
                Self::Pong(buf.get_u64())
            }
            MessageType::Error => {
                if buf.remaining() < 3 {
                    return Err(ProtocolError::MalformedFrame("Error frame too short"));
                }
                let error_code = buf.get_u16();
                let fatal = buf.get_u8() != 0;
                let message = get_str16(&mut buf)?;
                Self::Error(ErrorPayload {
                    error_code,
                    fatal,
                    message,
                })
            }
        };
        if buf.has_remaining() {
            return Err(ProtocolError::MalformedFrame("trailing bytes after payload"));
        }
        Ok(payload)
    }
}

impl XspFrame {
    pub fn new(
        flags: u16,
        message_id: [u8; 16],
        sender_device_id: [u8; 16],
        receiver_device_id: [u8; 16],
        timestamp_ms: u64,
        payload: XspPayload,
    ) -> Self {
        Self {
            header: XspHeader {
                version: XSP_VERSION_1_0,
                msg_type: payload.msg_type(),
                flags,
                reserved: 0,
                message_id,
                sender_device_id,
                receiver_device_id,
                timestamp_ms,
                payload_len: 0,
            },
            payload,
        }
    }

    pub fn encode_bytes(&self) -> Result<Bytes, ProtocolError> {
        let mut payload_buf = BytesMut::with_capacity(256);
        self.payload.encode(&mut payload_buf)?;
        if payload_buf.len() > XSP_MAX_PAYLOAD_SIZE {
            return Err(ProtocolError::PayloadTooLarge(payload_buf.len()));
        }
        let mut header = self.header.clone();
        header.payload_len = payload_buf.len() as u32;
        let mut full = BytesMut::with_capacity(XSP_HEADER_SIZE + payload_buf.len());
        header.encode(&mut full);
        full.extend_from_slice(&payload_buf);
        Ok(full.freeze())
    }

    pub fn decode_bytes(raw: &[u8]) -> Result<Self, ProtocolError> {
        if raw.len() < XSP_HEADER_SIZE {
            return Err(ProtocolError::MalformedFrame("frame shorter than header"));
        }
        let header = XspHeader::decode(&raw[..XSP_HEADER_SIZE])?;
        let expected_len = XSP_HEADER_SIZE + header.payload_len as usize;
        if raw.len() != expected_len {
            return Err(ProtocolError::MalformedFrame("frame length mismatch"));
        }
        let payload = XspPayload::decode(header.msg_type, &raw[XSP_HEADER_SIZE..])?;
        Ok(Self { header, payload })
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<(), ProtocolError> {
        let encoded = self.encode_bytes()?;
        writer.write_all(&encoded).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, ProtocolError> {
        let mut hdr_buf = [0u8; XSP_HEADER_SIZE];
        reader.read_exact(&mut hdr_buf).await?;
        let header = XspHeader::decode(&hdr_buf)?;
        let mut payload_buf = vec![0u8; header.payload_len as usize];
        if !payload_buf.is_empty() {
            reader.read_exact(&mut payload_buf).await?;
        }
        let payload = XspPayload::decode(header.msg_type, &payload_buf)?;
        Ok(Self { header, payload })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        assert!(hex.len() % 2 == 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn roundtrip_matches_canonical_error_vector() {
        let expected_hex = "58535031010000ff000000005152535455565758595a5b5c5d5e5f60d9c2e699586b948f4022c7994ffe14c689c7460452eddff119fea0419e785c74000001a23b3a352d0000001c03ef010017506174682074726176657273616c2072656a6563746564";
        let raw = hex_to_bytes(expected_hex);
        let decoded = XspFrame::decode_bytes(&raw).expect("valid error vector");
        assert_eq!(decoded.header.msg_type, MessageType::Error);
        assert_eq!(decoded.header.timestamp_ms, 1_796_290_000_173);
        let reencoded = decoded.encode_bytes().unwrap();
        assert_eq!(reencoded.as_ref(), raw.as_slice());
    }
}
