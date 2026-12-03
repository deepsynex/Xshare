use crate::SecurityError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: SigningKey,
    pub device_id: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedIdentity {
    secret_key_hex: String,
}

impl DeviceIdentity {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_signing_key(signing_key)
    }

    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let device_id = derive_device_id(&signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            device_id,
        }
    }

    pub fn load_or_create(path: &Path) -> Result<Self, SecurityError> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            let parsed: PersistedIdentity = serde_json::from_str(&raw)?;
            let bytes = decode_hex_32(&parsed.secret_key_hex)?;
            return Ok(Self::from_signing_key(SigningKey::from_bytes(&bytes)));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let identity = Self::generate();
        let saved = PersistedIdentity {
            secret_key_hex: encode_hex(&identity.signing_key.to_bytes()),
        };
        std::fs::write(path, serde_json::to_string_pretty(&saved)?)?;
        Ok(identity)
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn verify_peer(
        pubkey_bytes: &[u8; 32],
        message: &[u8],
        sig_bytes: &[u8; 64],
    ) -> Result<(), SecurityError> {
        let vk = VerifyingKey::from_bytes(pubkey_bytes)
            .map_err(|_| SecurityError::CryptoVerificationFailed)?;
        let sig = Signature::from_bytes(sig_bytes);
        vk.verify(message, &sig)
            .map_err(|_| SecurityError::CryptoVerificationFailed)
    }
}

pub fn derive_device_id(ed25519_pubkey: &[u8; 32]) -> [u8; 16] {
    let digest = Sha256::digest(ed25519_pubkey);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDeviceRecord {
    pub device_id_hex: String,
    pub ed25519_pubkey_hex: String,
    pub device_name: String,
    pub auto_accept: bool,
    pub paired_at_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TrustStore {
    pub devices: HashMap<String, TrustedDeviceRecord>,
}

impl TrustStore {
    pub fn load(path: &Path) -> Result<Self, SecurityError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), SecurityError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    pub fn upsert(&mut self, record: TrustedDeviceRecord) {
        self.devices.insert(record.device_id_hex.clone(), record);
    }

    pub fn is_auto_accept_allowed(&self, device_id: &[u8; 16]) -> bool {
        let key = encode_hex(device_id);
        self.devices.get(&key).map(|d| d.auto_accept).unwrap_or(false)
    }

    pub fn is_paired(&self, device_id: &[u8; 16]) -> bool {
        self.devices.contains_key(&encode_hex(device_id))
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], SecurityError> {
    if hex.len() != 64 {
        return Err(SecurityError::CryptoVerificationFailed);
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| SecurityError::CryptoVerificationFailed)?;
    }
    Ok(out)
}
