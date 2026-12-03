use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

pub struct PairingSession {
    secret: EphemeralSecret,
    pub public_key: [u8; 32],
    pub nonce: [u8; 32],
}

impl PairingSession {
    pub fn new() -> Self {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&secret).to_bytes();
        let mut nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut nonce);
        Self {
            secret,
            public_key,
            nonce,
        }
    }

    pub fn compute_sas(
        self,
        peer_x25519_pubkey: [u8; 32],
        initiator_nonce: &[u8; 32],
        responder_nonce: &[u8; 32],
        initiator_id: &[u8; 16],
        responder_id: &[u8; 16],
    ) -> String {
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer_x25519_pubkey));
        derive_sas_code(
            shared.as_bytes(),
            initiator_nonce,
            responder_nonce,
            initiator_id,
            responder_id,
        )
    }
}

impl Default for PairingSession {
    fn default() -> Self {
        Self::new()
    }
}

/// Derives a deterministic 6-digit SAS verification string matching `xsp_v1_vectors.json`.
pub fn derive_sas_code(
    shared_secret: &[u8],
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
    initiator_id: &[u8; 16],
    responder_id: &[u8; 16],
) -> String {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(initiator_nonce);
    salt[32..].copy_from_slice(responder_nonce);

    let mut info = Vec::with_capacity(8 + 32);
    info.extend_from_slice(b"XSP1-SAS");
    info.extend_from_slice(initiator_id);
    info.extend_from_slice(responder_id);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = [0u8; 4];
    hk.expand(&info, &mut okm)
        .expect("4-byte HKDF expansion never fails");
    let raw = u32::from_be_bytes(okm) % 1_000_000;
    format!("{raw:06}")
}

pub fn sas_commitment(sas_code: &str, pairing_id: &[u8; 16]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"XSP1-SAS-COMMIT");
    hasher.update(pairing_id);
    hasher.update(sas_code.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_canonical_sas_vector() {
        let secret: Vec<u8> = (1u8..=32).collect();
        let init_nonce: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
        let resp_nonce: [u8; 32] = core::array::from_fn(|i| 0xA0 + i as u8);
        let sender_pub: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
        let recv_pub: [u8; 32] = core::array::from_fn(|i| 0x30 + i as u8);
        let init_id = crate::identity::derive_device_id(&sender_pub);
        let resp_id = crate::identity::derive_device_id(&recv_pub);
        assert_eq!(
            derive_sas_code(&secret, &init_nonce, &resp_nonce, &init_id, &resp_id),
            "078701"
        );
    }
}
