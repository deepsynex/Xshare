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
        self.compute_sas_and_secret(
            peer_x25519_pubkey,
            initiator_nonce,
            responder_nonce,
            initiator_id,
            responder_id,
        )
        .0
    }

    pub fn compute_sas_and_secret(
        self,
        peer_x25519_pubkey: [u8; 32],
        initiator_nonce: &[u8; 32],
        responder_nonce: &[u8; 32],
        initiator_id: &[u8; 16],
        responder_id: &[u8; 16],
    ) -> (String, [u8; 32]) {
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer_x25519_pubkey));
        let secret_bytes = *shared.as_bytes();
        let sas = derive_sas_code(
            &secret_bytes,
            initiator_nonce,
            responder_nonce,
            initiator_id,
            responder_id,
        );
        (sas, secret_bytes)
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

/// Generates a random 4-digit pairing PIN (`0000`..=`9999`) for peer-to-peer handshakes.
pub fn generate_pin_4digit() -> String {
    let raw = rand::RngCore::next_u32(&mut OsRng) % 10_000;
    format!("{raw:04}")
}

/// Cryptographic commitment binding the responder's 4-digit PIN to the ECDHE shared secret & Hello nonces.
pub fn pin_commitment(
    shared_secret: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    pin_4digit: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"XSP1-PIN");
    hasher.update(shared_secret);
    hasher.update(client_nonce);
    hasher.update(server_nonce);
    hasher.update(pin_4digit.as_bytes());
    hasher.finalize().into()
}

pub fn pair_request_transcript(
    pairing_id: &[u8; 16],
    commitment: &[u8; 32],
    initiator_nonce: &[u8; 32],
) -> [u8; 92] {
    let mut out = [0u8; 92];
    out[..12].copy_from_slice(b"XSP1-PAIRREQ");
    out[12..28].copy_from_slice(pairing_id);
    out[28..60].copy_from_slice(commitment);
    out[60..92].copy_from_slice(initiator_nonce);
    out
}

pub fn sign_pair_request(
    identity: &crate::DeviceIdentity,
    pairing_id: &[u8; 16],
    commitment: &[u8; 32],
    initiator_nonce: &[u8; 32],
) -> [u8; 64] {
    let msg = pair_request_transcript(pairing_id, commitment, initiator_nonce);
    identity.sign(&msg)
}

pub fn verify_pair_request_sig(
    peer_pubkey: &[u8; 32],
    pairing_id: &[u8; 16],
    commitment: &[u8; 32],
    initiator_nonce: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), crate::SecurityError> {
    let msg = pair_request_transcript(pairing_id, commitment, initiator_nonce);
    crate::DeviceIdentity::verify_peer(peer_pubkey, &msg, signature)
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

    #[test]
    fn pin_commitment_and_signature_verify_match_only_correct_pin() {
        let secret = [0x11u8; 32];
        let c_nonce = [0x22u8; 32];
        let s_nonce = [0x33u8; 32];
        let pairing_id = [0x44u8; 16];
        let init_nonce = [0x55u8; 32];
        let id = crate::DeviceIdentity::generate();

        let good_commit = pin_commitment(&secret, &c_nonce, &s_nonce, "4829");
        let wrong_commit = pin_commitment(&secret, &c_nonce, &s_nonce, "4828");
        assert_ne!(good_commit, wrong_commit);

        let sig = sign_pair_request(&id, &pairing_id, &good_commit, &init_nonce);
        verify_pair_request_sig(
            &id.public_key_bytes(),
            &pairing_id,
            &good_commit,
            &init_nonce,
            &sig,
        )
        .expect("Valid signature");
        assert!(verify_pair_request_sig(
            &id.public_key_bytes(),
            &pairing_id,
            &wrong_commit,
            &init_nonce,
            &sig,
        )
        .is_err());
    }
}
