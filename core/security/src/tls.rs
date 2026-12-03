use crate::{identity::encode_hex, DeviceIdentity, SecurityError};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub struct TlsCertificateBundle {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    pub fingerprint_sha256: [u8; 32],
}

impl TlsCertificateBundle {
    pub fn generate_for_device(identity: &DeviceIdentity) -> Result<Self, SecurityError> {
        let device_hex = encode_hex(&identity.device_id);
        let subject_alt_names = vec![format!("{device_hex}.xshare.local"), "localhost".to_owned()];
        let certified = rcgen::generate_simple_self_signed(subject_alt_names)
            .map_err(|e| SecurityError::TlsConfig(e.to_string()))?;
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let fingerprint_sha256: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
        Ok(Self {
            cert_der,
            key_der,
            fingerprint_sha256,
        })
    }
}

/// Verifies TLS 1.3 ephemeral peer certificate signatures while delegating device identity
/// authentication to the Ed25519-signed XSP `Hello` / `HelloAck` cryptographic binding.
#[derive(Debug)]
struct XspPeerCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pinned_fingerprint: Option<[u8; 32]>,
}

impl ServerCertVerifier for XspPeerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = self.pinned_fingerprint {
            let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if actual != expected {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_tls_server_config(
    bundle: &TlsCertificateBundle,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, SecurityError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| SecurityError::TlsConfig(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![bundle.cert_der.clone()], bundle.key_der.clone_key())
        .map_err(|e| SecurityError::TlsConfig(e.to_string()))?;
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

pub fn build_tls_client_config(
    pinned_fingerprint: Option<[u8; 32]>,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, SecurityError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(XspPeerCertVerifier {
        provider: provider.clone(),
        pinned_fingerprint,
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| SecurityError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}
