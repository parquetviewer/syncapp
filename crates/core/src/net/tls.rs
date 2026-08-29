//! Binding a TLS session to a device identity.
//!
//! There is no certificate authority here and there should not be. A device
//! signs its own certificate with its ed25519 key, and a peer is accepted only
//! when the key inside that certificate hashes to the [`PeerId`] we were
//! expecting. That is the whole trust model: **the id is the key**, so an
//! impostor would need the private key rather than a signature from somebody
//! else.
//!
//! # Why the check happens inside the verifier
//!
//! It would be easier to accept any certificate and check identity afterwards
//! with an application-level challenge. That is weaker: without binding to the
//! TLS session, a relay can sit in the middle and pass the challenge through.
//! Verifying the certificate itself binds identity to the session that carries
//! it.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

use super::PeerId;

/// Extracts the peer id from a certificate: the hash of its public key.
pub fn peer_id_from_cert(cert: &CertificateDer<'_>) -> Option<PeerId> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let spki = parsed.public_key();
    // The raw key bits, not the algorithm wrapper: hashing the wrapper would
    // make the id depend on encoding details rather than on the key.
    let key = spki.subject_public_key.data.as_ref();
    Some(PeerId(*blake3::hash(key).as_bytes()))
}

/// Accepts exactly one peer, and only if it proves it holds that id's key.
#[derive(Debug)]
pub struct PinnedPeer {
    expected: PeerId,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedPeer {
    pub fn new(expected: PeerId) -> Self {
        Self {
            expected,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }

    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        match peer_id_from_cert(cert) {
            Some(id) if id == self.expected => Ok(()),
            Some(_) => Err(rustls::Error::General(
                "peer presented a different identity than the one expected".into(),
            )),
            None => Err(rustls::Error::General(
                "peer certificate could not be parsed".into(),
            )),
        }
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for PinnedPeer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Deliberately ignoring the server name and the validity window: a
        // self-signed device certificate has no meaningful hostname, and an
        // expiry would only add a way for a working mesh to stop working.
        // Identity is the key, and the key does not expire.
        self.check(end_entity)?;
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
        self.schemes()
    }
}

/// Accepts any device that presents a parseable self-signed certificate, and
/// reports which one it was.
///
/// The server cannot pin in advance — it does not know who is dialling — so
/// authorisation happens once the connection is up and the id is known. Pairing
/// policy lives above this.
#[derive(Debug)]
pub struct AnyKnownPeer {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl Default for AnyKnownPeer {
    fn default() -> Self {
        Self::new()
    }
}

impl AnyKnownPeer {
    pub fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ClientCertVerifier for AnyKnownPeer {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Parseable is the whole requirement here: the id it yields is checked
        // against the allow-list once the connection exists.
        peer_id_from_cert(end_entity)
            .ok_or_else(|| rustls::Error::General("peer certificate could not be parsed".into()))?;
        Ok(ClientCertVerified::assertion())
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
