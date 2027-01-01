use std::net::SocketAddr;
use std::sync::Arc;

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{Result, SmartShareError};

pub const ALPN: &[u8] = b"smartshare/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityMaterial {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
    pub device_id: String,
}

#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub fingerprint: String,
    pub cert_der: CertificateDer<'static>,
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
}

impl DeviceIdentity {
    pub fn generate(common_name: &str) -> Result<Self> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|e| SmartShareError::Crypto(e.to_string()))?;
        let mut params = CertificateParams::new(vec![
            "smartshare.local".to_string(),
            "localhost".to_string(),
        ])
        .map_err(|e| SmartShareError::Crypto(e.to_string()))?;
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| SmartShareError::Crypto(e.to_string()))?;

        let cert_der = cert.der().clone();
        let key_der = key_pair.serialize_der();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let fingerprint = fingerprint_der(cert_der.as_ref());
        let device_id = device_id_from_fingerprint(&fingerprint);

        Ok(Self {
            device_id,
            fingerprint,
            cert_der,
            key_der,
            cert_pem,
            key_pem,
        })
    }

    pub fn from_material(material: &IdentityMaterial) -> Result<Self> {
        let cert_der = parse_first_pem_cert(&material.cert_pem)?;
        let key_der = parse_first_pem_pkcs8_key(&material.key_pem)?;
        let fingerprint = fingerprint_der(cert_der.as_ref());
        let device_id = device_id_from_fingerprint(&fingerprint);
        Ok(Self {
            device_id,
            fingerprint,
            cert_der,
            key_der,
            cert_pem: material.cert_pem.clone(),
            key_pem: material.key_pem.clone(),
        })
    }

    pub fn to_material(&self) -> IdentityMaterial {
        IdentityMaterial {
            cert_pem: self.cert_pem.clone(),
            key_pem: self.key_pem.clone(),
            fingerprint: self.fingerprint.clone(),
            device_id: self.device_id.clone(),
        }
    }

    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }

    // `ring` is intentionally kept over `aws-lc-rs` for frictionless Android NDK cross-compilation.
    #[allow(deprecated)]
    pub fn build_server_config(&self) -> Result<rustls::ServerConfig> {
        ensure_crypto_provider();
        let verifier = Arc::new(AcceptAnyClientCert::new());
        let mut cfg = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert_der.clone()], self.private_key_der())
            .map_err(|e| SmartShareError::Tls(e.to_string()))?;
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        Ok(cfg)
    }

    // `ring` is intentionally kept over `aws-lc-rs` for frictionless Android NDK cross-compilation.
    #[allow(deprecated)]
    pub fn build_client_config(&self, expected_fingerprint: Option<String>) -> Result<rustls::ClientConfig> {
        ensure_crypto_provider();
        let verifier = Arc::new(FingerprintServerCertVerifier::new(expected_fingerprint));
        let mut cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.cert_der.clone()], self.private_key_der())
            .map_err(|e| SmartShareError::Tls(e.to_string()))?;
        cfg.alpn_protocols = vec![ALPN.to_vec()];
        Ok(cfg)
    }
}

#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn fingerprint_der(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hex::encode(hasher.finalize())
}

pub fn device_id_from_fingerprint(fp: &str) -> String {
    fp.chars().take(16).collect()
}

/// Computes a symmetric 6-digit Short Authentication String from two device fingerprints.
pub fn sas_code(fp_a: &str, fp_b: &str) -> String {
    let (first, second) = if fp_a <= fp_b {
        (fp_a, fp_b)
    } else {
        (fp_b, fp_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(b"smartshare-sas-v1:");
    hasher.update(first.as_bytes());
    hasher.update(b":");
    hasher.update(second.as_bytes());
    let digest = hasher.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{num:06}")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingUri {
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub fingerprint: String,
    pub addr: SocketAddr,
}

impl PairingUri {
    pub fn encode(&self) -> String {
        let mut url = Url::parse("smartshare://pair").expect("valid static URL");
        url.query_pairs_mut()
            .append_pair("v", "1")
            .append_pair("id", &self.device_id)
            .append_pair("name", &self.name)
            .append_pair("os", &self.os)
            .append_pair("fp", &self.fingerprint)
            .append_pair("addr", &self.addr.to_string());
        url.to_string()
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let url = Url::parse(raw).map_err(|e| SmartShareError::Pairing(e.to_string()))?;
        if url.scheme() != "smartshare" || url.host_str() != Some("pair") {
            return Err(SmartShareError::Pairing(
                "Invalid pairing URI scheme or host".into(),
            ));
        }
        let mut device_id = None;
        let mut name = None;
        let mut os = None;
        let mut fingerprint = None;
        let mut addr = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "id" => device_id = Some(v.into_owned()),
                "name" => name = Some(v.into_owned()),
                "os" => os = Some(v.into_owned()),
                "fp" => fingerprint = Some(v.into_owned()),
                "addr" => {
                    addr = Some(
                        v.parse::<SocketAddr>()
                            .map_err(|e| SmartShareError::Pairing(format!("bad addr: {e}")))?,
                    );
                }
                _ => {}
            }
        }
        Ok(Self {
            device_id: device_id.ok_or_else(|| SmartShareError::Pairing("missing id".into()))?,
            name: name.ok_or_else(|| SmartShareError::Pairing("missing name".into()))?,
            os: os.unwrap_or_else(|| "unknown".into()),
            fingerprint: fingerprint
                .ok_or_else(|| SmartShareError::Pairing("missing fp".into()))?,
            addr: addr.ok_or_else(|| SmartShareError::Pairing("missing addr".into()))?,
        })
    }
}

fn parse_first_pem_cert(pem: &str) -> Result<CertificateDer<'static>> {
    let der = decode_pem_block(pem, "CERTIFICATE")?;
    Ok(CertificateDer::from(der))
}

fn parse_first_pem_pkcs8_key(pem: &str) -> Result<Vec<u8>> {
    decode_pem_block(pem, "PRIVATE KEY")
}

fn decode_pem_block(pem: &str, label: &str) -> Result<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| SmartShareError::Crypto(format!("Missing PEM header {begin}")))?
        + begin.len();
    let finish = pem[start..]
        .find(&end)
        .ok_or_else(|| SmartShareError::Crypto(format!("Missing PEM footer {end}")))?
        + start;
    let body: String = pem[start..finish]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    B64.decode(body)
        .map_err(|e| SmartShareError::Crypto(format!("Invalid PEM base64: {e}")))
}

#[derive(Debug)]
struct FingerprintServerCertVerifier {
    expected_fingerprint: Option<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl FingerprintServerCertVerifier {
    #[allow(deprecated)]
    fn new(expected_fingerprint: Option<String>) -> Self {
        Self {
            expected_fingerprint,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for FingerprintServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = &self.expected_fingerprint {
            let actual = fingerprint_der(end_entity.as_ref());
            if &actual != expected {
                return Err(rustls::Error::General(format!(
                    "Certificate fingerprint mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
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
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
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

#[derive(Debug)]
struct AcceptAnyClientCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl AcceptAnyClientCert {
    #[allow(deprecated)]
    fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ClientCertVerifier for AcceptAnyClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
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
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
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

/// Extracts the peer's end-entity certificate SHA-256 fingerprint from an active QUIC connection.
pub fn peer_cert_fingerprint(conn: &quinn::Connection) -> Result<String> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| SmartShareError::Tls("Missing peer TLS certificate".into()))?;
    let certs = identity
        .downcast_ref::<Vec<CertificateDer<'static>>>()
        .ok_or_else(|| SmartShareError::Tls("Unexpected peer identity type".into()))?;
    let first = certs
        .first()
        .ok_or_else(|| SmartShareError::Tls("Empty peer certificate chain".into()))?;
    Ok(fingerprint_der(first.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_and_sas_symmetry() {
        let a = DeviceIdentity::generate("laptop").unwrap();
        let b = DeviceIdentity::generate("phone").unwrap();
        let reloaded = DeviceIdentity::from_material(&a.to_material()).unwrap();

        assert_eq!(a.fingerprint, reloaded.fingerprint);
        assert_eq!(a.device_id, reloaded.device_id);
        assert_eq!(sas_code(&a.fingerprint, &b.fingerprint), sas_code(&b.fingerprint, &a.fingerprint));
        assert_eq!(sas_code(&a.fingerprint, &b.fingerprint).len(), 6);
    }

    #[test]
    fn pairing_uri_roundtrip() {
        let uri = PairingUri {
            device_id: "0123456789abcdef".into(),
            name: "My Laptop".into(),
            os: "linux".into(),
            fingerprint: "deadbeef".repeat(8),
            addr: "192.168.10.42:49200".parse().unwrap(),
        };
        let parsed = PairingUri::parse(&uri.encode()).unwrap();
        assert_eq!(parsed, uri);
    }
}
