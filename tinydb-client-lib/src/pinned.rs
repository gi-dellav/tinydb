//! Certificate pinning for the client.
//!
//! tinydb servers use self-signed certs, so there is no CA to trust and no
//! meaningful hostname to verify. Instead the client pins the exact server
//! certificate (fingerprint compare, like SSH `known_hosts`). Pinning is
//! strictly stronger than a name check: any other certificate is rejected
//! regardless of which name it carries, and TLS handshake signatures are
//! still verified against the pinned key so the peer must hold its private
//! key.

use anyhow::Context;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};

/// `sha256:<hex>` of a certificate's DER bytes.
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Marks a PEM file wherever it sits in the bytes (see `from_bytes`).
const PEM_BANNER: &[u8] = b"BEGIN CERTIFICATE";

pub struct PinnedCert {
    der: CertificateDer<'static>,
    fingerprint: String,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedCert {
    /// Accepts a PEM certificate or raw DER bytes.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.is_empty() {
            anyhow::bail!("pinned certificate is empty");
        }
        // PEM is recognised by its banner anywhere in the file, not just at
        // byte 0: the file validator (`read_pem_file`) accepts a leading blank
        // line, comment or BOM, and a file like that must not fall through to
        // the DER branch — that would pin the whole text as "the certificate"
        // and blame the server for the mismatch.
        let is_pem = bytes
            .windows(PEM_BANNER.len())
            .any(|window| window == PEM_BANNER);
        let der: CertificateDer<'static> = if is_pem {
            rustls_pemfile::certs(&mut &bytes[..])
                .next()
                .transpose()
                .context("parse pinned certificate PEM")?
                .ok_or_else(|| anyhow::anyhow!("no certificate found in pinned PEM"))?
        } else {
            CertificateDer::from(bytes.to_vec())
        };
        Ok(Self {
            fingerprint: fingerprint(der.as_ref()),
            der,
            algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        })
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn der(&self) -> &[u8] {
        self.der.as_ref()
    }

    /// Client config that trusts exactly this certificate (and nothing else).
    pub fn client_config(self) -> rustls::ClientConfig {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(self))
            .with_no_client_auth()
    }
}

impl std::fmt::Debug for PinnedCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedCert")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl ServerCertVerifier for PinnedCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if end_entity.as_ref() == self.der.as_ref() {
            return Ok(ServerCertVerified::assertion());
        }
        Err(Error::General(format!(
            "server certificate does not match the pinned one (pinned {}, server presented {}); \
             if the server cert was rotated on purpose, re-pin it with \
             `tinydb-cli server add NAME --host HOST`",
            self.fingerprint,
            fingerprint(end_entity.as_ref())
        )))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Verify against the *pinned* certificate, not the presented one:
        // the peer must prove it holds the pinned cert's private key.
        rustls::crypto::verify_tls12_signature(message, &self.der, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, &self.der, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Accept anything. Only for `--insecure` and for the one-shot certificate
/// fetch in `server add`, both of which say so loudly.
pub fn insecure_config() -> rustls::ClientConfig {
    #[derive(Debug)]
    struct NoVerify {
        algorithms: WebPkiSupportedAlgorithms,
    }
    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    }
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify {
            algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        }))
        .with_no_client_auth()
}

/// Connect without verification and return the certificate the server
/// presents (DER). Used to pin a server on first contact.
pub async fn fetch_cert(host: &str, port: u16) -> anyhow::Result<Vec<u8>> {
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(insecure_config()));
    let tcp = tokio::net::TcpStream::connect((host, port))
        .await
        .with_context(|| format!("connect to {host}:{port}"))?;
    let server_name = host
        .to_string()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid host name '{host}'"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake")?;
    let (_, conn) = tls.get_ref();
    let cert = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| anyhow::anyhow!("server presented no certificate"))?;
    Ok(cert.as_ref().to_vec())
}

/// DER -> PEM, so a fetched certificate can be shown, stored and re-read.
pub fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Self-signed DER certs, generated locally (no fixtures needed).
    fn cert(tag: &str) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec![tag.to_string()]).unwrap();
        params.subject_alt_names =
            vec![rcgen::SanType::DnsName(tag.to_string().try_into().unwrap())];
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn verify(pin: &PinnedCert, presented: &[u8]) -> Result<ServerCertVerified, Error> {
        pin.verify_server_cert(
            &CertificateDer::from(presented.to_vec()),
            &[],
            &ServerName::try_from("tinydb").unwrap(),
            &[],
            UnixTime::now(),
        )
    }

    #[test]
    fn accepts_the_pinned_certificate() {
        let der = cert("a");
        let pin = PinnedCert::from_bytes(&der).unwrap();
        assert!(verify(&pin, &der).is_ok());
        assert_eq!(pin.fingerprint(), fingerprint(&der));
        assert!(pin.fingerprint().starts_with("sha256:"));
    }

    #[test]
    fn rejects_a_different_certificate_and_names_both() {
        let pinned = cert("a");
        let other = cert("b");
        let pin = PinnedCert::from_bytes(&pinned).unwrap();
        let err = verify(&pin, &other).unwrap_err().to_string();
        assert!(err.contains("does not match the pinned one"), "{err}");
        assert!(err.contains(&fingerprint(&pinned)), "{err}");
        assert!(err.contains(&fingerprint(&other)), "{err}");
    }

    #[test]
    fn parses_pem_and_der_alike() {
        let der = cert("pem");
        let pem = der_to_pem(&der);
        let from_pem = PinnedCert::from_bytes(pem.as_bytes()).unwrap();
        let from_der = PinnedCert::from_bytes(&der).unwrap();
        assert_eq!(from_pem.fingerprint(), from_der.fingerprint());
        // A name check would fail here (SAN is "pem", not "tinydb"): the pin
        // is what establishes trust.
        assert!(verify(&from_pem, &der).is_ok());
    }

    #[test]
    fn rejects_empty_input() {
        assert!(PinnedCert::from_bytes(b"").is_err());
    }

    #[test]
    fn a_pem_file_with_leading_junk_is_still_read_as_pem() {
        let der = cert("bom");
        // What `read_pem_file` accepts: the banner is there, not at byte 0.
        let pem = format!("\n# the server's cert\n{}", der_to_pem(&der));
        let pin = PinnedCert::from_bytes(pem.as_bytes()).unwrap();
        assert_eq!(pin.fingerprint(), fingerprint(&der));
        assert!(verify(&pin, &der).is_ok());
    }

    #[test]
    fn pem_roundtrip() {
        let der: Vec<u8> = (0..200u8).collect();
        let pem = der_to_pem(&der);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.trim_end().ends_with("-----END CERTIFICATE-----"));
        let parsed = PinnedCert::from_bytes(pem.as_bytes()).unwrap();
        assert_eq!(parsed.der(), der.as_slice());
    }
}
