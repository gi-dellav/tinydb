use std::sync::Arc;

use anyhow::Context;
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::paths::TinyPaths;

/// Load TLS config from existing cert/key, or auto-generate a self-signed
/// pair with rcgen on first boot. `regen` forces a fresh pair (rotates the
/// identity, so every pinned client has to re-pin).
pub fn load_or_generate(paths: &TinyPaths, regen: bool) -> anyhow::Result<Arc<ServerConfig>> {
    if regen || !paths.cert_file.exists() || !paths.key_file.exists() {
        generate_self_signed(paths)?;
    }
    let cert_pem = std::fs::read(&paths.cert_file).context("read cert.pem")?;
    let key_pem = std::fs::read(&paths.key_file).context("read key.pem")?;

    let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_pem.as_slice())
            .collect::<Result<_, _>>()
            .context("parse cert.pem")?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in cert.pem");
    }
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .context("parse key.pem")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in key.pem"))?;

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls server config")?;
    Ok(Arc::new(config))
}

/// `sha256:<hex>` over a certificate's DER bytes: the stable public identity
/// a client pins out-of-band (same idea as SSH host key fingerprints).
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

/// Fingerprint of the certificate currently served from `paths.cert_file`.
pub fn cert_fingerprint(paths: &TinyPaths) -> anyhow::Result<String> {
    let pem = std::fs::read(&paths.cert_file).context("read cert.pem")?;
    let cert = rustls_pemfile::certs(&mut pem.as_slice())
        .next()
        .transpose()
        .context("parse cert.pem")?
        .ok_or_else(|| anyhow::anyhow!("no certificates found in cert.pem"))?;
    Ok(fingerprint(cert.as_ref()))
}

fn generate_self_signed(paths: &TinyPaths) -> anyhow::Result<()> {
    // SANs: service name + loopback IPs so the default --host 127.0.0.1
    // verifies against the pinned cert.
    let mut params = rcgen::CertificateParams::new(vec!["tinydb".to_string()])?;
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("tinydb".to_string().try_into()?),
        rcgen::SanType::DnsName("localhost".to_string().try_into()?),
        rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        rcgen::SanType::IpAddress(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
    ];
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key_pair).map_err(|e| anyhow::anyhow!("rcgen generate: {e}"))?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    std::fs::create_dir_all(&paths.certs_dir)?;
    std::fs::write(&paths.cert_file, cert_pem)?;
    std::fs::write(&paths.key_file, key_pem)?;

    // Restrict key permissions on unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&paths.key_file)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&paths.key_file, perms)?;
    }
    Ok(())
}

pub fn acceptor(config: Arc<ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_paths(tag: &str) -> TinyPaths {
        let root = std::env::temp_dir().join(format!(
            "tinydb-tls-{}-{tag}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        TinyPaths::from_root(root)
    }

    #[test]
    fn fingerprint_is_stable_and_prefixed() {
        let a = fingerprint(b"hello");
        assert_eq!(a, fingerprint(b"hello"));
        assert_ne!(a, fingerprint(b"hello!"));
        assert!(a.starts_with("sha256:"));
        // 64 hex chars of digest.
        assert_eq!(a.len(), "sha256:".len() + 64);
    }

    #[test]
    fn generated_cert_fingerprint_matches_served_file() {
        let paths = temp_paths("gen");
        load_or_generate(&paths, true).unwrap();
        let fp = cert_fingerprint(&paths).unwrap();
        assert!(fp.starts_with("sha256:"));
        // Reloading does not regenerate: same identity.
        let config = load_or_generate(&paths, false).unwrap();
        assert!(Arc::strong_count(&config) >= 1);
        assert_eq!(cert_fingerprint(&paths).unwrap(), fp);
        let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
    }

    #[test]
    fn regen_rotates_identity() {
        let paths = temp_paths("regen");
        load_or_generate(&paths, false).unwrap();
        let first = cert_fingerprint(&paths).unwrap();
        load_or_generate(&paths, true).unwrap();
        let second = cert_fingerprint(&paths).unwrap();
        assert_ne!(first, second);
        let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
    }

    #[test]
    fn acceptor_wraps_the_server_config() {
        let paths = temp_paths("acceptor");
        let config = load_or_generate(&paths, false).unwrap();
        // The acceptor is just a handle around the same `Arc`.
        assert!(Arc::strong_count(&config) >= 1);
        let _acceptor = acceptor(config);
        let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
    }

    #[test]
    fn empty_or_partial_pem_files_are_reported() {
        let paths = temp_paths("empty-pem");
        std::fs::create_dir_all(&paths.certs_dir).unwrap();
        // Cert present but empty (or not a certificate at all).
        std::fs::write(&paths.cert_file, b"").unwrap();
        std::fs::write(&paths.key_file, b"").unwrap();
        let err = load_or_generate(&paths, false).unwrap_err().to_string();
        assert!(err.contains("no certificates"), "{err}");
        assert!(cert_fingerprint(&paths).is_err(), "no cert to fingerprint");

        // A real certificate with no private key next to it.
        let mut params = rcgen::CertificateParams::new(vec!["tinydb".to_string()]).unwrap();
        params.subject_alt_names.clear();
        let key = rcgen::KeyPair::generate().unwrap();
        std::fs::write(&paths.cert_file, params.self_signed(&key).unwrap().pem()).unwrap();
        let err = load_or_generate(&paths, false).unwrap_err().to_string();
        assert!(err.contains("no private key"), "{err}");
        // Fingerprinting only needs the certificate, so it still works.
        assert!(cert_fingerprint(&paths).unwrap().starts_with("sha256:"));
        let _ = std::fs::remove_dir_all(PathBuf::from(&paths.root));
    }
}
