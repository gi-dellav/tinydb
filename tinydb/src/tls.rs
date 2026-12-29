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
    // The private key is the server identity: same mode check `ensure_dirs`
    // does at boot, on the handle the bytes come from.
    let key_pem = crate::paths::read_secret(&paths.key_file).context("read key.pem")?;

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

    // TLS 1.3 only. Every client is built from `tinydb-client-lib` and offers
    // it, so nothing is lost by dropping 1.2 — which is where downgrade,
    // renegotiation and extended-master-secret questions live. Resumption goes
    // with it: a 1.3-only server has no session ids, and rustls' default
    // ticketer issues no tickets. The transcript's channel binding is derived
    // per connection regardless, so it never depended on either.
    let config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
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
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow::anyhow!("rcgen generate: {e}"))?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    std::fs::create_dir_all(&paths.certs_dir)?;
    std::fs::write(&paths.cert_file, cert_pem)?;
    write_private(&paths.key_file, key_pem.as_bytes())?;
    Ok(())
}

/// Write a secret file with owner-only permissions from the first byte: a
/// `chmod` after the write leaves exactly that readable window open.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    std::io::Write::write_all(&mut file, bytes)
        .with_context(|| format!("write {}", path.display()))?;
    // `mode` only applies on creation; an existing file keeps its old mode.
    #[cfg(unix)]
    crate::paths::restrict(path, 0o600)?;
    Ok(())
}

pub fn acceptor(config: Arc<ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(config)
}
