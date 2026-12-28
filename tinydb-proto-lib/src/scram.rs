//! Verifier-based login: the client proves it knows the password, the server
//! never sees it.
//!
//! SCRAM-SHA-256 shaped (RFC 5802): the stored record is `salt | StoredKey |
//! ServerKey` — no password and nothing password-equivalent beyond an
//! offline-guessable verifier — the client sends
//! `ClientProof = ClientKey XOR HMAC(StoredKey, transcript)` and the server
//! answers with `HMAC(ServerKey, transcript)`, so the client authenticates the
//! server too. Argon2id replaces PBKDF2 as the password KDF: a leaked
//! `users.db` still costs a memory-hard search per guess.
//!
//! Lives next to the wire types because the server verifies and the client
//! proves with the same code: one implementation, no drift.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::fmt;

/// Scheme tag: in the challenge, and at the head of a stored verifier.
pub const SCHEME: &str = "scram-argon2-v1";

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 32;
pub const KEY_LEN: usize = 32;

/// Label for the TLS keying-material exporter both sides mix into the
/// transcript (RFC 9266 style channel binding): the exporter is derived from
/// the TLS session's own secrets, so a peer that relays the exchange between
/// two TLS connections produces two different transcripts and neither proof
/// verifies. Without it, a machine trusted enough to present a certificate the
/// client accepts (a stolen `key.pem`, an `insecure_config` client) could relay
/// a login and learn nothing — but still be logged in as the user afterwards.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-tinydb-channel-binding";

/// How many bytes of exporter material the transcript carries.
pub const BINDING_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScramError(pub String);

impl fmt::Display for ScramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScramError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ScramError> {
    Err(ScramError(msg.into()))
}

/// Argon2id cost, carried in every verifier so a later default change still
/// verifies what an earlier one stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory, in 1 KiB blocks.
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// What `new_verifier` uses: 64 MiB, 3 passes, 1 lane.
    pub const DEFAULT: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// Floor for a verifier the server did not create itself (the `passwd` op
    /// takes one from the client). Below this a leaked record is cheap to
    /// crack, so a client cannot talk the server into a weak one.
    pub const MIN: Self = Self {
        m_kib: 19 * 1024,
        t: 2,
        p: 1,
    };

    /// Ceiling, so a client cannot make every later login unmetered work.
    pub const MAX: Self = Self {
        m_kib: 1024 * 1024,
        t: 16,
        p: 16,
    };

    /// Sanity check for a *client* reading a challenge: the cost must be one it
    /// can afford to derive (a hostile or broken peer could ask for terabytes),
    /// while a floor is the server's business — it already stored the record.
    pub fn is_reasonable(&self) -> bool {
        self.m_kib >= 8
            && self.t >= 1
            && self.p >= 1
            && self.m_kib <= Self::MAX.m_kib
            && self.t <= Self::MAX.t
            && self.p <= Self::MAX.p
    }

    /// Bounds a *server* applies to a verifier a client sends in `passwd`:
    /// reach the floor (a leaked record must be expensive) and stay under the
    /// ceiling (nobody's login should become unmeterable work).
    pub fn is_within_bounds(&self) -> bool {
        let s = *self;
        s.m_kib >= Self::MIN.m_kib
            && s.t >= Self::MIN.t
            && s.p >= Self::MIN.p
            && s.m_kib <= Self::MAX.m_kib
            && s.t <= Self::MAX.t
            && s.p <= Self::MAX.p
    }
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// `len` random bytes from the thread CSPRNG (reseeded by the OS).
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rand::rng().fill(&mut out[..]);
    out
}

/// A fresh client or server nonce.
pub fn random_nonce() -> Vec<u8> {
    random_bytes(NONCE_LEN)
}

/// Constant-time equality: never let a byte-by-byte early exit leak how much
/// of a proof or a server signature matched.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hmac(key: &[u8], msg: &[u8]) -> [u8; KEY_LEN] {
    // HMAC accepts a key of any length; the `expect` is unreachable.
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn salted_password(
    password: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<[u8; KEY_LEN], ScramError> {
    if salt.len() < 8 {
        return err("salt is too short");
    }
    // Enforced here rather than left to each caller: `Params::new` only rejects
    // a cost argon2 cannot run, and its own ceiling is `u32::MAX` KiB, so a
    // cost from a hostile challenge or a crafted verifier string would reach
    // the allocator. Both sides of the protocol go through this function.
    if !params.is_reasonable() {
        return err("kdf params out of the accepted range");
    }
    let params = Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|e| ScramError(format!("bad argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| ScramError(format!("argon2: {e}")))?;
    Ok(out)
}

/// The bytes both sides must agree on for a proof to be bound to this
/// exchange: scheme tag, then the length-prefixed username, the two nonces and
/// the channel binding.
///
/// Every field carries its own length, the nonces included: without that
/// `transcript(u, c‖x, s, b)` and `transcript(u, c, x‖s, b)` are the same
/// bytes, so whoever gets to choose how a nonce is split between the client
/// and server halves could move a proof from one exchange to another. Callers
/// also pin the nonce length, but that is their rule to forget — this is the
/// one implementation both sides share.
///
/// `channel_binding` is the TLS exporter ([`EXPORTER_LABEL`]), empty only where
/// there is no TLS session to bind to (an in-memory stream in a test). A server
/// always has one, so a proof that omits it does not verify there: the binding
/// is not negotiable and there is no message a peer could strip to remove it.
pub fn transcript(
    username: &str,
    client_nonce: &[u8],
    server_nonce: &[u8],
    channel_binding: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        24 + 4 * 4
            + username.len()
            + client_nonce.len()
            + server_nonce.len()
            + channel_binding.len(),
    );
    out.extend_from_slice(SCHEME.as_bytes());
    out.push(0);
    put_field(&mut out, username.as_bytes());
    put_field(&mut out, client_nonce);
    put_field(&mut out, server_nonce);
    put_field(&mut out, channel_binding);
    out
}

/// `u32be(len) || bytes`. A field of 4 GiB or more saturates its prefix instead
/// of wrapping — a wrapped length is a real collision, and nothing anywhere
/// near that size can reach a transcript under the 8 MiB frame limit.
fn put_field(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The client's half: derived once per login, then used to prove.
pub struct Prover {
    client_key: [u8; KEY_LEN],
    stored_key: [u8; KEY_LEN],
    server_key: [u8; KEY_LEN],
}

/// What the client sends, and what it expects back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub client_proof: [u8; KEY_LEN],
    pub server_signature: [u8; KEY_LEN],
}

impl Prover {
    pub fn new(password: &str, salt: &[u8], params: KdfParams) -> Result<Self, ScramError> {
        let salted = salted_password(password, salt, params)?;
        let client_key = hmac(&salted, b"tinydb client key");
        Ok(Self {
            stored_key: Sha256::digest(client_key).into(),
            server_key: hmac(&salted, b"tinydb server key"),
            client_key,
        })
    }

    /// `ClientProof = ClientKey XOR HMAC(StoredKey, transcript)`: the server can
    /// check it knowing only `StoredKey`, and it is unique to this exchange.
    pub fn prove(&self, transcript: &[u8]) -> Proof {
        let mask = hmac(&self.stored_key, transcript);
        let mut client_proof = [0u8; KEY_LEN];
        for (i, (k, m)) in self.client_key.iter().zip(mask).enumerate() {
            client_proof[i] = k ^ m;
        }
        Proof {
            client_proof,
            server_signature: hmac(&self.server_key, transcript),
        }
    }

    pub fn stored_key(&self) -> &[u8] {
        &self.stored_key
    }

    pub fn server_key(&self) -> &[u8] {
        &self.server_key
    }
}

/// The server's stored record for one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verifier {
    pub params: KdfParams,
    pub salt: Vec<u8>,
    pub stored_key: [u8; KEY_LEN],
    pub server_key: [u8; KEY_LEN],
}

impl Verifier {
    /// Check a client proof against `transcript`; on success return the
    /// signature the client needs to authenticate *us*.
    pub fn verify(&self, client_proof: &[u8], transcript: &[u8]) -> Option<[u8; KEY_LEN]> {
        if client_proof.len() != KEY_LEN {
            return None;
        }
        let mask = hmac(&self.stored_key, transcript);
        let mut client_key = [0u8; KEY_LEN];
        for (i, (p, m)) in client_proof.iter().zip(mask).enumerate() {
            client_key[i] = p ^ m;
        }
        let stored: [u8; KEY_LEN] = Sha256::digest(client_key).into();
        ct_eq(&stored, &self.stored_key).then(|| hmac(&self.server_key, transcript))
    }

    /// Direct password check, for the offline paths (bootstrap, `users add`,
    /// `--reset-password`, tests) that already hold the plaintext.
    pub fn matches(&self, password: &str) -> bool {
        Prover::new(password, &self.salt, self.params)
            .is_ok_and(|p| ct_eq(p.stored_key(), &self.stored_key))
    }

    /// `scram-argon2-v1$m=65536,t=3,p=1$<salt>$<stored>$<server>` (base64url).
    pub fn encode(&self) -> String {
        format!(
            "{SCHEME}${}${}${}${}",
            self.params.tag(),
            b64(&self.salt),
            b64(&self.stored_key),
            b64(&self.server_key)
        )
    }

    pub fn parse(stored: &str) -> Result<Self, ScramError> {
        let mut parts = stored.split('$');
        let (Some(scheme), Some(tag), Some(salt), Some(stored_key), Some(server_key), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return err("not a tinydb verifier");
        };
        if scheme != SCHEME {
            return err(format!("unsupported scheme '{scheme}'"));
        }
        let params = KdfParams::parse(tag)?;
        let salt = unb64(salt).ok_or_else(|| ScramError("bad salt encoding".into()))?;
        let stored_key: [u8; KEY_LEN] = unb64(stored_key)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| ScramError("bad stored key".into()))?;
        let server_key: [u8; KEY_LEN] = unb64(server_key)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| ScramError("bad server key".into()))?;
        if salt.len() < 8 {
            return err("salt is too short");
        }
        Ok(Self {
            params,
            salt,
            stored_key,
            server_key,
        })
    }
}

impl KdfParams {
    /// `m=65536,t=3,p=1`
    pub fn tag(&self) -> String {
        format!("m={},t={},p={}", self.m_kib, self.t, self.p)
    }

    pub fn parse(tag: &str) -> Result<Self, ScramError> {
        let mut m_kib = None;
        let mut t = None;
        let mut p = None;
        for field in tag.split(',') {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| ScramError("bad kdf parameters".into()))?;
            let value: u32 = value
                .parse()
                .map_err(|_| ScramError("bad kdf parameter value".into()))?;
            match key {
                "m" => m_kib = Some(value),
                "t" => t = Some(value),
                "p" => p = Some(value),
                _ => return err(format!("unknown kdf parameter '{key}'")),
            }
        }
        match (m_kib, t, p) {
            (Some(m_kib), Some(t), Some(p)) => Ok(Self { m_kib, t, p }),
            _ => err("incomplete kdf parameters"),
        }
    }
}

/// Build the stored record for `password` with a fresh random salt.
pub fn new_verifier(password: &str) -> Result<String, ScramError> {
    let salt = random_bytes(SALT_LEN);
    let prover = Prover::new(password, &salt, KdfParams::DEFAULT)?;
    Ok(Verifier {
        params: KdfParams::DEFAULT,
        salt,
        stored_key: prover.stored_key,
        server_key: prover.server_key,
    }
    .encode())
}

/// Deterministic salt for a username that does not exist, so the server can
/// answer step 1 with something indistinguishable from a real challenge
/// without letting the caller tell the two apart. `secret` must be
/// unpredictable, or an attacker recomputes it and counts the accounts.
pub fn fake_salt(secret: &[u8], username: &str) -> Vec<u8> {
    let mut msg = b"tinydb fake salt v1".to_vec();
    put_field(&mut msg, username.as_bytes());
    hmac(secret, &msg)[..SALT_LEN].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters so the tests are not 64 MiB each.
    fn fast() -> KdfParams {
        KdfParams {
            m_kib: 32,
            t: 1,
            p: 1,
        }
    }

    /// Stands in for a TLS exporter: in-memory tests have no session to bind.
    const BINDING: &[u8] = b"a-tls-channel-binding-value-32";

    fn verifier_for(password: &str) -> Verifier {
        let salt = random_bytes(SALT_LEN);
        let prover = Prover::new(password, &salt, fast()).unwrap();
        Verifier {
            params: fast(),
            salt,
            stored_key: prover.stored_key,
            server_key: prover.server_key,
        }
    }

    #[test]
    fn a_correct_proof_verifies_and_yields_the_server_signature() {
        let v = verifier_for("a-long-secret");
        let client = random_nonce();
        let server = random_nonce();
        let t = transcript("alice", &client, &server, BINDING);
        let prover = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let proof = prover.prove(&t);
        let sig = v
            .verify(&proof.client_proof, &t)
            .expect("the server accepts the proof");
        assert_eq!(sig, proof.server_signature);
    }

    #[test]
    fn a_wrong_password_cannot_prove() {
        let v = verifier_for("a-long-secret");
        let t = transcript("alice", &[1; 32], &[2; 32], BINDING);
        let prover = Prover::new("wrong-password", &v.salt, v.params).unwrap();
        assert!(v.verify(&prover.prove(&t).client_proof, &t).is_none());
    }

    #[test]
    fn a_proof_is_bound_to_the_nonces_and_the_username() {
        let v = verifier_for("a-long-secret");
        let prover = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let t = transcript("alice", &[1; 32], &[2; 32], BINDING);
        let proof = prover.prove(&t).client_proof;
        assert!(v.verify(&proof, &t).is_some());
        // Replayed against a fresh server nonce, or claimed as another user.
        assert!(
            v.verify(&proof, &transcript("alice", &[1; 32], &[3; 32], BINDING))
                .is_none()
        );
        assert!(
            v.verify(&proof, &transcript("bob", &[1; 32], &[2; 32], BINDING))
                .is_none()
        );
    }

    #[test]
    fn a_proof_is_bound_to_the_tls_channel() {
        let v = verifier_for("a-long-secret");
        let prover = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let t = transcript("alice", &[1; 32], &[2; 32], BINDING);
        let proof = prover.prove(&t).client_proof;
        assert!(v.verify(&proof, &t).is_some());
        // Relayed onto another TLS session, or stripped of the binding by a
        // peer that hopes the two sides disagree about it.
        assert!(
            v.verify(
                &proof,
                &transcript("alice", &[1; 32], &[2; 32], b"another-session")
            )
            .is_none()
        );
        assert!(
            v.verify(&proof, &transcript("alice", &[1; 32], &[2; 32], &[]))
                .is_none()
        );
    }

    #[test]
    fn the_nonce_split_cannot_be_moved_between_exchanges() {
        // Field boundaries are explicit: moving a byte from the client nonce to
        // the server nonce must not produce the same transcript.
        let split = transcript("alice", &[1, 2], &[3, 4], BINDING);
        let moved = transcript("alice", &[1], &[2, 3, 4], BINDING);
        assert_ne!(split, moved);
        // And the same for a peak inside a field: no amount of re-splitting can
        // collide with a different (username, binding) pair.
        assert_ne!(
            transcript("alice", b"", b"x", BINDING),
            transcript("alice", b"x", b"", BINDING)
        );
    }

    #[test]
    fn a_cost_the_allocator_cannot_survive_is_refused_before_deriving() {
        let huge = KdfParams {
            m_kib: u32::MAX,
            t: 1,
            p: 1,
        };
        assert!(!huge.is_reasonable());
        assert!(Prover::new("a-long-secret", &[7u8; SALT_LEN], huge).is_err());
        // The same gate guards the verify path a crafted verifier string reaches.
        let crafted = Verifier {
            params: huge,
            salt: vec![7u8; SALT_LEN],
            stored_key: [0u8; KEY_LEN],
            server_key: [0u8; KEY_LEN],
        };
        assert!(!crafted.matches("a-long-secret"));
    }

    #[test]
    fn a_proof_of_the_wrong_length_is_refused() {
        let v = verifier_for("a-long-secret");
        let t = transcript("alice", &[1; 32], &[2; 32], BINDING);
        assert!(v.verify(&[0u8; 31], &t).is_none());
        assert!(v.verify(&[], &t).is_none());
    }

    #[test]
    fn verifiers_roundtrip_through_their_text_form() {
        let v = verifier_for("a-long-secret");
        let text = v.encode();
        assert!(text.starts_with(SCHEME), "{text}");
        assert_eq!(Verifier::parse(&text).unwrap(), v);
    }

    #[test]
    fn garbage_is_not_a_verifier() {
        for bad in [
            "",
            "not a verifier",
            "argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA", // a PHC hash is not one of ours
            "scram-argon2-v1$m=65536,t=3,p=1$c2FsdA$c2FsdA",
            "scram-argon2-v1$m=x,t=3,p=1$c2FsdA$aGFzaA$aGFzaA",
            "scram-argon2-v1$m=65536,t=3,p=1$c2FsdA$c2FsdA$aGFzaA$extra",
            "other-v1$m=65536,t=3,p=1$c2FsdA$aGFzaA$aGFzaA",
        ] {
            assert!(Verifier::parse(bad).is_err(), "{bad:?} must not parse");
        }
    }

    #[test]
    fn weak_parameters_are_outside_the_bounds() {
        assert!(KdfParams::DEFAULT.is_within_bounds());
        // A client only refuses what it cannot derive.
        assert!(
            KdfParams {
                m_kib: 32,
                t: 1,
                p: 1
            }
            .is_reasonable()
        );
        assert!(
            !KdfParams {
                m_kib: 2_000_000,
                t: 3,
                p: 1
            }
            .is_reasonable()
        );
        assert!(
            !KdfParams {
                m_kib: 65536,
                t: 3,
                p: 1 << 20
            }
            .is_reasonable()
        );
        assert!(
            !KdfParams {
                m_kib: 8,
                t: 3,
                p: 1
            }
            .is_within_bounds()
        );
        assert!(
            !KdfParams {
                m_kib: 65536,
                t: 1,
                p: 1
            }
            .is_within_bounds()
        );
        assert!(
            !KdfParams {
                m_kib: 65536,
                t: 3,
                p: 0
            }
            .is_within_bounds()
        );
        assert!(
            !KdfParams {
                m_kib: 1 << 21,
                t: 3,
                p: 1
            }
            .is_within_bounds()
        );
    }

    #[test]
    fn matches_checks_a_password_against_a_stored_record() {
        let v = verifier_for("a-long-secret");
        assert!(v.matches("a-long-secret"));
        assert!(!v.matches("wrong"));
    }

    #[test]
    fn new_verifier_uses_the_default_params_and_a_fresh_salt() {
        let a = Verifier::parse(&new_verifier("a-long-secret").unwrap()).unwrap();
        let b = Verifier::parse(&new_verifier("a-long-secret").unwrap()).unwrap();
        assert_eq!(a.params, KdfParams::DEFAULT);
        assert_ne!(a.salt, b.salt, "the salt is random per verifier");
        assert_ne!(a.stored_key, b.stored_key);
        assert!(a.matches("a-long-secret"));
        assert!(KdfParams::DEFAULT.is_within_bounds());
    }

    #[test]
    fn fake_salts_are_stable_per_name_and_secret() {
        let secret = b"server secret";
        assert_eq!(fake_salt(secret, "ghost"), fake_salt(secret, "ghost"));
        assert_ne!(fake_salt(secret, "ghost"), fake_salt(secret, "other"));
        assert_ne!(
            fake_salt(secret, "ghost"),
            fake_salt(b"other secret", "ghost")
        );
        assert_eq!(fake_salt(secret, "ghost").len(), SALT_LEN);
    }

    #[test]
    fn ct_eq_compares_without_early_exit() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }
}
