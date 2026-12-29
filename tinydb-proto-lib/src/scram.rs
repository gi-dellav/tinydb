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
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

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
    /// takes one from the client): below this a leaked record is cheap to
    /// crack. [`Verifier::parse`] enforces it, so no record under the floor can
    /// be read back at all.
    pub const MIN: Self = Self {
        m_kib: 19 * 1024,
        t: 2,
        p: 1,
    };

    /// Ceiling for one derivation. It bounds both sides: a client will not
    /// follow a challenge above it (a hostile or broken peer — a stolen
    /// `key.pem`, an `--insecure` client — must not turn one login into a
    /// gigabyte of work), and a server accepts no verifier above it (nobody's
    /// login should become unmeterable work).
    pub const MAX: Self = Self {
        m_kib: 256 * 1024,
        t: 8,
        p: 4,
    };

    /// What a *client* may be asked to derive: argon2's own structural minimum
    /// (a floor is the server's business — it already holds the record) and not
    /// a byte above [`KdfParams::MAX`].
    pub fn is_affordable(&self) -> bool {
        // Argon2id wants at least 8 KiB per lane; a cost under that is not a
        // cost, and `Params::new` would refuse it with a library error string.
        self.m_kib >= 8
            && self.t >= 1
            && self.p >= 1
            && self.m_kib >= 8 * self.p
            && self.m_kib <= Self::MAX.m_kib
            && self.t <= Self::MAX.t
            && self.p <= Self::MAX.p
    }

    /// Bounds a *server* applies to a verifier a client sends (`passwd`,
    /// `user_add`) — reach the floor and stay under the ceiling — and that
    /// [`Verifier::parse`] applies to every record it reads.
    pub fn is_within_bounds(&self) -> bool {
        self.is_affordable()
            && self.m_kib >= Self::MIN.m_kib
            && self.t >= Self::MIN.t
            && self.p >= Self::MIN.p
    }
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// Decode base64url that must be **exactly** `len` bytes.
///
/// The encoded length is checked before anything is allocated: a field of
/// several megabytes must not be decoded only to be thrown away, and an empty
/// string is no valid encoding of a salt or a proof.
pub fn unb64_len(s: &str, len: usize) -> Option<Vec<u8>> {
    // `len` bytes take `ceil(len*4/3)` unpadded base64url characters, exactly.
    if s.len() != (len * 4).div_ceil(3) {
        return None;
    }
    let out = URL_SAFE_NO_PAD.decode(s).ok()?;
    (out.len() == len).then_some(out)
}

/// `len` random bytes straight from the OS. Not a thread-local generator: a
/// forked process replays its parent's stream, and a repeated `server_nonce`
/// is exactly what the transcript's anti-replay property cannot survive. A
/// failure here is not a degraded nonce but a broken machine, so it panics.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    getrandom::fill(&mut out).expect("the OS random source is available");
    out
}

/// A fresh client or server nonce.
pub fn random_nonce() -> Vec<u8> {
    random_bytes(NONCE_LEN)
}

/// Constant-time equality: never let a byte-by-byte early exit leak how much
/// of a proof or a server signature matched. `subtle` keeps the compiler from
/// turning the loop into a vectorized early-exit compare.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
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
) -> Result<Zeroizing<[u8; KEY_LEN]>, ScramError> {
    if salt.len() < SALT_LEN {
        return err("salt is too short");
    }
    // Enforced here rather than left to each caller: `Params::new` only rejects
    // a cost argon2 cannot run, and its own ceiling is `u32::MAX` KiB, so a
    // cost from a hostile challenge or a crafted verifier string would reach
    // the allocator. Both sides of the protocol go through this function.
    if !params.is_affordable() {
        return err("argon2id cost outside the accepted range");
    }
    let params = Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|_| ScramError("bad argon2 params".into()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // The Argon2 output is password-equivalent: it never outlives this
    // function, and `Zeroizing` wipes it on both the success and error paths.
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out[..])
        .map_err(|_| ScramError("argon2 failed".into()))?;
    Ok(out)
}

/// What a proof is made *for*. Mixed into the transcript so the two exchanges
/// that prove the same account are not interchangeable: a `client_proof` made
/// for a login would otherwise also be a valid answer to a `passwd` challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Login,
    Passwd,
}

impl Purpose {
    fn tag(&self) -> &'static [u8] {
        match self {
            Purpose::Login => b"login",
            Purpose::Passwd => b"passwd",
        }
    }
}

/// The bytes both sides must agree on for a proof to be bound to this
/// exchange: scheme tag, purpose, then the length-prefixed username, the two
/// nonces and the channel binding.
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
    purpose: Purpose,
    username: &str,
    client_nonce: &[u8],
    server_nonce: &[u8],
    channel_binding: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        24 + 5 * 4
            + username.len()
            + client_nonce.len()
            + server_nonce.len()
            + channel_binding.len(),
    );
    out.extend_from_slice(SCHEME.as_bytes());
    out.push(0);
    put_field(&mut out, purpose.tag());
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
///
/// `client_key` together with `stored_key` is enough to forge a proof for any
/// transcript, so every field is wiped on drop.
pub struct Prover {
    client_key: [u8; KEY_LEN],
    stored_key: [u8; KEY_LEN],
    server_key: [u8; KEY_LEN],
}

impl Drop for Prover {
    fn drop(&mut self) {
        self.client_key.zeroize();
        self.stored_key.zeroize();
        self.server_key.zeroize();
    }
}

/// What the client sends, and what it expects back.
///
/// Deliberately no `PartialEq`: comparing two proofs byte by byte would be a
/// timing side channel, so comparing them at all has to mean [`ct_eq`].
#[derive(Clone)]
pub struct Proof {
    pub client_proof: [u8; KEY_LEN],
    pub server_signature: [u8; KEY_LEN],
}

impl fmt::Debug for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proof")
            .field("client_proof", &"<redacted>")
            .field("server_signature", &"<redacted>")
            .finish()
    }
}

impl Prover {
    pub fn new(password: &str, salt: &[u8], params: KdfParams) -> Result<Self, ScramError> {
        let salted = salted_password(password, salt, params)?;
        let client_key = hmac(&salted[..], b"tinydb client key");
        Ok(Self {
            stored_key: Sha256::digest(client_key).into(),
            server_key: hmac(&salted[..], b"tinydb server key"),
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

    pub fn stored_key(&self) -> &[u8; KEY_LEN] {
        &self.stored_key
    }

    pub fn server_key(&self) -> &[u8; KEY_LEN] {
        &self.server_key
    }
}

/// The server's stored record for one account.
///
/// Like [`Proof`], no `PartialEq`: a `stored_key`/`server_key` comparison has
/// to be a constant-time one, which is what [`ct_eq`] is for. `Debug` redacts
/// the keys — a record that reaches a log must not leak what it holds.
pub struct Verifier {
    pub params: KdfParams,
    pub salt: Vec<u8>,
    pub stored_key: [u8; KEY_LEN],
    pub server_key: [u8; KEY_LEN],
}

impl Drop for Verifier {
    fn drop(&mut self) {
        self.stored_key.zeroize();
        self.server_key.zeroize();
    }
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("params", &self.params)
            .field("salt", &self.salt.len())
            .field("stored_key", &"<redacted>")
            .field("server_key", &"<redacted>")
            .finish()
    }
}

impl Verifier {
    /// Check a client proof against `transcript`; on success return the
    /// signature the client needs to authenticate *us*.
    pub fn verify(&self, client_proof: &[u8], transcript: &[u8]) -> Option<[u8; KEY_LEN]> {
        if client_proof.len() != KEY_LEN {
            return None;
        }
        let mask = hmac(&self.stored_key, transcript);
        // `ClientKey = ClientProof XOR HMAC(StoredKey, transcript)`. Wiped on
        // the way out: it is the secret that would let its holder prove.
        let mut client_key = Zeroizing::new([0u8; KEY_LEN]);
        for (i, (p, m)) in client_proof.iter().zip(mask).enumerate() {
            client_key[i] = p ^ m;
        }
        let stored: [u8; KEY_LEN] = Sha256::digest(&client_key[..]).into();
        ct_eq(&stored, &self.stored_key).then(|| hmac(&self.server_key, transcript))
    }

    /// Direct password check, for the offline paths (bootstrap, `users add`,
    /// `--reset-password`, tests) that already hold the plaintext.
    pub fn matches(&self, password: &str) -> bool {
        Prover::new(password, &self.salt, self.params)
            .is_ok_and(|p| ct_eq(&p.stored_key()[..], &self.stored_key[..]))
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

    /// Parse the record. Every error is a fixed message: the text being parsed
    /// is attacker-controlled (a `new_verifier` a client sent), and echoing it
    /// back would put kilobytes of chosen bytes into the server's reply.
    pub fn parse(stored: &str) -> Result<Self, ScramError> {
        // A record this server wrote is ~142 bytes. Cap before splitting so an
        // 8 MiB field cannot be walked, and nothing here scales with the input.
        if stored.len() > MAX_VERIFIER_LEN {
            return err("not a tinydb verifier");
        }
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
            return err("unsupported scheme");
        }
        let params = KdfParams::parse(tag)?;
        // Exactly `SALT_LEN` / `KEY_LEN` bytes, and the encoded length is
        // checked before anything is decoded.
        let salt = unb64_len(salt, SALT_LEN).ok_or_else(|| ScramError("bad salt".into()))?;
        let stored_key: [u8; KEY_LEN] = unb64_len(stored_key, KEY_LEN)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| ScramError("bad stored key".into()))?;
        let server_key: [u8; KEY_LEN] = unb64_len(server_key, KEY_LEN)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| ScramError("bad server key".into()))?;
        // A record below the floor is cheap to grind, one above the ceiling
        // makes every later login unmeterable work: neither is a record this
        // server would have written, so neither is readable as an account.
        if !params.is_within_bounds() {
            return err("argon2id cost outside the accepted range");
        }
        Ok(Self {
            params,
            salt,
            stored_key,
            server_key,
        })
    }
}

/// Longest verifier record accepted: a written one is ~142 bytes, so this is
/// generous for any future parameter set and still bounds the parse.
pub const MAX_VERIFIER_LEN: usize = 256;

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
                _ => return err("unknown kdf parameter"),
            }
        }
        let params = match (m_kib, t, p) {
            (Some(m_kib), Some(t), Some(p)) => Self { m_kib, t, p },
            _ => return err("incomplete kdf parameters"),
        };
        // One record, one spelling. `tag()` only ever writes `m=..,t=..,p=..`,
        // so a repeated key, a reordered one, a `+65536` or an `065536` — all
        // of which `str::parse` would otherwise swallow — denote a second
        // spelling of one record. Refused, so a verifier has exactly one text.
        if params.tag() != tag {
            return err("non-canonical kdf parameters");
        }
        Ok(params)
    }
}

/// Build the stored record for `password` with a fresh random salt.
pub fn new_verifier(password: &str) -> Result<String, ScramError> {
    let salt = random_bytes(SALT_LEN);
    let prover = Prover::new(password, &salt, KdfParams::DEFAULT)?;
    Ok(Verifier {
        params: KdfParams::DEFAULT,
        salt,
        stored_key: *prover.stored_key(),
        server_key: *prover.server_key(),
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

    /// Cheap parameters so the tests are not 64 MiB each. Below
    /// [`KdfParams::MIN`], which only [`Verifier::parse`] cares about: the
    /// records here are built by hand, not read back from text.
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
            stored_key: *prover.stored_key(),
            server_key: *prover.server_key(),
        }
    }

    /// A record as text, without deriving one: what [`Verifier::parse`] sees.
    fn record(tag: &str, salt: &[u8]) -> String {
        format!(
            "{SCHEME}${tag}${}${}${}",
            b64(salt),
            b64(&[1u8; KEY_LEN]),
            b64(&[2u8; KEY_LEN])
        )
    }

    #[test]
    fn a_correct_proof_verifies_and_yields_the_server_signature() {
        let v = verifier_for("a-long-secret");
        let client = random_nonce();
        let server = random_nonce();
        let t = transcript(Purpose::Login, "alice", &client, &server, BINDING);
        let prover = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let proof = prover.prove(&t);
        let sig = v
            .verify(&proof.client_proof, &t)
            .expect("the server accepts the proof");
        assert_eq!(&sig, &proof.server_signature);
    }

    #[test]
    fn a_wrong_password_cannot_prove() {
        let v = verifier_for("a-long-secret");
        let t = transcript(Purpose::Login, "alice", &[1; 32], &[2; 32], BINDING);
        let prover = Prover::new("wrong-password", &v.salt, v.params).unwrap();
        assert!(v.verify(&prover.prove(&t).client_proof, &t).is_none());
    }

    #[test]
    fn a_proof_is_bound_to_the_nonces_and_the_username() {
        let v = verifier_for("a-long-secret");
        let prover = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let t = transcript(Purpose::Login, "alice", &[1; 32], &[2; 32], BINDING);
        let proof = prover.prove(&t).client_proof;
        assert!(v.verify(&proof, &t).is_some());
        // Replayed against a fresh server nonce, or claimed as another user.
        assert!(
            v.verify(
                &proof,
                &transcript(Purpose::Login, "alice", &[1; 32], &[3; 32], BINDING)
            )
            .is_none()
        );
        assert!(
            v.verify(
                &proof,
                &transcript(Purpose::Login, "bob", &[1; 32], &[2; 32], BINDING)
            )
            .is_none()
        );
    }

    #[test]
    fn a_proof_cannot_be_moved_between_a_login_and_a_password_change() {
        // Both exchanges prove the caller, with the same nonces and the same
        // binding: only the purpose tells them apart.
        let v = verifier_for("a-long-secret");
        let prover = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let login = transcript(Purpose::Login, "alice", &[1; 32], &[2; 32], BINDING);
        let passwd = transcript(Purpose::Passwd, "alice", &[1; 32], &[2; 32], BINDING);
        assert_ne!(login, passwd);
        let proof = prover.prove(&login).client_proof;
        assert!(v.verify(&proof, &login).is_some());
        assert!(v.verify(&proof, &passwd).is_none());
    }

    #[test]
    fn a_proof_is_bound_to_the_tls_channel() {
        let v = verifier_for("a-long-secret");
        let prover = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let t = transcript(Purpose::Login, "alice", &[1; 32], &[2; 32], BINDING);
        let proof = prover.prove(&t).client_proof;
        assert!(v.verify(&proof, &t).is_some());
        // Relayed onto another TLS session, or stripped of the binding by a
        // peer that hopes the two sides disagree about it.
        assert!(
            v.verify(
                &proof,
                &transcript(
                    Purpose::Login,
                    "alice",
                    &[1; 32],
                    &[2; 32],
                    b"another-session"
                )
            )
            .is_none()
        );
        assert!(
            v.verify(
                &proof,
                &transcript(Purpose::Login, "alice", &[1; 32], &[2; 32], &[])
            )
            .is_none()
        );
    }

    #[test]
    fn the_nonce_split_cannot_be_moved_between_exchanges() {
        // Field boundaries are explicit: moving a byte from the client nonce to
        // the server nonce must not produce the same transcript.
        let split = transcript(Purpose::Login, "alice", &[1, 2], &[3, 4], BINDING);
        let moved = transcript(Purpose::Login, "alice", &[1], &[2, 3, 4], BINDING);
        assert_ne!(split, moved);
        // And the same for a peak inside a field: no amount of re-splitting can
        // collide with a different (username, binding) pair.
        assert_ne!(
            transcript(Purpose::Login, "alice", b"", b"x", BINDING),
            transcript(Purpose::Login, "alice", b"x", b"", BINDING)
        );
    }

    #[test]
    fn a_cost_the_allocator_cannot_survive_is_refused_before_deriving() {
        let huge = KdfParams {
            m_kib: u32::MAX,
            t: 1,
            p: 1,
        };
        assert!(!huge.is_affordable());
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
        let t = transcript(Purpose::Login, "alice", &[1; 32], &[2; 32], BINDING);
        assert!(v.verify(&[0u8; 31], &t).is_none());
        assert!(v.verify(&[], &t).is_none());
    }

    #[test]
    fn verifiers_roundtrip_through_their_text_form() {
        // At the floor, since a written record never goes below it.
        let salt = random_bytes(SALT_LEN);
        let prover = Prover::new("a-long-secret", &salt, KdfParams::MIN).unwrap();
        let v = Verifier {
            params: KdfParams::MIN,
            salt,
            stored_key: *prover.stored_key(),
            server_key: *prover.server_key(),
        };
        let text = v.encode();
        assert!(text.starts_with(SCHEME), "{text}");
        let back = Verifier::parse(&text).unwrap();
        assert_eq!(back.params, v.params);
        assert_eq!(back.salt, v.salt);
        assert!(ct_eq(&back.stored_key, &v.stored_key));
        assert!(ct_eq(&back.server_key, &v.server_key));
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
    fn a_record_outside_the_bounds_is_not_a_verifier() {
        assert!(Verifier::parse(&record(&KdfParams::DEFAULT.tag(), &[7u8; SALT_LEN])).is_ok());
        for tag in [
            "m=8192,t=1,p=1",   // below the floor: cheap to grind
            "m=65536,t=1,p=1",  // below the floor in passes
            "m=524288,t=3,p=1", // above the ceiling: unmeterable
            "m=65536,t=3,p=16", // above the ceiling in lanes
            "m=8,t=1,p=16",     // argon2 cannot even run it
        ] {
            let bad = record(tag, &[7u8; SALT_LEN]);
            assert_eq!(
                Verifier::parse(&bad).unwrap_err().to_string(),
                "argon2id cost outside the accepted range",
                "{tag}"
            );
        }
    }

    #[test]
    fn a_record_that_is_not_the_standard_shape_is_refused() {
        let tag = KdfParams::DEFAULT.tag();
        // A 64-bit salt: not one this server ever writes, so not a record.
        let short = record(&tag, &[7u8; 8]);
        assert_eq!(Verifier::parse(&short).unwrap_err().to_string(), "bad salt");
        // Nothing here scales with the input: a huge field is refused by length.
        let huge = record(&tag, &[7u8; 4096]);
        assert!(huge.len() > MAX_VERIFIER_LEN);
        assert_eq!(
            Verifier::parse(&huge).unwrap_err().to_string(),
            "not a tinydb verifier"
        );
        // Neither is an empty field.
        let empty = format!(
            "{SCHEME}${tag}$${}${}",
            b64(&[1u8; KEY_LEN]),
            b64(&[2u8; KEY_LEN])
        );
        assert_eq!(Verifier::parse(&empty).unwrap_err().to_string(), "bad salt");
    }

    #[test]
    fn a_verifier_error_never_echoes_the_text_it_was_given() {
        let salt = b64(&[7u8; SALT_LEN]);
        let key = b64(&[1u8; KEY_LEN]);
        // A scheme field carrying a newline and an ANSI escape: the answer is
        // the same fixed sentence, and nothing of it comes back.
        let bad_scheme = format!("not-ours\n\u{1b}[31m$m=65536,t=3,p=1${salt}${key}${key}");
        assert_eq!(
            Verifier::parse(&bad_scheme).unwrap_err().to_string(),
            "unsupported scheme"
        );
        let extra_field = format!("{SCHEME}$m=65536,t=3,p=1,z=9${salt}${key}${key}");
        assert_eq!(
            Verifier::parse(&extra_field).unwrap_err().to_string(),
            "unknown kdf parameter"
        );
    }

    #[test]
    fn a_kdf_tag_has_exactly_one_spelling() {
        let salt = b64(&[7u8; SALT_LEN]);
        let key = b64(&[1u8; KEY_LEN]);
        assert!(Verifier::parse(&format!("{SCHEME}$m=65536,t=3,p=1${salt}${key}${key}")).is_ok());
        for tag in [
            "m=+65536,t=3,p=1",
            "m=065536,t=3,p=1",
            "t=3,m=65536,p=1",
            "m=65536,m=65536,t=3,p=1",
            "m=65536,t=3,p=1,p=1",
        ] {
            let other = format!("{SCHEME}${tag}${salt}${key}${key}");
            assert!(
                Verifier::parse(&other).is_err(),
                "{tag} is a second spelling of one record"
            );
        }
    }

    #[test]
    fn unb64_len_takes_exactly_the_length_it_is_asked_for() {
        let raw = [9u8; 32];
        let text = b64(&raw);
        assert_eq!(unb64_len(&text, 32).unwrap(), raw.to_vec());
        assert!(unb64_len(&text, 33).is_none());
        assert!(unb64_len(&text, 31).is_none());
        assert!(unb64_len("", 32).is_none());
        // Padded, or a non-canonical trailing bit: not a length this accepts.
        assert!(unb64_len(&format!("{text}="), 32).is_none());
    }

    #[test]
    fn weak_or_expensive_parameters_are_outside_the_bounds() {
        assert!(KdfParams::DEFAULT.is_within_bounds());
        assert!(KdfParams::DEFAULT.is_affordable());
        // A client only refuses what it cannot derive, so the floor is the
        // server's rule — applied to a record the server did not derive itself.
        assert!(fast().is_affordable());
        assert!(!fast().is_within_bounds());
        // Above the ceiling neither side follows: 512 MiB for one derivation.
        let greedy = KdfParams {
            m_kib: 512 * 1024,
            t: 3,
            p: 1,
        };
        assert!(!greedy.is_affordable());
        assert!(!greedy.is_within_bounds());
        assert!(
            !KdfParams {
                m_kib: 65536,
                t: 3,
                p: 1 << 20
            }
            .is_affordable()
        );
        assert!(
            !KdfParams {
                m_kib: 65536,
                t: 3,
                p: 0
            }
            .is_affordable()
        );
        assert!(
            !KdfParams {
                m_kib: 65536,
                t: 0,
                p: 1
            }
            .is_affordable()
        );
        assert!(
            !KdfParams {
                m_kib: 8,
                t: 1,
                p: 16
            }
            .is_affordable(),
            "argon2 needs 8 KiB per lane"
        );
        assert!(
            !KdfParams {
                m_kib: 8192,
                t: 1,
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

    #[test]
    fn a_record_never_prints_its_keys() {
        let v = verifier_for("a-long-secret");
        let shown = format!("{v:?}");
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(!shown.contains(&b64(&v.stored_key)), "{shown}");
        let p = Prover::new("a-long-secret", &v.salt, v.params).unwrap();
        let t = transcript(Purpose::Login, "alice", &[1; 32], &[2; 32], BINDING);
        let shown = format!("{:?}", p.prove(&t));
        assert!(shown.contains("<redacted>"), "{shown}");
    }
}
