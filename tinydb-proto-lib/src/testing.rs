//! A stand-in server-side account for the scripted servers in the client, CLI
//! and MCP tests.
//!
//! A login is two requests, so a fake server that answers every op from a
//! canned list has to answer step 1 itself. This keeps that answer in one
//! place, at KDF parameters far below the production floor: no real login
//! would accept them, and a test must not pay 64 MiB per login.
//!
//! One name per login, but the password is whatever the test typed: a fake
//! accepts every password it was built for and signs back with the matching
//! key, which is what a client that authenticated the server demands.

use crate::scram::{self, KdfParams, Prover, Purpose, Verifier};
use crate::{AuthChallenge, OP_LOGIN, OP_PASSWD, Request, Response};

/// Cheap parameters, below `KdfParams::MIN`: test speed only.
fn test_params() -> KdfParams {
    KdfParams {
        m_kib: 32,
        t: 1,
        p: 1,
    }
}

fn verifier_for(password: &str) -> Verifier {
    let salt = vec![7u8; scram::SALT_LEN];
    let prover = Prover::new(password, &salt, test_params()).expect("test params are valid");
    Verifier {
        params: test_params(),
        salt,
        stored_key: *prover.stored_key(),
        server_key: *prover.server_key(),
    }
}

/// The accounts a scripted server will authenticate.
pub struct FakeAccount {
    verifiers: Vec<Verifier>,
    /// Filled into a login reply that names no role, when set.
    role: Option<String>,
    /// The account the last login named: what a password change proves.
    user: String,
    client_nonce: Vec<u8>,
    server_nonce: Vec<u8>,
}

impl FakeAccount {
    /// Accepts `password` for any name it is asked about. The reply carries
    /// whatever the script put in it: no role unless [`FakeAccount::with_role`].
    pub fn new(password: &str) -> Self {
        Self::with_passwords(&[password])
    }

    /// Accepts any of `passwords`, each with its own stored record, so the
    /// signature matches whichever one the client proved.
    pub fn with_passwords(passwords: &[&str]) -> Self {
        Self {
            verifiers: passwords.iter().map(|p| verifier_for(p)).collect(),
            role: None,
            user: String::new(),
            client_nonce: Vec::new(),
            server_nonce: Vec::new(),
        }
    }

    /// Answer a login with this role when the scripted reply names none.
    pub fn with_role(mut self, role: &str) -> Self {
        self.role = Some(role.to_string());
        self
    }

    /// Answer `req` when it is a login or password change, or `None` when the
    /// scripted server should answer it from its own list (or when the proof is
    /// wrong, which a real server would refuse).
    ///
    /// `reply` is the canned response for the final step: this fills in the
    /// `server_proof` the client insists on (and a `role`, if the script did
    /// not set one) so the fake passes for a real server.
    pub fn answer(&mut self, req: &Request, mut reply: Response) -> Option<Response> {
        if req.op != OP_LOGIN && req.op != OP_PASSWD {
            return None;
        }
        // Step 2: the proof. Only a peer holding the verifier can sign back.
        if let Some(proof) = req.client_proof.as_deref() {
            let proof = scram::unb64(proof)?;
            // No TLS session exists on an in-memory stream, so there is no
            // exporter to bind: a client built with `Client::new` agrees.
            let purpose = if req.op == OP_LOGIN {
                Purpose::Login
            } else {
                Purpose::Passwd
            };
            let transcript = scram::transcript(
                purpose,
                &self.user,
                &self.client_nonce,
                &self.server_nonce,
                &[],
            );
            let signature = self
                .verifiers
                .iter()
                .find_map(|v| v.verify(&proof, &transcript))?;
            reply.id = req.id;
            reply.server_proof = Some(scram::b64(&signature));
            if req.op == OP_LOGIN
                && reply.role.is_none()
                && let Some(role) = &self.role
            {
                reply.role = Some(role.clone());
            }
            return Some(reply);
        }
        // Step 1: the challenge, from the stored record.
        if req.op == OP_LOGIN {
            self.user = req.username.clone()?;
        }
        self.client_nonce = scram::unb64(req.client_nonce.as_deref()?)?;
        self.server_nonce = scram::random_nonce();
        let verifier = self.verifiers.first()?;
        let mut ok = Response::ok(req.id);
        ok.auth = Some(AuthChallenge {
            scheme: scram::SCHEME.to_string(),
            salt: scram::b64(&verifier.salt),
            m_kib: verifier.params.m_kib,
            t: verifier.params.t,
            p: verifier.params.p,
            server_nonce: scram::b64(&self.server_nonce),
        });
        Some(ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge_req(op: &str, name: &str) -> Request {
        let mut r = Request::new(op);
        r.username = Some(name.to_string());
        r.client_nonce = Some(scram::b64(&scram::random_nonce()));
        r.id = 1;
        r
    }

    fn proof_for(
        auth: &AuthChallenge,
        password: &str,
        client_nonce: &[u8],
        user: &str,
    ) -> scram::Proof {
        let prover = Prover::new(
            password,
            &scram::unb64(&auth.salt).unwrap(),
            KdfParams {
                m_kib: auth.m_kib,
                t: auth.t,
                p: auth.p,
            },
        )
        .unwrap();
        prover.prove(&scram::transcript(
            Purpose::Login,
            user,
            client_nonce,
            &scram::unb64(&auth.server_nonce).unwrap(),
            &[],
        ))
    }

    #[test]
    fn the_fake_account_completes_a_login_and_signs_back() {
        let mut account = FakeAccount::new("a-long-secret").with_role("Admin");
        let req = challenge_req(OP_LOGIN, "alice");
        let auth = account.answer(&req, Response::ok(0)).unwrap().auth.unwrap();

        let client_nonce = scram::unb64(req.client_nonce.as_deref().unwrap()).unwrap();
        let proof = proof_for(&auth, "a-long-secret", &client_nonce, "alice");

        let mut step2 = Request::new(OP_LOGIN);
        step2.id = 2;
        step2.username = Some("alice".to_string());
        step2.client_proof = Some(scram::b64(&proof.client_proof));
        step2.server_nonce = Some(auth.server_nonce.clone());
        let done = account.answer(&step2, Response::ok(0)).unwrap();
        assert!(done.ok);
        assert_eq!(done.role.as_deref(), Some("Admin"));
        assert_eq!(
            done.server_proof.as_deref(),
            Some(scram::b64(&proof.server_signature).as_str()),
            "the signature is the one the client derives"
        );
    }

    #[test]
    fn any_configured_password_signs_with_its_own_key() {
        let mut account = FakeAccount::with_passwords(&["first", "second"]);
        let req = challenge_req(OP_LOGIN, "alice");
        let auth = account.answer(&req, Response::ok(0)).unwrap().auth.unwrap();
        let client_nonce = scram::unb64(req.client_nonce.as_deref().unwrap()).unwrap();
        let proof = proof_for(&auth, "second", &client_nonce, "alice");
        let mut step2 = Request::new(OP_LOGIN);
        step2.username = Some("alice".to_string());
        step2.client_proof = Some(scram::b64(&proof.client_proof));
        step2.server_nonce = Some(auth.server_nonce.clone());
        let done = account.answer(&step2, Response::ok(0)).unwrap();
        assert_eq!(
            done.server_proof.as_deref(),
            Some(scram::b64(&proof.server_signature).as_str())
        );
    }

    #[test]
    fn anything_that_is_not_an_auth_step_is_left_to_the_script() {
        let mut account = FakeAccount::new("a-long-secret");
        assert!(
            account
                .answer(&Request::new("read"), Response::ok(1))
                .is_none()
        );
    }

    #[test]
    fn a_wrong_proof_gets_no_answer() {
        let mut account = FakeAccount::new("a-long-secret").with_role("Admin");
        let req = challenge_req(OP_LOGIN, "alice");
        account.answer(&req, Response::ok(0)).unwrap();
        let mut step2 = Request::new(OP_LOGIN);
        step2.username = Some("alice".to_string());
        step2.client_proof = Some(scram::b64(&[0u8; 32]));
        step2.server_nonce = Some(scram::b64(&account.server_nonce));
        assert!(account.answer(&step2, Response::ok(0)).is_none());
    }
}
