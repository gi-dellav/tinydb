# tinydb authentication protocol (v1)

How a client proves it knows a password without sending it, how the server
proves it is the real one, and what is stored for each account. The framing and
the non-auth ops are in [WIRE.md](WIRE.md).

Scheme tag: **`scram-argon2-v1`**. It appears in every challenge and at the head
of every stored verifier.

Both halves run the same code, `tinydb-proto-lib/src/scram.rs`: one
implementation of the derivation and the proof, so client and server cannot
drift apart.

## What is stored

An account is a row in the `#users` database: `username`, `password_hash`,
`role` (`Standard` | `Admin`). `password_hash` is a **verifier** — a text
record, nothing password-equivalent and nothing that lets the server
impersonate the account without guessing:

```
scram-argon2-v1$m=65536,t=3,p=1$<salt>$<stored_key>$<server_key>
```

- `m`, `t`, `p` are Argon2id's memory (KiB), passes and lanes;
- `<salt>` is 16 random bytes (at least 8 accepted on parse);
- `<stored_key>` and `<server_key>` are 32 bytes each.

The three binary fields are base64url **without** padding.

The server's own per-install secret lives in `<root>/auth.key` (32 random
bytes, 0600, created on first boot): it is what makes the stand-in salt of an
unknown account unpredictable. `users.db` and the key are kept 0600 inside a
0700 root.

### Derivation

Given a password and a verifier's salt and cost:

```
salted     = Argon2id(password = UTF-8 bytes, salt, m_kib = m, t, p, out 32 bytes)
ClientKey  = HMAC-SHA256(key = salted, msg = "tinydb client key")
StoredKey  = SHA-256(ClientKey)
ServerKey  = HMAC-SHA256(key = salted, msg = "tinydb server key")
```

Argon2id is version 19 (v0x13). The default cost is 64 MiB, 3 passes, 1 lane.

The cost travels with the verifier, so a later default change still verifies
what an earlier one stored. Two bounds apply:

- a cost the **server** accepts in a verifier a client derived (`passwd`,
  `user_add`): exactly the default — `m` 65536 KiB, `t` 3, `p` 1 — with a
  16-byte salt. Below the floor a leaked `users.db` is cheap to grind, above
  the ceiling one login becomes unmeterable work, and *any* other value would
  show up in the challenge a login gets back: a store whose records all look
  alike is what keeps "unknown account" and "real account" the same answer.
  Anything else is refused with `"new_verifier: argon2id cost outside the
  accepted range (…)"`, and a stored record that is outside the bounds is
  treated as no record at all;
- a cost a **client** accepts from a challenge: the same ceilings, and a
  floor of `m >= 8`, `t >= 1`, `p >= 1`. A hostile peer cannot talk a client
  into deriving terabytes; a server already has the record and needs no floor.

The password itself is never given to the server, so the minimum length
(8 characters) is a client-side and offline-path rule: the server can only
check the cost of the verifier it is handed. Both halves enforce it from the
same constant (`MIN_PASSWORD_LEN`).

## The exchange

Two frames per login. Neither can be replayed, reordered, or relayed.

```
C->S  {"id":1,"op":"login","username":"alice","client_nonce":"<32 B b64url>"}
S->C  {"id":1,"ok":true,"auth":{"scheme":"scram-argon2-v1","salt":"…",
        "m_kib":65536,"t":3,"p":1,"server_nonce":"<32 B b64url>"}}

C->S  {"id":2,"op":"login","username":"alice","client_proof":"…",
        "server_nonce":"<echo of the challenge's nonce>"}
S->C  {"id":2,"ok":true,"role":"Admin","server_proof":"…"}
```

Nonces are 32 random bytes each (`NONCE_LEN`), base64url without padding. The
client's must be exactly that long (`"client_nonce must be 32 bytes"`) and is
required to start (`"client_nonce is required to start"`).

### Transcript

Both sides build the same byte string; every proof and signature is over it:

```
transcript = SCHEME || 0x00
          || u32be(len(username)) || username
          || u32be(len(client_nonce)) || client_nonce
          || u32be(len(server_nonce)) || server_nonce
          || u32be(len(binding)) || binding
```

`u32be` is a four-byte big-endian length. `username` is the name the transcript
belongs to — the account proving itself, not necessarily the target of a
password change. Every field is length-prefixed, the nonces included: without
that a split `client_nonce ‖ server_nonce` would be indistinguishable from
another split of the same bytes, so whoever chose the split could move a proof
between exchanges.

`binding` is the connection's **channel binding**: 32 bytes of keying material
exported from the TLS session both sides already share, with label
`EXPORTER-tinydb-channel-binding` and no context (`export_keying_material`). It
is mixed into the transcript unconditionally. A server always has a TLS
session, so a proof that leaves the binding out does not verify there: there is
no message a peer could strip to remove it.

### Proof and signature

```
ClientProof     = ClientKey XOR HMAC-SHA256(StoredKey, transcript)
ServerSignature = HMAC-SHA256(ServerKey, transcript)
```

The client sends `ClientProof` as `client_proof`. The server:

1. takes the pending challenge from step 1 (a single-use value per connection,
   consumed here, and only for the username it was issued to);
2. checks the echoed `server_nonce` equals the one it issued, in constant time;
3. recomputes `ClientKey' = ClientProof XOR HMAC-SHA256(StoredKey, transcript)`,
   hashes it, and compares against `StoredKey` in constant time;
4. answers with `server_proof = ServerSignature`.

The client recomputes `ServerSignature` itself and compares it to
`server_proof` in constant time **before** it believes `role`. A machine that
can answer as a server without the account's record cannot produce it.

Why the pieces are where they are:

- a recorded proof is useless against another exchange: the server nonce is
  fresh per challenge and the client nonce is fresh per login;
- a proof cannot be re-claimed by another account: the username is in the
  transcript;
- a relay between two TLS connections cannot forward either half: the two
  sessions export different bindings, so the transcript — and therefore the
  proof and the signature — differ. Without the binding, a peer trusted enough
  to present a certificate the client accepts (a stolen `key.pem`, an
  `insecure_config` client) could relay a login and be logged in as the user
  afterwards;
- Argon2id runs on the client, so a login costs the server one HMAC on the
  verify path.

### Unknown accounts

Step 1 must not become an account oracle, so an unknown name gets a challenge
all the same:

- salt: the first 16 bytes of
  `HMAC-SHA256(key = auth.key, msg = "tinydb fake salt v1" || u32be(len(name)) || name)`
  — deterministic for a given install and name (a salt that moved between
  queries would be an oracle), and unpredictable without `auth.key`;
- cost: the defaults (`m=65536, t=3, p=1`);
- no `role`.

Step 2 does the same arithmetic against an all-zero stand-in verifier, then
refuses with the same `"invalid credentials"` as a wrong password. A stored row
that fails to parse counts as "no such account": a corrupt record never
authenticates.

### Failure and throttling

Both steps of `login` fail with `"invalid credentials"` — wrong password,
unknown account, unreadable record, missing or stale `client_proof` /
`server_nonce` — and every such failure is a failed login for the throttle.

The throttle is keyed by **username**, and is checked before the challenge is
handed out as well as before step 2, so a locked name costs the server no
Argon2 work and the honest client no derivation:

- the first 3 failures are free (typos happen);
- the next wait is 1 s, doubling per failure up to 15 minutes
  (`max_delay` 900 s), answered as
  `"too many failed logins: retry in Ns"` (seconds, at least 1);
- a successful login clears the name;
- entries idle for 15 minutes are dropped, the table holds at most 4096 names
  (evicting the wait that would end first), so a flood of distinct usernames
  cannot grow it without bound;
- no peer address is tracked: behind a proxy every client looks the same, and
  a per-IP table is the proxy's job.

## Changing a password (`passwd`)

`passwd` is an authenticated op, and the one write a Standard account may make
to `#users`. The new password never appears in it: the client derives the
**verifier** and sends that as `new_verifier`.

1. Frame 1: `{op:"passwd", username?: target, client_nonce?}`. With no
   `new_verifier` this is only a request for a challenge, answered with `auth`
   exactly like `login` step 1 — the challenge is built from the **caller's**
   record, never the target's.
2. Frame 2: `{op:"passwd", username?: target, new_verifier, client_proof?,
   server_nonce?}` → `{ok:true, server_proof?}`.

Who has to prove what:

| Caller | Target | Proof of current password |
|---|---|---|
| Standard | itself | required (`client_nonce` → challenge → `client_proof`) |
| Standard | anyone else | refused: `"forbidden: only Admin can change another user's password"` |
| Admin | any, including itself | not required — an Admin can already rewrite `#users`, so demanding proof here would only add a way to lock itself out |
| Admin | any | if it does send `client_nonce`, the exchange runs as usual and the proof is checked |

A proof that is sent is verified against the caller's own record with the same
transcript, the same constant-time checks and the same throttle as a login. The
role in the re-proved record must still be the one the session holds: a
promotion that happened mid-connection does not carry over. When the caller
proved itself, the reply carries the same `server_proof` a login would.

The new verifier is checked the same way `user_add`'s is: it must parse as
`scram-argon2-v1` and its cost must be inside the bounds above. A new password
applies at the **next login**; the session keeps the role it logged in with.

## Creating and removing accounts

`user_add` is Admin-only and takes `username`, `role` (`"Standard"` or
`"Admin"`) and `new_verifier`:

```json
{"id":9,"op":"user_add","username":"bob","role":"Standard","new_verifier":"scram-argon2-v1$m=…"}
```

The client derives the verifier from the password, so even an Admin's
`--new-password` stays in the CLI process. A duplicate name answers
`"user 'bob' already exists"`.

There is no `user_remove` op. Removing an account is the Admin-only raw `write`
on `#users` (`DELETE FROM users WHERE username = ?1`) — `tinydb-cli users
remove` sends exactly that.

Nothing in the protocol has a field a password could travel in, and no server
process ever receives one over a connection.

## Offline paths

Two password operations happen inside the server process, never over the wire:

- `--bootstrap-admin USER:PASS` (or, on an empty users table with no flag, a
  generated 20-character password printed once) hashes in-process and inserts
  the verifier;
- `--reset-password USER:NEWPASS` does the same for an existing account. It
  runs as the server account, which already owns `users.db` — the way back in
  when the only Admin password is lost.

Both use the same Argon2id derivation as a client; the plaintext is hashed and
discarded, never stored.

## Versioning

The scheme is tagged twice: in the challenge (`auth.scheme`, which a client
checks before deriving) and at the head of every stored verifier
(`scram-argon2-v1$…`, which a server checks before verifying). A future scheme
changes the tag in both places.

A verifier cannot be converted into another format: only a password can make
one, and the server never sees it. A record whose scheme no longer matches is
therefore an account that cannot log in — recreate it (`users add`, or an
Admin `passwd`) or reset it (`--reset-password`).
