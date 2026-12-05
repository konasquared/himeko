# Himeko Protocol (v0.2 — Draft 3)

**Status:** Third proposed v0.2 draft, revised after two rounds of independent review and merged with the v0.1 base specification into a standalone protocol specification. Implementation candidate; unimplemented and not a security-audited standard. Supersedes v0.1 (with explicit migration rules in §9) as well as v0.2 Drafts 1 and 2; neither v0.2 Draft 1 nor Draft 2 is a supported wire version.

Himeko is a private, end-to-end encrypted, directory-assisted peer-to-peer communication protocol. Direct peer-to-peer communication over the Internet is the preferred path; directory servers provide account identity, opt-in discovery, contact-scoped presence, and confidential NAT traversal rendezvous, never message storage or media transport.

Himeko is split into two core components (plus optional independently operated TURN relays):

1. **Directory Servers** — Lightweight HTTPS + WebSocket (`WSS`) servers that maintain verifiable user credential chains, opt-in member phonebooks and bounded signed profiles, contact relationships and contact-only (or hidden) online presence, and confidential HPKE-sealed ICE signaling rendezvous. Directory servers never see chat or file contents and do not store message or file history.
2. **Peer-to-Peer Wire Protocol** — A **QUIC v1 over UDP** protocol between peers (over direct ICE paths or optional TURN over UDP relays), authenticated and encrypted end-to-end via mutual TLS 1.3 using each user's current active Ed25519 keypair anchored to their pinned recovery root.

---

## 0. Scope, Compatibility & Conventions

The intended deployment model for Himeko v0.2 is:

* **Single directory per account:** Communicating peers are registered on the same directory server. Cross-directory federation (`alice@dir-a.example` ↔ `bob@dir-b.example`) remains deferred.
* **Single active device per account:** Each account uses a stable offline Ed25519 recovery root and one active Ed25519 device identity at a time, with verifiable active-key rotations and root-authorized recovery checkpoints (§1). Simultaneous multi-device per-device subkeys remain future work.
* **Confidential ICE & optional TURN relay fallback:** Connections use ICE (RFC 8445) with HPKE-sealed candidate signaling (§3.1) and optional independently operated TURN over UDP (RFC 8656) relay fallback with live upgrade to direct paths (§3.2).
* **Online-only delivery with durable local outboxes & file streams:** Text messaging uses UTF-8 JSON payloads with durable local outboxes (§4.2), and reliable file sharing uses dedicated unidirectional QUIC streams with end-to-end SHA-256 verification and crash-safe resumption (§5). Voice/video calls, compact binary serializers, group chat, and server-side offline message storage remain future work (§10).

Relative to v0.1, v0.2 introduces:

* Opt-in public (directory-member) phonebook discovery, bounded signed profile metadata, and optional small static WebP avatars (§2.1–2.2).
* Invitation-only/closed registration modes and optional cryptographic proof-of-possession contact invitations (§2.3–2.4).
* Offline BIP-39 mnemonic recovery authority, two-tier root/active credentials, and authenticated identity replacement (§1).
* Confidential HPKE-sealed ICE signaling using short-lived signed X25519 prekeys, target-mediated readiness intents, and strict candidate address policy (§3.1).
* Pre-TLS QUIC Initial admission gating tied to regular ICE nomination and post-handshake `HELLO` credential-head consistency checks (§4).
* Reliable file transfer over dedicated unidirectional QUIC streams (`0x03`) with prefix-verified resumption (§5).
* Optional independently operated TURN over UDP relay fallback and seamless direct-path upgrade (§3.2).
* Versioned capability negotiation (§0.1), authenticated v0.1-to-v0.2 account migration (§9), and explicit privacy/threat boundaries (§6).

### 0.1 Version Negotiation & Downgrade Prevention

* **Peer QUIC ALPN:** `himeko/0.2` (carries the wire protocol version). v0.2 endpoints MUST NOT silently fall back to `himeko/0.1`, particularly once recovery-root pinning or confidential rendezvous has been established.
* **Directory version discovery:** Unversioned `GET /version` returns:
  ```json
  {
    "versions": ["0.2"],
    "registration": "open",
    "features": ["phonebook", "recovery", "sealed-ice", "files"]
  }
  ```
  * `registration` is `"open"`, `"invite"`, or `"closed"`.
  * Optional `features` values include `"avatars"`, `"contact-invites"`, and `"relay"`.
* **Versioned directory paths:** All v0.2 directory endpoints use `/v0.2` prefixes (including `GET /v0.2/ws`); only `GET /version` is unversioned.
* **Legacy coexistence & version floors:** Existing v0.1 deployments MAY run a separate legacy API during migration, but MUST prevent legacy operations from bypassing v0.2 policy, exposing v0.2 accounts on unauthenticated endpoints, or replacing migrated keys. Clients MUST durably persist a minimum protocol version (`"0.2"`) per directory account and per pinned contact once registered, migrated, or pinned at v0.2 (surviving restarts). Neither an altered `/version` response nor a connection failure may lower that version floor. A legacy v0.1 contact is upgraded only through verified §9 migration evidence or explicit out-of-band verification; clients MUST NEVER silently transmit unsealed v0.1 signaling to an already-upgraded contact.

### 0.2 Normative Conventions, JSON Rules & Canonical Signing Encoding

The terms **MUST**, **MUST NOT**, **SHOULD**, and **MAY** express normative requirements.

#### Wire Data Types & Strict JSON Parsing
* **Binary integer endianness:** Integers in binary encodings are unsigned big-endian unless stated otherwise. `uint16_be(x)` denotes 2 big-endian bytes, `uint32_be(x)` denotes 4 big-endian bytes, and `uint64(x)` (or `uint64_be(x)`) denotes exactly 8 big-endian bytes.
* **JSON `uint64` strings:** All protocol `uint64` values in JSON (including Unix timestamps in seconds or milliseconds, `generation`, `revision`, `profile_revision`, `seq`, file `size`, and byte `offset`) MUST be encoded as **canonical decimal strings** (`"0"` or a nonzero ASCII digit `'1'`–`'9'` followed by ASCII digits `'0'`–`'9'`, with no sign, whitespace, decimal point, exponent, or leading zeroes, within `0..18446744073709551615`). Bounded smaller integers (such as UDP `port`, candidate `priority`, pagination `limit`, `legacy_count`, and `retry_after`) remain JSON numbers.
* **Timestamps:** Unix epoch seconds unless explicitly specified otherwise (note: `CHAT_MSG.timestamp` in §4.2 uses Unix epoch milliseconds).
* **Identifiers & encodings:**
  * **Usernames:** 3–32 ASCII characters matching `^[a-z0-9._-]+$`, case-normalized to lowercase before storage, lookup, comparison, or signing.
  * **Normalized directory origin (`origin`):** `scheme + "://" + lowercase_host + optional_non_default_port` with no trailing slash (e.g., `"https://dir.example.com"` or `"https://dir.example.com:8443"`).
  * **UUIDs:** Canonical lowercase hyphenated 36-character ASCII text (RFC 9562) in JSON and textual signing fields; 16 raw bytes in RFC 9562 network byte order (never mixed-endian GUID order) where a binary layout explicitly specifies raw UUID bytes (§5.2).
  * **Binary values in JSON:** Public keys, nonces, HPKE encapsulations/ciphertexts, raw images, and Ed25519 signatures use **padded standard Base64** (RFC 4648 §4).
  * **Hashes in JSON:** Unless explicitly specified otherwise, all hash fields on the wire are **lowercase 64-character SHA-256 hexadecimal strings**.
* **Strict JSON validation:** All JSON keys are case-sensitive. JSON inputs MUST be valid UTF-8 and parsers MUST reject duplicate object keys at every nesting level, non-finite numbers, invalid Unicode scalar values (including unpaired surrogates), and incorrect field types before processing. Implementations MUST bound maximum nesting depth (**maximum 32 levels**) and maximum input byte length before parsing. Never canonicalize arbitrary JSON to compute or verify signatures. Unknown fields in signed objects MUST be rejected unless explicitly negotiated.

#### Canonical Signing Encoding (`LP` and `SIGN_INPUT`)
To eliminate JSON whitespace, key-ordering, or parser ambiguity, all Ed25519 signatures and canonical object hashes in Himeko are computed over a deterministic length-prefixed binary encoding of ordered fields:

```text
LP(field_bytes) = uint32_be(len(field_bytes)) || field_bytes
SIGN_INPUT(f_1, f_2, ..., f_n) = LP(f_1) || LP(f_2) || ... || LP(f_n)
```

Field serialization rules inside `SIGN_INPUT`:
* **Strings (domain labels, `origin`, `username`, `authorization`, `reason`, UUID strings, profile strings):** Raw UTF-8 bytes.
* **Decoded binary fields (`_raw`):** Suffix `_raw` denotes the raw decoded bytes (e.g., 32 raw bytes for public keys, nonces, or SHA-256 digests; 64 raw bytes for Ed25519 signatures), **never** Base64 or hex ASCII. Where a field is specified as `..._raw_or_empty`, `null` encodes as a zero-length byte string (`LP("") = 0x00000000`).
* **Fixed-width integers (`uint64(x)` / `uint64_be(x)`):** 8-byte unsigned big-endian representation (`LP` prefix is `0x00000008` followed by the 8 bytes).
* **Booleans (`bool(b)`):** 1 byte: `0x00` for `false`, `0x01` for `true` (`LP` prefix is `0x00000001` followed by the single byte).
* **Nested canonical byte blocks (`C`, `Q`, `A`):** When an outer `SIGN_INPUT` takes a previously constructed `SIGN_INPUT` byte string (e.g., `SIGN_INPUT("himeko-credential-proof-v0.2", C)`), that byte string is length-prefixed as a single `LP(...)` field.
* **Domain & origin binding:** Every top-level signature begins with a versioned domain separation string and binds the directory server's normalized `origin` to prevent cross-protocol and cross-directory replay attacks.

---

## 1. Account Identity, Cryptography & Recovery

### 1.1 Stable Account Root & Active Identity

Every v0.2 account has two independent **Ed25519** keypairs:

* **Recovery Root (`root_key`):** Deterministically derived from a randomly generated 24-word mnemonic (§1.2). Its 32-byte public key is the stable account identifier and permanent cryptographic trust anchor. The root private key is intended to remain offline and MUST NEVER authenticate ordinary WSS sessions or peer TLS connections.
* **Active Identity (`active_key`):** Independently generated on the active device using a cryptographically secure pseudorandom number generator (CSPRNG). Used for directory WSS authentication, signed profiles, signed signaling prekeys, contact/ICE signaling signatures, and peer QUIC mTLS certificates. The active private key is stored securely on the client (restrictive `0600` local permissions and ideally OS key storage) and is never transmitted to any server or peer.

Contacts locally pin `(directory_origin, username, root_key)`, the minimum protocol version (`"0.2"`), and the highest verified credential `(generation, revision, credential_hash)`. Short-lived **X25519** signaling prekeys (§3.1.1) are signed by the current active key rather than embedded in the permanent credential so they can rotate frequently without advancing the credential chain.

#### Strict Cryptographic Validation Profile
* **Pure Ed25519 (RFC 8032 §5.1):** Implementations MUST enforce a strict verification profile:
  * Canonical 32-byte encodings of public key point `A` and signature point `R`, and canonical scalar `0 <= S < L`.
  * Both `A` and `R` MUST lie in the prime-order subgroup, and `A` MUST NOT be the identity element (reject all small-order and mixed-order public keys and signature points).
  * Verify `[S]B = R + [k]A` using RFC 8032's SHA-512-derived `k` (cofactorless / strict group equation; do not silently substitute a permissive cofactor-multiplying or noncanonical library verifier).
  * Validate all public keys at ingestion/storage time as well as at signature verification time.
* **Key separation & uniqueness:**
  * `root_key` and `active_key` MUST differ and MUST NOT be reused across any other account or role on the same directory, including historical keys (bounded historical retention may require an operator-managed key-fingerprint registry).
  * Every new `active_key` MUST be freshly and independently generated via CSPRNG.
  * Implementations MUST NEVER convert Ed25519 key material into X25519 keys.
* **X25519 & HPKE validation (RFC 7748 / RFC 9180):**
  * X25519 prekeys, answer keys, and HPKE encapsulations (`enc`) MUST be canonical 32-byte encodings; low-order inputs and all-zero Diffie-Hellman shared secret outputs MUST be rejected using vetted cryptographic libraries.
  * The directory MUST reject signaling prekey reuse across accounts or across distinct `prekey_id`s while retained. Note that a signed prekey is an active-key authorization rather than a zero-knowledge proof of possession of the X25519 private scalar; successful authenticated rendezvous demonstrates usability, and deliberately publishing an unusable prekey causes only account-local denial of service.

### 1.2 Recovery Mnemonic

At account creation, the client generates **32 bytes (256 bits) of entropy** from a CSPRNG and encodes it as a **24-word BIP-39 English mnemonic** with its standard SHA-256 checksum. On recovery, the client decodes the 24 words and validates the BIP-39 checksum before deriving keys.

* **Direct entropy KDF (not BIP-39 PBKDF2):** Himeko uses the decoded 32-byte entropy directly as HKDF input keying material — **NOT** the BIP-39 PBKDF2 wallet seed — and no optional BIP-39 passphrase is defined in this revision. Derive the 32-byte RFC 8032 Ed25519 private seed via HKDF-SHA256 (RFC 5869):
  ```text
  seed = HKDF-SHA256(
      IKM  = entropy,                                 # 32 raw decoded bytes
      salt = 0x00 * 32,                               # 32 zero bytes
      info = UTF8("himeko-recovery-ed25519-v1"),
      L    = 32
  )
  ```
  Generate the recovery root Ed25519 keypair from `seed` per RFC 8032 §5.1.5.
* **Scheme stability:** The HKDF label (`"himeko-recovery-ed25519-v1"`) and root Safety Number label (`"himeko-safety-number-root-v1"`) identify cryptographic derivation schemes rather than wire protocol versions; future wire revisions MUST preserve them for existing accounts. Any future derivation scheme requires explicit versioning and recovery-record metadata; never reinterpret a v1 mnemonic under a different KDF.
* **Secret handling & UX requirements:**
  * Display the 24-word phrase once during onboarding; clients SHOULD require the user to confirm selected words before erasing the mnemonic, entropy, and root private key from application memory (best effort on managed runtimes).
  * NEVER transmit the mnemonic, raw entropy, or root private key over any network, and NEVER log them or include them in crash dumps/telemetry.
  * Warn users prominently that losing **both** their active device and their recovery phrase permanently loses the account, while anyone who obtains the phrase can take over the account identity.
  * Use a distinct mnemonic per account. Because recovery also requires the directory `origin` and `username`, clients SHOULD offer a printable recovery record containing `origin`, `username`, and the 24-word phrase. Warn users that the phrase recovers cryptographic account identity, **not** local chat history, queued outboxes, or verified contact pins.

### 1.3 Account Credentials & Recovery Generations

An account credential object binds an `active_key` to an account's `root_key` at a specific `(generation, revision)` position:

* **JSON fields:** `username`, `root_key` (Base64 32B), `active_key` (Base64 32B), `generation` (uint64 string, starts at `"1"`), `revision` (uint64 string, starts at `"0"`), `previous_hash` (64 lowercase hex chars; 64 `'0'` chars when zero), `authorization` (`"root"` or `"active"`), `issued_at` (uint64 string, informational Unix seconds, not a freshness oracle), `signature` (Base64 64B), and `proof` (Base64 64B).
* **Canonical signing & body hash:**
  ```text
  C = SIGN_INPUT(
      "himeko-account-credential-v0.2",
      origin,
      username,
      root_key_raw,
      active_key_raw,
      uint64(generation),
      uint64(revision),
      previous_hash_raw,
      authorization,
      uint64(issued_at)
  )
  signature       = Ed25519.Sign(authorizing_private_key, C)
  proof           = Ed25519.Sign(new_active_private_key, SIGN_INPUT("himeko-credential-proof-v0.2", C))
  credential_hash = SHA-256(C)
  ```
  **Important:** `credential_hash` hashes the canonical body `C`, **not** `signature` or `proof` bytes. Verifiers MUST independently verify both `signature` and `proof` even when `credential_hash` matches a known digest (preventing alternative signature bytes over the same body from creating spurious fork alerts).

| Transition | `authorization` | Authorizing Key | Required `(generation, revision)` & `previous_hash` |
| :--- | :--- | :--- | :--- |
| **Genesis** | `"root"` | `root_key` | `(1, 0)`, `previous_hash` = 32 zero bytes |
| **Ordinary Rotation** | `"active"` | Preceding `active_key` at `(g, r)` | `(g, r + 1)`, `previous_hash` = predecessor `credential_hash` |
| **Recovery / Checkpoint** | `"root"` | `root_key` | `(g', 0)` with `g' > g`, `previous_hash` = 32 zero bytes |

#### Chain Validation, Bounds & Fork Resolution
* **Standalone root checkpoints:** Every root-authorized credential `(g', 0)` is a standalone checkpoint verified directly under `root_key`. The directory server MUST require `g' == current_generation + 1` on recovery submissions; peers MAY skip any number of intermediate generations once they verify a higher root checkpoint `(g', 0)` and its contiguous active suffix.
* **Authority boundaries:** An active key can NEVER advance `generation`, change `root_key`, or authorize recovery. Every rotation or recovery MUST use a brand-new `active_key` with a valid `proof`. Every credential in a chain MUST bind the exact same `origin`, `username`, and `root_key`. Verifiers MUST reject `uint64` overflow, missing links, invalid signatures/proofs, and root substitution.
* **Active chain cap & rotation rate limits:**
  * Each generation is capped at **1,024 active rotations** (`revision` `0` through `1024` inclusive) as a storage and verification bound (not a recommended rotation schedule). Clients SHOULD warn before approaching the cap and SHOULD NOT rotate `active_key` routinely merely to renew signaling prekeys (§3.1.1).
  * Directories MUST rate-limit ordinary `"active"` rotations to **at most 1 per hour and 4 per rolling 24 hours** per account, regardless of active key changes.
  * Root-authorized `"root"` checkpoints are completely exempt from active revision caps, active rotation rate limits, active challenge quotas, and active-branch forks.
* **Compaction:** The directory retains the current generation's root checkpoint `(g, 0)` and its ordered active suffix `(g, 1..r)`. Older generations MAY be discarded once a newer generation is durably committed, except immutable v0.1 migration evidence (§9), which MUST be retained permanently.
* **Monotonic pinning, ancestry & fork rules (see also Appendix C.1 `REC-03`–`REC-08`):**
  * Clients MUST durably persist their highest verified `(generation, revision, credential_hash)` and checkpoint hash before authorizing sessions.
  * To prevent an untrusted directory from serving a higher-revision branch that diverged *before* a peer's current pin in the same generation, peers MUST validate either the entire generation from its `(g, 0)` checkpoint through the new head while confirming their pinned hash appears on that exact branch, or a contiguous suffix starting directly at their pinned `credential_hash`. Never accept a higher same-generation revision that does not extend the pinned head.
  * At an equal `(generation, revision)` position: an identical `credential_hash` (with valid signatures) is idempotent; divergent valid bodies constitute a **fork**.
  * Any fork at any revision within the current generation MUST immediately set a durable fork flag, block new sessions, and close affected existing sessions with that peer until resolved by either a **higher valid root checkpoint** (`g' > g`) or explicit out-of-band user resolution. Never automatically pick between competing active forks (a higher revision on one branch CANNOT resolve a fork).
  * Conflicting root checkpoints at the *same* generation `(g, 0)` constitute a root-authorized fork; a strictly higher root checkpoint (`g' > g`) resolves it.
  * Whenever a valid higher generation `g' > g` (and its valid active suffix) is verified, every lower-generation credential and lower-generation fork state is superseded immediately, even if the old generation had a higher revision number or reached revision `1024`. No active credential state can ever block acceptance of a valid higher root checkpoint.
  * Root key compromise cannot be safely resolved under the same trust anchor in v0.2.

### 1.4 Registration & WSS Authentication Handshake

#### Account Registration (`POST /v0.2/register/challenge` & `POST /v0.2/register`)
1. **Request registration challenge:** `POST /v0.2/register/challenge`
   * Request JSON:
     ```json
     {
       "username": "alice",
       "root_key": "<base64-32B>",
       "active_key": "<base64-32B>",
       "invitation_token": "<optional-base64-32B>"
     }
     ```
   * **Access-mode ordering:**
     * In `"closed"` mode, the server MUST return `403 Forbidden` (`policy_denied`) **before** testing username availability.
     * In `"invite"` mode, the server MUST validate `invitation_token` eligibility (§2.3) **before** checking username availability (returning `invite_required` or `invalid_invite` on failure).
     * In `"open"` mode, checking username availability necessarily permits name probing; the directory MUST enforce strict per-IP rate limits and return no other account metadata.
   * Server validates key formats/distinctness, generates a single-use random 32-byte `nonce` bound to `(username, root_key, active_key, invitation_token)` with a **60-second TTL**, and returns:
     ```json
     {
       "nonce": "<base64-32B>",
       "expires_at": "1733349344"
     }
     ```
2. **Submit genesis registration:** `POST /v0.2/register`
   * Client constructs the `(1, 0)` root-signed genesis `credential` (§1.3) and signs the challenge with `active_key`:
     ```text
     SIGN_INPUT(
         "himeko-register-v0.2",
         origin,
         username,
         credential_hash_raw,
         nonce_raw
     )
     ```
   * Request JSON:
     ```json
     {
       "credential": { ... },
       "nonce": "<base64-32B>",
       "invitation_token": "<optional-base64-32B>",
       "challenge_signature": "<base64-64B>"
     }
     ```
   * Server verifies the challenge exists and is unexpired, verifies the genesis credential (`root` signature, `active` proof, `(1, 0)`, zero `previous_hash`), verifies `challenge_signature` under `active_key`, enforces global account and key uniqueness, atomically consumes both the challenge `nonce` and `invitation_token` (if used), stores the account, and returns `201 Created`. Registration does not open an authenticated session. No password, email address, or phone number is required.

#### WebSocket Session Authentication (`GET /v0.2/ws`, `WSS-01`)
Online clients maintain a persistent TLS-authenticated WebSocket connection to `GET /v0.2/ws`:

1. **Server challenge (`auth_challenge`):** Immediately upon WebSocket connection, the server generates a single-use random 32-byte `nonce` with a **30-second TTL** and sends:
   ```json
   {
     "type": "auth_challenge",
     "nonce": "<base64-32B>",
     "expires_at": "1733349314"
   }
   ```
2. **Client response (`auth_response`):** Client signs with its current `active_key`:
   ```text
   SIGN_INPUT(
       "himeko-ws-auth-v0.2",
       origin,
       username,
       credential_hash_raw,
       nonce_raw
   )
   ```
   and sends:
   ```json
   {
     "type": "auth_response",
     "username": "alice",
     "credential_hash": "<64-lowercase-hex>",
     "signature": "<base64-64B>"
   }
   ```
3. **Verification & session binding (`auth_ok`):**
   * The server verifies `nonce` is valid and unexpired, consumes it atomically, verifies `credential_hash` equals the account's **exact current head**, and verifies `signature` under that head's `active_key`. On any failure, the server returns a generic `unauthorized` error and closes the WebSocket.
   * On success, the server binds the WSS session to that exact `credential_hash` (which MUST be re-verified on every subsequent authenticated WSS operation) and replies:
     ```json
     {
       "type": "auth_ok",
       "username": "alice",
       "credential_hash": "<64-lowercase-hex>",
       "online_contacts": ["bob"],
       "pending_contact_requests": [ ... ]
     }
     ```
   * **Important (`[PRE-02]`):** Completing `auth_ok` alone does **not** mark the client online or rendezvous-ready; `online_contacts` and `peer_online` transitions are governed strictly by §3.1.1 (`[PRE-02]`).

### 1.5 Credential Recovery & Active Key Rotation API

Both ordinary active-key rotation (`authorization = "active"`) and root-authorized recovery (`authorization = "root"`) use a two-step authenticated HTTP transaction:

1. **Authenticated challenge request:** `POST /v0.2/credential/challenge`
   * Client generates a fresh random 32-byte `request_nonce`, fresh `new_active_key`, and signs with the authorizing private key (`root` or current `active`):
     ```text
     SIGN_INPUT(
         "himeko-credential-challenge-v0.2",
         origin,
         username,
         authorization,
         authorizing_key_raw,
         new_active_key_raw,
         uint64(timestamp),
         request_nonce_raw
     )
     ```
   * Request JSON: `{ "username", "authorization", "authorizing_key", "new_active_key", "timestamp", "request_nonce", "signature" }`.
   * **Anti-oracle & quota rules:**
     * Directory checks global/IP rate limits first, then `timestamp` within `±60s` of server clock, verifies `authorizing_key` matches the account's registered `root_key` (for `"root"`) or current `active_key` (for `"active"`), and verifies `signature`.
     * Any unknown username, wrong key, or invalid signature MUST return a **generic `401 Unauthorized`** without revealing current head metadata or allocating per-account challenge state (mere knowledge of a public key cannot probe state or exhaust account quotas).
     * Successful `request_nonce` values are cached for **120 seconds**: an exact replay returns the same still-valid challenge without allocating a new one; after expiration, replay returns a generic failure.
     * Maintain **strictly independent challenge quotas** for `"root"` and `"active"` authorities: at most **2 outstanding challenges per authority per account**, with a reserved root path. Coalesce or expire older same-authority challenges; active-key requests MUST NEVER invalidate root challenges or consume root quotas.
   * **Challenge response (60-second `nonce` TTL):**
     ```json
     {
       "generation": "1",
       "revision": "4",
       "credential_hash": "<current-head-64-hex>",
       "checkpoint": { ... },
       "nonce": "<base64-32B>",
       "expires_at": "1733349344"
     }
     ```
     where `checkpoint` is the complete current root-signed `(generation, 0)` credential object (including `signature` and `proof`).
     * For `"root"` challenges, the server binds `nonce` **only** to `(username, "root", new_active_key, generation, checkpoint_hash)` — **not** to `revision` or `credential_hash`.
     * For `"active"` challenges, the server binds `nonce` to `(username, "active", new_active_key, generation, revision, credential_hash)`.
2. **Client verification before signing (`[REC-01]`):**
   * **`[REC-01]`:** Before signing a new recovery checkpoint, a recovering client MUST locally derive `root_key`, verify the returned `checkpoint` body, `root` signature, `active` proof, `origin`, `username`, `root_key`, `revision == 0`, and zero `previous_hash`, and MUST require `checkpoint.generation == generation` before computing `next_generation = generation + 1` using checked `uint64` overflow arithmetic. **NEVER** sign a generation number derived solely from unsigned server fields.
   * Any retained local checkpoint/generation floor MUST NOT be rolled back; a conflict at the same generation requires explicit resolution, never automatic retry. (Note: a freshly wiped device with no local state cannot detect if a malicious directory suppresses newer checkpoints and replays an older valid checkpoint, which could stall recovery or induce a root fork.)
   * For `"root"` recovery, the directory's reported active `revision` and head `credential_hash` are informational and need not be verified; for `"active"` rotation, the client MUST verify its own current head matches `credential_hash`.
   * Clients MUST display the verified generation number and a prominent recovery warning before signing with the root key, and MUST **durably persist the newly signed credential and `new_active_key` private key** (never the root private key!) *before* transmitting `POST /v0.2/credential/replace`. If network response is lost, retry with the **exact same signed credential** — NEVER automatically sign a second distinct checkpoint at the same generation.
3. **Commit credential replacement:** `POST /v0.2/credential/replace`
   * Client signs with the authorizing private key (`root` or previous `active`):
     ```text
     SIGN_INPUT(
         "himeko-credential-replace-v0.2",
         origin,
         username,
         credential_hash_raw,
         nonce_raw
     )
     ```
   * Request JSON: `{ "credential", "nonce", "challenge_signature" }`.
   * **Atomic commit & concurrency rules:**
     * Server validates the credential transition (§1.3), `signature`, `proof`, `challenge_signature`, challenge binding, and `nonce` freshness in a single atomic transaction, consuming `nonce` on commit.
     * `"active"` rotation requires the exact predecessor head `(generation, revision, credential_hash)` to be unchanged.
     * `"root"` recovery requires only `generation` and `checkpoint` hash to be unchanged and **MUST NOT** depend on the active `revision` or active head hash — thus concurrent active rotations (even by a thief holding a compromised active key) can NEVER invalidate an in-flight root recovery, while a committed root recovery immediately causes any pending old-generation active rotation to fail.
     * Submitting an exact already-committed replacement with its valid original proof returns the committed result idempotently (within bounded transaction-replay retention); past retention, clients check state by authenticating with `new_active_key` or requesting a fresh signed root challenge.
     * Return `409 Conflict` (`stale_credential`) **only** to authenticated/proven callers encountering a genuine state conflict.
     * Recovery requires no invitation token, has no lifetime cap on root generations (other than `uint64` exhaustion), and cannot bypass an operator account ban.

#### Post-Commit Invalidation, Notifications & Compromise Detection
* **Directory invalidation on commit:** Atomically close/invalidate all WSS sessions bound to the superseded `credential_hash` (optionally sending `error` with `stale_credential` prior to close), clear all public signaling prekeys, readiness state, and outstanding rendezvous/prekey grants from the old active key, unpublish active-key profile signatures as current (§2.1), and emit a single `peer_credential_changed` notification (`{ "type": "peer_credential_changed", "username", "generation", "revision", "credential_hash" }`) to accepted online contacts.
* **Peer reaction:** Contacts receiving `peer_credential_changed` treat it as an untrusted hint, fetch and verify the credential chain/suffix via `credential_get` (§2.1), durably advance their pin, close sessions and pause/cancel file transfers bound to the old credential (§4.2, §5.3), discard old rendezvous/prekey state, and surface either a non-intrusive rotation notice (same generation) or a prominent recovery alert (higher generation).
* **Own-head compromise detection (`[REC-02]`):** Clients MUST durably store their own last-written credential head (including any in-flight replacement). **`[REC-02]`:** A client discovering an unexpected change to its own head (via `stale_credential`, login rejection, or `credential_get`) MUST treat it as potential key compromise — never silently adopt an unrecognized head. Distinguish a cryptographically verified unexpected replacement under `root_key` from an unverifiable server error, alert the user prominently, block automatic session establishment, and offer root recovery.
* **Freshness polling:** Because root recovery cannot push revocation to offline peers or force a malicious directory to deliver notifications, clients MUST refresh peer credentials via `credential_get` before initiating any new rendezvous and **at least every 5 minutes** during long-lived P2P sessions while the directory is reachable. If the directory becomes unreachable during an established session, show a stale-verification indicator; existing authenticated sessions MAY continue under local policy, but **no new session** may start using stale directory state. Changing `root_key` itself is not supported.

### 1.6 Safety Numbers & Restored Contacts

* **Root-based 60-digit Safety Number:** For all v0.2 accounts, pairwise Safety Numbers are computed from the two peers' **32-byte recovery `root_key`s** so ordinary active-key rotations and root recoveries do not alter verified Safety Numbers:
  1. Sort the two raw 32-byte Ed25519 root public keys lexicographically using unsigned byte comparison: `(root_lo, root_hi)`.
  2. Compute `digest = SHA-512(UTF8("himeko-safety-number-root-v1") || root_lo || root_hi)` (64 bytes).
  3. Split the first 60 bytes of `digest` into twelve 5-byte chunks; interpret each 5-byte chunk as an unsigned 40-bit big-endian integer, compute `chunk % 100000`, and zero-pad to 5 decimal digits.
  4. Display as 12 groups of 5 decimal digits (e.g., `12345 67890 ...`).
* **Trust scope:** First-contact trust remains Trust-On-First-Use (TOFU) until Safety Numbers are compared out of band (a malicious directory can substitute `root_key` prior to pinning). Note that Safety Numbers authenticate roots, not current revocation freshness: a first-time peer with no prior `generation` floor for a contact can still be served a stale-but-valid older checkpoint by a colluding directory + thief.
* **Restored contacts after recovery:** After recovering an account on a clean device, the client fetches its contact list via `contacts_list` (§2.1), which supplies directory-stored `{ username, root_key }` hints. Clients MUST mark all directory-restored contacts as **unverified / unpinned** until the user either approves/verifies their Safety Numbers out of band or imports an encrypted client-managed local backup of pins and history (backup format is optional and outside this specification). Clients MUST clearly distinguish directory contact membership from locally verified pins in the UI and MUST NOT automatically establish P2P sessions with restored unpinned contacts without explicit user approval.

---

## 2. Directory Discovery, Profiles & Access Control

Directory servers expose authenticated discovery, profile management, contact management, and confidential rendezvous over `GET /v0.2/ws`, alongside the `/v0.2` HTTPS endpoints for registration (§1.4), credential rotation/recovery (§1.5), and v0.1 migration (§9). Unauthenticated v0.1 listing/lookup endpoints (`GET /users`, `GET /users/{username}`) MUST NOT expose v0.2 or migrated accounts. Directories MUST enforce per-IP and per-account rate limits, pagination, and bounded message sizes across all endpoints.

### 2.1 Signed Profiles & Opt-In Public Phonebook

"Public" in Himeko v0.2 means visible to **authenticated members of the same directory server**, not exposed to the unauthenticated open web. Warn users before enabling `discoverable = true` that authenticated directory members can still scrape discoverable profiles.

* **Suggested onboarding defaults:** `discoverable = false`, `contact_policy = "anyone"`, `presence_policy = "contacts"`, `display_name = ""`, `bio = ""`, `avatar_hash = null`.
* **Fail-closed default before signed snapshot:** Immediately after registration, active-key rotation, recovery, or v0.1 migration — until the owner publishes a fresh profile snapshot signed by the current `active_key` — the account's effective directory state MUST be **hidden** (`discoverable = false`), **no new incoming contact requests**, and **no presence broadcasts** (see also `[PRE-02]`). Clients re-sign and publish their locally stored profile policy after rotation/recovery; the directory MAY retain unsigned previous profile metadata and previously active avatar bytes solely for the owner's review/re-signing, and MUST NOT serve unsigned or stale-credential profiles as current. Existing accepted contacts retain access to their contact relationship records.

#### Profile Snapshot Schema & Signature (`WSS-02`)
Authenticated WSS `profile_update` carries `request_id` (UUIDv4) and a complete signed `profile` object (never a partial patch). Every field below MUST be present (unknown fields MUST be rejected):

| Field | Type & Constraints |
| :--- | :--- |
| `username` | Normalized account username (`3–32` chars, `^[a-z0-9._-]+$`) |
| `credential_hash` | Current active `credential_hash` (64 lowercase hex chars) |
| `profile_revision` | Monotonic `uint64` decimal string starting at `"1"` per `credential_hash` |
| `discoverable` | JSON boolean (`true` = listed in phonebook/search; `false` = unlisted) |
| `display_name` | UTF-8 NFC string, `0..128` bytes; no control/bidi characters (no newlines) |
| `bio` | UTF-8 NFC string, `0..512` bytes; no control/bidi characters except `\n` (`0x0A`) |
| `contact_policy` | `"anyone"`, `"invite"`, or `"nobody"` |
| `presence_policy` | `"contacts"` or `"nobody"` |
| `avatar_hash` | 64-char lowercase SHA-256 hex string, or `null` |
| `signature` | Base64 64-byte Ed25519 signature by current `active_key` |

* **Text sanitization & display safety:** Both `display_name` and `bio` MUST be Unicode Normalization Form C (NFC) and MUST reject Unicode bidirectional formatting/override characters and control characters (permitting `\n` line feeds in `bio` only). Clients MUST render profile strings strictly as plain text (no HTML/Markdown remote resource fetching), MUST always display the canonical `username` alongside `display_name`, and MUST NEVER derive cryptographic identity or verification status from `display_name` (Unicode confusables are not globally prohibited).
* **Canonical profile signature:**
  ```text
  P = SIGN_INPUT(
      "himeko-profile-v0.2",
      origin,
      username,
      credential_hash_raw,
      uint64(profile_revision),
      bool(discoverable),
      display_name,
      bio,
      contact_policy,
      presence_policy,
      avatar_hash_raw_or_empty
  )
  signature = Ed25519.Sign(active_private_key, P)
  ```
  (`avatar_hash_raw_or_empty` is 0 bytes when `avatar_hash` is `null`, or 32 decoded bytes when present.)
* **Validation & freshness limits:** The directory verifies the session's current `credential_hash`, `signature`, monotonic `profile_revision` (exact replay at the same revision is idempotent; lower revision or divergent body at equal revision is rejected), and avatar staging validity (§2.2), commits atomically, and replies `profile_updated` echoing `request_id` and `profile`. Clients MUST verify `signature` under the target's verified `active_key` before displaying or trusting any profile, persist the highest seen `profile_revision` per `credential_hash`, and flag equivocation. Because signatures do not prevent a malicious directory from omitting updates or replaying an older revision for the same credential to a first-time viewer, clients independently enforce their own local contact and presence policy. Unlisting applies to subsequent queries and cannot recall previously cached data. Visibility never implies contact acceptance or IP disclosure.

#### Authenticated Discovery & Credential Retrieval (`WSS-03`–`WSS-06`)
All requests carry UUIDv4 `request_id`, echoed in the response (see Appendix B.1 for exact schemas):

* **`directory_list` (`WSS-03`):** Accepts optional `limit` (`1..100`, default `50`), optional opaque `cursor`, and optional `query` (max 64 UTF-8 bytes). Returns `directory_results` with `profiles` (signed profile snapshots of **`discoverable == true` accounts only**, sorted lexicographically by `username`, matching `username` or `display_name` case-insensitively when `query` is set) and `next_cursor` (string or `null`). Cursors MUST be bound to `(caller, query)` or validated as untrusted input. Never expose total counts of hidden accounts.
* **`user_lookup` (`WSS-04`):** Exact normalized `username` lookup. Returns `user_result` with `username`, `credential_hash`, `generation`, `revision`, `migrated` (boolean, §9), and `profile` (signed profile snapshot if `discoverable == true`, caller is owner, or caller is an accepted contact; **`null` for unlisted non-contacts**, omitting bio/display name/avatar). Never includes online presence or IP fields; returns error `not_found` if unknown.
* **`contacts_list` (`WSS-05`):** Paginated (`limit`, `cursor`) snapshot returning `contacts_result` with `contacts` (`{ "username", "root_key", "online" }` where `online` is `true`/`false` only when the peer's `presence_policy == "contacts"` and session is `[PRE-02]` ready, otherwise `null` when hidden) and `pending` (`{ "direction": "incoming" | "outgoing", "request": <signed contact_request> }`). Directory `root_key` entries are hints, not verified local pins. Paginates a combined deterministic ordering (`contacts` sorted by `username`, followed by `pending` sorted by `(username, request_id)`) over an immutable snapshot (or forces restart if invalidated).
* **`credential_get` (`WSS-06`):** Accepts `username`, optional `after_hash`, optional `include_migration` (boolean, default `false`), and optional `cursor`. Returns `credential_result` containing `username`, `checkpoint` (root-signed `(head_generation, 0)` credential), `credentials` (ordered active suffix entries, **max 64 entries per page**), `head_hash`, `head_generation`, `head_revision`, `next_cursor` (`null` at end), and optional `migration` header (§9, included **only** when `include_migration == true`; legacy rotation chains paginate separately via `migration_get`).
  * If `after_hash` matches a known credential in the *current* generation, `credentials` contains only revisions strictly after `after_hash` (alongside `checkpoint`). If `after_hash` is omitted, unknown, or from a superseded generation, `credentials` begins from revision `1` of the current generation; superseded historical generations are never returned.
  * `cursor` MUST bind `(caller, username, immutable head_hash)`; if `head_hash` changes mid-pagination, pagination MUST restart. Clients MUST verify chain completeness through `head_hash` and ancestry from any same-generation pin (§1.3).
  * For non-contacts (other than self), the directory MUST require a prior exact-name `user_lookup` on that session and strongly rate-limit `credential_get` (including when target `contact_policy == "nobody"`), as credential retrieval necessarily discloses `issued_at` and generation/revision metadata to authenticated exact-name callers. No secrecy of registered usernames from authenticated members is claimed.

### 2.2 Optional Small Avatars (`WSS-08`, `WSS-09`)

A directory MAY advertise `"avatars"` in `GET /version` `features` (or disable avatars entirely). No external/third-party image URL field exists anywhere in the protocol.

* **Format & hard bounds:** Static **WebP** image, at most **`128 x 128` pixels** and **`32,768` encoded bytes (32 KiB)**. Animated WebP, dimensions exceeding `128 x 128`, malformed RIFF/WebP containers, and non-essential metadata chunks (`EXIF`, `XMP`, `ICCP`) MUST be rejected.
* **Server & client validation (`[AVA-01]`):**
  * **`[AVA-01]`:** The directory MUST validate uploads using bounded, memory-safe structural parsing of RIFF / `VP8 ` / `VP8L` / `VP8X` headers, chunk lengths, even-byte RIFF padding, and declared canvas/frame dimensions **without** running a full pixel decoder — accepting only a single static frame with consistent dimensions `<= 128x128` and permitted image/alpha chunks (`VP8 `, `VP8L`, `VP8X`, `ALPH`).
  * Because structural header checks do not prove bitstream validity, clients MUST first verify `SHA-256(encoded_bytes) == profile.avatar_hash` (from a signature-verified `profile`), run the identical structural/dimension/chunk checks, and decode pixel data **only** inside a memory-safe WebP decoder or a resource-limited isolated sandbox with no network or unrestricted filesystem access. Reject any decoder error or post-decode pixel dimension mismatch; if no safe decoder is available, clients MUST disable avatar rendering.
* **Upload, atomic swap & access control:**
  * `avatar_put` (`WSS-08`) sends `{ "type": "avatar_put", "request_id", "image": "<base64-webp>" }` and returns `avatar_staged` with `avatar_hash`. Each account may hold at most **1 active avatar + 1 staged pending avatar** (staged TTL **10 minutes**).
  * A subsequent `profile_update` may reference the account's currently active `avatar_hash` (including across credential rotation/recovery re-signing), the currently staged `avatar_hash`, or `null`. On commit, the directory atomically promotes the staged avatar and deletes superseded avatar bytes.
  * `avatar_get` (`WSS-09`) takes `username` and `avatar_hash` and returns `avatar_result` (`avatar_hash`, `image`) over WSS (no unauthenticated HTTP hosting) **only** if the target's current signed profile references `avatar_hash` and the caller is the owner, an accepted contact, or an authenticated member viewing a `discoverable == true` profile. Clients MAY cache verified bytes by `avatar_hash`.
* **No automatic untrusted decoding (`[AVA-02]`):**
  * **`[AVA-02]`:** Clients MUST NOT automatically fetch or decode avatars from phonebook listings, search results, incoming contact requests, or any other non-contact views. Decoding (even of locally cached bytes) is permitted **only** for accepted contacts or upon an explicit per-profile user action. Avatars and public profiles are visible to the directory and are not end-to-end encrypted.

### 2.3 Registration Invitations

Operators configure `registration` as `"open"`, `"invite"`, or `"closed"`:
* **Token generation & storage:** Operator admin tooling (out of band, not a public wire endpoint) mints 32-byte cryptographically random single-use registration tokens (Base64 on wire), optionally bound to a specific `username`, with an explicit expiration timestamp (default **7 days**). The directory MUST store only `SHA-256(token_raw)` (never raw tokens), compare hashes in constant time, never log tokens, rate-limit invalid attempts, and consume the token atomically upon successful `POST /v0.2/register` (§1.4).
* **`"closed"` mode:** Rejects all new registrations (`403`), while permitting existing accounts to authenticate, rotate keys, and perform root recovery. Directory bans are enforced by operator policy and cannot be bypassed via root recovery.

### 2.4 Contact Invitations, Abuse Limits & Presence Policy

An account's `contact_policy` controls **new** incoming contact requests (existing mutually accepted contacts are unaffected):
* `"anyone"`: Any registered user on the directory who knows `username` may submit a signed `contact_request`.
* `"invite"`: Requires a valid cryptographic contact invitation proof (`[INV-01]`).
* `"nobody"`: Blocks all new incoming contact requests.

#### Proof-of-Possession Contact Invitations (`[INV-01]`, `WSS-10`, `WSS-11`)
* **`[INV-01]` Creation (`contact_invite_create`):**
  1. When Bob generates a contact invitation (if `"contact-invites"` is supported), Bob's client generates a random 32-byte `invite_seed` (used directly as an RFC 8032 Ed25519 seed, distinct from all account keys and other invites), derives `invite_pub` (32 bytes), and generates `invitation_id` (UUIDv4) and `expires_at` (default **24 hours**, maximum **7 days**), plus optional `sender_username` binding (recommended).
  2. Bob's client **durably records** `(invitation_id, invite_pub, expires_at, sender_username, unused)` locally *before* sending `contact_invite_create` (`{ "request_id", "invitation_id", "invite_pub", "expires_at", "sender_username" }`) to the directory (max **16 active invitations** per recipient).
  3. Bob shares `(origin, bob_username, bob_root_key, invitation_id, invite_seed)` with Alice **out of band**. **`invite_seed` MUST NEVER be transmitted to or logged by the directory.**
* **Revocation (`contact_invite_revoke`):** Bob marks `invitation_id` revoked locally *first*, then sends `contact_invite_revoke` (`WSS-11`, idempotent). On account recovery without a trusted local backup, all prior local invitations MUST be treated as revoked/unusable (never trust directory-only invitation records).
* **Redemption proof:** Alice resolves Bob's account, verifies Bob's `root_key` matches the out-of-band invitation context, derives `(invite_private, invite_pub)` from `invite_seed`, and computes:
  ```text
  I = SIGN_INPUT(
      "himeko-contact-invite-proof-v0.2",
      origin,
      request_id,
      sender_username,
      sender_credential_hash_raw,
      recipient_root_raw
  )
  invite_proof = Ed25519.Sign(invite_private, I)
  ```
  Alice erases `invite_seed` and `invite_private` immediately after signing `contact_request` (retaining the signed request bytes for idempotent transport retry). Both the directory and Bob independently verify `invite_proof` under the registered `invite_pub`, exact `invitation_id`, optional `sender_username` match, current `sender_credential_hash`, unexpired `expires_at` at initial submission, and single-use status. Bob consumes his local invitation record atomically when recording the incoming request. Because the directory sees only `invite_pub` and request-bound `invite_proof` (never `invite_seed`), a malicious directory cannot forge an invitation proof for a different sender (though anyone who steals `invite_seed` out of band can redeem an unbound invite). Queued requests MUST be accepted before **both** the invitation's `expires_at` and the request's pending TTL expire.

#### Uniform Anti-Oracle Responses & Harassment Quotas
* **Idempotency & uniform receipt (`contact_request_received`):** On `contact_request`, the directory first checks `(sender_root, recipient_root, request_id)` and the signed request body hash against bounded deduplication state **before** validating or consuming any invitation proof: an exact byte-equivalent signed replay returns the cached uniform `contact_request_received` even if the invitation is already spent, whereas reusing `request_id` with altered fields is rejected (`invalid_request`). New valid requests consume invitations atomically with queueing. For any well-formed authenticated submission, whether queued/forwarded **or silently discarded** because the target does not exist, blocked the sender, set `contact_policy = "nobody"`, or had an invalid/expired contact invitation, the directory MUST return the identical uniform `{ "type": "contact_request_received", "request_id": "..." }` (never claiming delivery and never using registration-only `invite_required` / `invalid_invite` error codes). Malformed, unauthenticated, or caller-rate-limited requests return generic caller errors independent of the target.
* **Pending request TTL & queue caps:** Pending requests retain a default **7-day TTL**, capped by default at **16 outstanding requests per sender**, **16 per recipient**, and **1 per ordered `(sender, recipient)` pair**, with per-sender submission budgets (recommended **10/hour** and **30/day** per account plus IP limits). Clients independently enforce their local `contact_policy` and local blocklist before surfacing incoming requests, and UIs MUST provide straightforward blocking and operator abuse reporting.

#### Presence Policy, Hidden Presence & Contact Removal (`WSS-14`)
* **Contact-only & hidden presence:** `peer_online` and `peer_offline` (`{ "type": "peer_online" | "peer_offline", "username": "..." }`) are sent **only** to mutually accepted contacts, and ONLY when the user is rendezvous-ready (`[PRE-02]`, §3.1.1) with `presence_policy == "contacts"`. When `presence_policy == "nobody"`, presence notifications are suppressed (`peer_offline` is sent on transition from `"contacts"` to `"nobody"`).
* **Rendezvous with hidden-presence contacts:** Hidden presence MUST NOT prevent accepted contacts from communicating. When `presence_policy == "nobody"`, accepted contacts initiate signed `prekey_get` intents (§3.1.1 `[PRE-03]`); on offline, refusal, or timeout, the directory returns a uniform `peer_unavailable` error. Clients with queued outbox messages for hidden-presence contacts SHOULD retry connection attempts with bounded exponential backoff rather than waiting for `peer_online`. Note that completing an intent or direct connection necessarily reveals reachability to that contact; hidden presence suppresses passive presence feeds, not network-level detectability.
* **Contact removal (`contact_remove`, `WSS-14`):** Sending `{ "type": "contact_remove", "request_id", "username" }` idempotently deletes the mutual directory contact record, cancels pending rendezvous/grants, revokes presence visibility, replies `contact_removed`, and notifies the removed peer (if online) via `peer_contact_removed`. Both clients MUST immediately tear down active QUIC sessions and cancel in-progress file transfers with that peer (while enforcing local blocklists independently, since a directory cannot forcibly sever an already-established direct UDP flow between cooperating peers).

### 2.5 First-Contact Flow & Signed Contact Messages (`WSS-12`, `WSS-13`)

First-time contact requests NEVER contain IP addresses or ICE candidates, preventing IP leakage to unaccepted strangers and avoiding stale NAT bindings while offline. Once mutually accepted and online, peers initiate a fresh confidential ICE rendezvous (§3).

* **`contact_request` (`WSS-12`):**
  * Wire fields: `type: "contact_request"`, `request_id` (UUIDv4), `to`, `timestamp` (uint64 string), `sender_credential_hash`, `recipient_root` (Base64 32B), `invitation_id` (UUIDv4 string or `null`), `invite_pub` (Base64 32B or `null`), `invite_proof` (Base64 64B or `null`), `signature` (Base64 64B). Forwarded event to recipient preserves every signed field verbatim and adds `from`.
  * The invitation triple `(invitation_id, invite_pub, invite_proof)` MUST be either **all `null`** (encoded as three zero-length `LP("")` fields in `SIGN_INPUT`) or **all non-null**; partially populated triples are invalid.
  * Signing input (signed by sender's current `active_key`):
    ```text
    SIGN_INPUT(
        "himeko-contact-req-v0.2",
        origin,
        request_id,
        sender_username,
        recipient_username,
        uint64(timestamp),
        sender_credential_hash_raw,
        recipient_root_raw,
        invitation_id_or_empty,
        invite_pub_raw_or_empty,
        invite_proof_raw_or_empty
    )
    ```
* **`contact_accept` & `contact_reject` (`WSS-13`):**
  * Wire fields: `type` (`"contact_accept"` or `"contact_reject"`), `request_id` (echoing the original `contact_request.request_id`), `to` (original requester), `timestamp` (uint64 string), `responder_credential_hash`, `requester_root` (Base64 32B), `signature` (Base64 64B). Directory returns `contact_response_received` (`request_id`) and forwards/queues the exact signed object (adding `from`) for the requester; on valid `contact_accept`, the directory records the mutual contact relationship.
  * Signing input (signed by responder's current `active_key`):
    ```text
    SIGN_INPUT(
        "himeko-contact-accept-v0.2",   # or "himeko-contact-reject-v0.2"
        origin,
        request_id,
        responder_username,
        requester_username,
        uint64(timestamp),
        responder_credential_hash_raw,
        requester_root_raw
    )
    ```
* **Freshness, rotation & pinning rules:**
  * Directory rejects initial submissions whose `timestamp` lies outside `±60s` of server clock. Queued requests/responses delivered later (>60s) remain valid up to their pending TTL provided their original signature and `sender_credential_hash` remain current.
  * If a requester rotates or recovers their `active_key` while a `contact_request` is still pending, the stale-key request MUST NOT be accepted; the requester MUST issue a new `contact_request` with a fresh `request_id` (and fresh contact invitation if required). Exact transport replays must preserve identical signed bytes and original `timestamp`.
  * Clients pin `(origin, peer_username, peer_root_key, peer_credential_head, min_version="0.2")` **only** after explicit local user acceptance (or verification of `contact_accept` against the previously initiated target root) — NEVER treat directory `contacts_list` membership alone as cryptographic consent.

---

## 3. Confidential Rendezvous & NAT Traversal

Himeko uses **ICE (RFC 8445)** signaled over `/v0.2/ws` to discover working UDP paths, run authenticated STUN connectivity checks, discover peer-reflexive addresses, and nominate an authenticated transport tuple before starting QUIC (§4). All ICE candidate payloads are end-to-end encrypted between accepted contacts using **HPKE** (§3.1) so the directory cannot harvest LAN/mapped/IPv6/relay candidates or forge STUN checks.

### 3.1 Sealed ICE Signaling

* **HPKE cipher suite (RFC 9180 Base Mode):**
  * KEM: `DHKEM(X25519, HKDF-SHA256)` (`0x0020`)
  * KDF: `HKDF-SHA256` (`0x0001`)
  * AEAD: `ChaCha20Poly1305` (`0x0003`)
  * Offers encrypt to the recipient's short-lived signed X25519 signaling prekey (§3.1.1); answers encrypt to a fresh single-offer ephemeral X25519 `answer_key` carried inside the encrypted offer (§3.1.2). Every newly generated envelope MUST perform a fresh HPKE encapsulation with **at most one `Seal`/`Open` operation per HPKE context** (retransmissions resend the exact cached outer bytes; never reuse an HPKE context on new plaintext). Use audited HPKE implementations.

#### Candidate Gathering & Single-Socket UDP Architecture
Each client binds a single local UDP socket per endpoint/session (shared across STUN/ICE, optional TURN, and QUIC) and gathers candidates:

| `kind` | Description & Policy |
| :--- | :--- |
| `"host"` | Local interface IP (IPv6 and/or IPv4) and UDP port. Globally reachable unicast by default (§3.1.3), preferring RFC 8981 temporary IPv6 addresses where available. Clients SHOULD provide a privacy toggle to omit `"host"` candidates, and RFC 1918 / IPv6 ULA LAN candidates require explicit local LAN opt-in (§3.1.3). |
| `"mapped"` | External public IP:port mapped via UPnP / NAT-PMP / PCP. Clients MUST request a finite lease (e.g., `300–3600s`), renew at half-lifetime while active, and release on exit. |
| `"srflx"` | Server-reflexive public IP:port discovered via STUN (RFC 5389). |
| `"relay"` | Relayed public UDP IP:port allocated via TURN over UDP (RFC 8656) per §3.2. Permitted **only** in `"fallback"` mode offers/answers; prohibited in `"direct"` and `"upgrade"` modes. |

Each candidate JSON object contains:
```json
{ "kind": "srflx", "ip": "198.51.100.10", "port": 49152, "priority": 1686052607, "foundation": "2" }
```
*(Note: `203.0.113.0/24` and `198.51.100.0/24` are RFC 5737 documentation ranges permitted only in isolated tests per §3.1.3; production candidates carry global unicast IPs.)* Clients MUST support IPv6 and prioritize direct IPv6 candidate pairs alongside RFC 8445 priority rules.

#### 3.1.1 Signed Signaling Prekeys, Readiness & Target-Mediated Intents (`WSS-15`–`WSS-17`)

1. **Publishing prekeys (`prekey_put`, `WSS-15`):**
   * Upon WSS authentication, the client generates a fresh X25519 keypair and UUIDv4 `prekey_id`, installs the private key locally in volatile memory **first**, and publishes `prekey_put` (`request_id`, `prekey`) where `prekey` contains `username`, `credential_hash`, `prekey_id`, `public_key` (Base64 32B), `not_before` (uint64 string), `expires_at` (uint64 string), and `signature`:
     ```text
     K = SIGN_INPUT(
         "himeko-signaling-prekey-v1",
         origin,
         username,
         credential_hash_raw,
         prekey_id,
         public_key_raw,
         uint64(not_before),
         uint64(expires_at)
     )
     signature   = Ed25519.Sign(active_private_key, K)
     prekey_hash = SHA-256(K)
     ```
   * **Lifetime & rotation rules:** Maximum lifetime is **900 seconds** (`expires_at > now` and `expires_at - not_before <= 900`); while connected, clients publish a replacement **at least 120 seconds before expiry**.
   * **Server validation & reconnect semantics:** Directory verifies current session `credential_hash`, canonical X25519 key & uniqueness, `signature`, `not_before` within `±60s` of server clock on new publication, and monotonic `not_before` within a WSS session (exact replay idempotent; lower timestamp or equal timestamp with different body rejected). Opening a new authenticated WSS session starts a fresh publication namespace, invalidates the superseded session and all its public prekeys, and permits **one immediate publication** independent of the prior session's 120s replacement interval (subject to login/global burst limits); subsequent in-session replacements are rate-limited to **at most 1 per 120s**. Directory replies `prekey_updated` (`request_id`, `prekey_id`, `prekey_hash`) and retains the current prekey plus the immediately previous unexpired prekey from the *same* session for at most **120 seconds** after replacement.
   * **Volatile private key hygiene & lifecycle (`[PRE-01]`):** Clients MUST NEVER persist or back up private signaling prekeys to disk, MUST erase all private prekeys on logout, WSS disconnect, or credential change (best effort), and while connected retain at most **3** recent private prekeys (accepting already-routed offers up to `expires_at + 120s`).
     * **`[PRE-01]`:** The directory MUST immediately clear all public prekeys, readiness state, and pending prekey grants upon WSS disconnect, WSS session supersession, or credential replacement. Expiration of a prekey invalidates its grants; expiration of the current prekey without a valid replacement clears session readiness. Ordinary in-session prekey rotation preserves the immediately preceding unexpired key and its active grants only for the 120-second grace window. Signed prekey objects never prove live online status beyond their expiry.
2. **Rendezvous readiness predicate (`[PRE-02]`):**
   * **`[PRE-02]`:** A WSS session is **rendezvous-ready** if and only if it is authenticated to the account's current `credential_hash` **AND** both (a) a valid current signed `profile` (§2.1) and (b) a valid unexpired current `prekey` are installed. Directory recomputes readiness on every relevant transition (auth, `profile_update`, `prekey_put`, prekey expiry, WSS disconnect, credential replacement). Emit `peer_online` **exclusively** on transition into `(ready && presence_policy == "contacts")`, and `peer_offline` on leaving that state (including changing `presence_policy` to `"nobody"`). `auth_ok.online_contacts` and `contacts_list` use this exact same predicate. A visibility-only `profile_update` does not require rotating prekeys, though switching `presence_policy` to `"nobody"` revokes outstanding passive grants (already-forwarded offers may finish per local policy).
3. **Target-mediated signed rendezvous intents (`[PRE-03]`, `prekey_get` / `prekey_request` / `prekey_reply` / `prekey_result`):**
   * **`[PRE-03]`:** `prekey_get` (`WSS-16`) is an active, signed connection intent — **never** a passive cache lookup — used identically for both visible and hidden contacts. Only a genuine, bounded connection attempt may emit an intent:
     * Wire fields (`prekey_get`): `request_id` (UUIDv4), `session_id` (UUIDv4 of the intended `connect_offer`), `to`, `timestamp`, `sender_credential_hash`, `recipient_credential_hash`, `signature` (directory attaches `from` when forwarding as `prekey_request`):
       ```text
       Q = SIGN_INPUT(
           "himeko-prekey-request-v0.2",
           origin,
           request_id,
           session_id,
           from,
           to,
           uint64(timestamp),
           sender_credential_hash_raw,
           recipient_credential_hash_raw
       )
       ```
     * Directory verifies both credential heads are current, mutual contact status, `timestamp` within `±60s`, `signature`, replay cache, and rate limits (**max 1 pending intent per ordered pair**, default **6/min per `(sender, recipient)`** and **30/min per account**).
     * The directory MUST NEVER serve a cached prekey on its own: it forwards `prekey_request` to the rendezvous-ready target session and waits up to **5 seconds** for an authenticated `prekey_reply` (`WSS-17`) from that active target session.
     * Target verifies pinned sender root, both current credential heads, local consent/blocklist, logs an observable (rate-limited) connection-attempt event, and either declines silently or replies with `prekey_reply` (`request_id`, `session_id`, `to`, current signed `prekey`, and `signature` by target's `active_key`):
       ```text
       SIGN_INPUT("himeko-prekey-reply-v0.2", Q, prekey_hash_raw)
       ```
     * Directory validates the reply, records a **single-offer grant** bound to `(requester, recipient, sender_head, recipient_head, session_id, prekey_hash)` with TTL **`min(30s, prekey.expires_at)`**, and returns `prekey_result` (`request_id`, `session_id`, `prekey`, `reply_signature`) to the requester. Exact replay of a recent `prekey_get` returns the cached result without re-notifying the target.
     * Requester verifies both `prekey.signature` and `reply_signature`, session binding, credential head, and expiry. Because `reply_signature` is freshly signed over `Q`, a reconnected target can legitimately authorize an equal-timestamp replacement prekey across WSS sessions (clients MUST still reject *lower* `not_before` timestamps than previously observed for that credential unless following a verified credential change or explicit user-warned clock correction).
     * If the target is offline, not ready, declines, or times out after 5s, the directory returns uniform error `peer_unavailable` with no negative status detail. No unauthenticated or non-contact caller may request prekeys.

#### 3.1.2 Sealed Offer, Sealed Answer & Signed Rejection (`WSS-18`, `WSS-19`)

* **Outer envelope (`connect_offer` & `connect_answer`, `WSS-18`):**
  * JSON fields: `type` (`"connect_offer"` or `"connect_answer"`), `session_id` (UUIDv4), `from`, `to`, `timestamp` (uint64 string), `sender_credential_hash`, `recipient_credential_hash`, `key_ref` (64-char hex: recipient `prekey_hash` for `connect_offer`; `offer_hash` for `connect_answer`), `enc` (Base64 32B X25519 HPKE KEM output), `ciphertext` (Base64), `signature` (Base64 64B). Maximum outer WSS frame size for sealed ICE envelopes is **32 KiB**.
  * Cryptographic construction:
    ```text
    A = SIGN_INPUT(
        "himeko-sealed-ice-v0.2",
        origin,
        type,
        session_id,
        from,
        to,
        uint64(timestamp),
        sender_credential_hash_raw,
        recipient_credential_hash_raw,
        key_ref_raw
    )
    info = UTF8("himeko-hpke-ice-v0.2")
    (enc, ciphertext) = HPKE.SealBase(target_x25519_pubkey, info, A, padded_plaintext)
    signature         = Ed25519.Sign(sender_active_private_key, SIGN_INPUT(A, enc_raw, ciphertext_raw))
    offer_hash        = SHA-256(SIGN_INPUT(A, enc_raw, ciphertext_raw))   # computed for connect_offer
    ```
* **Inner plaintext JSON & bucket padding:**
  * **`connect_offer` plaintext JSON:**
    ```json
    {
      "ice_ufrag": "a1b2c3d4",
      "ice_pwd": "<>=22-char-random-ice-token>",
      "candidates": [ ... ],
      "answer_key": "<base64-32B-fresh-x25519-pubkey>",
      "mode": "direct",
      "replaces": null
    }
    ```
    * `mode` is `"direct"` (`replaces` MUST be `null`), `"fallback"` (`replaces` = failed direct `session_id` UUID), or `"upgrade"` (`replaces` = live relayed `session_id` UUID).
    * `answer_key` is a single-offer ephemeral X25519 public key; the offerer retains its private scalar strictly until a valid `connect_answer` is decrypted (and cached), or rejection/cancellation/timeout (**maximum 120 seconds**), then erases it permanently. Never reuse `answer_key` or `ice_ufrag`/`ice_pwd` across offers.
  * **`connect_answer` plaintext JSON:**
    ```json
    {
      "ice_ufrag": "e5f6g7h8",
      "ice_pwd": "<>=22-char-random-ice-token>",
      "candidates": [ ... ]
    }
    ```
    encrypted via `HPKE.SealBase` to the offer's `answer_key` with `key_ref = offer_hash`.
  * **Candidate count & power-of-two bucket padding:** At most **32 candidates** per message; serialized inner UTF-8 JSON MUST NOT exceed **16,380 bytes**. Construct `padded_plaintext = uint32_be(len(json_bytes)) || json_bytes || zero_padding` padded to the **smallest fitting bucket** in `{ 1024, 2048, 4096, 8192, 16384 }` bytes (so `ciphertext` is exactly `bucket + 16` bytes including the 16-byte ChaCha20Poly1305 tag, and `enc` is 32 bytes). On `HPKE.OpenBase`, receivers MUST verify `ciphertext` matches a valid bucket size, `json_length <= bucket - 4`, every trailing pad byte is `0x00`, and **the smallest fitting bucket was selected** (rejecting over-padded payloads).
* **Routing, verification, replay cache & `stale_prekey`:**
  * Directory verifies current `sender_credential_hash`, `signature`, mutual contact status, current `recipient_credential_hash`, `timestamp` within `±60s`, envelope sizes, and (for `connect_offer`) a valid unexpired single-offer grant matching `(from, to, session_id, key_ref)` whose prekey is either current or within its 120s in-session replacement grace window, then forwards the exact envelope without decrypting. If a previously granted prekey became unusable (e.g., target reconnected or prekey expired before offer arrival), the directory returns `{ "type": "signaling_error", "session_id": "...", "code": "stale_prekey" }` **only** to that authorized grant holder without revealing target online state; the caller starts over with a fresh `session_id` and `prekey_get` (never resealing the old `session_id`).
  * Peers independently verify accepted local contact status, `to == self`, `timestamp` (`±60s` on first receipt), both credential heads against pinned roots, `signature`, session state, and `key_ref` **before** calling `HPKE.OpenBase`. If an envelope carries an unknown `sender_credential_hash`, trigger a bounded `credential_get` refresh; if validly signed under a chain anchored to the pinned root that disagrees with pinned ancestry/head, abort rendezvous and flag potential equivocation/stale state. Invalid or non-contact envelopes MUST NEVER trigger UDP packets, and ICE secrets MUST NOT appear in logs or error frames.
  * **Replay & mutation rules:** Reject any altered envelope reusing an already-seen `(sender_root, session_id, type)`. Cache the accepted envelope digest and exact outbound `connect_answer` or `connect_reject` for at least **120 seconds** (and while the session remains active); an exact byte-identical replay within the cache returns the cached response without new allocations, decryption, or ICE checks, while duplicate incoming responses are ignored. Bound per-peer cache slots and reject new attempts on exhaustion rather than evicting live entries. Pending rendezvous attempts time out after **30 seconds** total (including setup).
* **Signed rejection (`connect_reject`, `WSS-19`):**
  * Carries no candidates or network addresses: `type: "connect_reject"`, `session_id`, `from` (rejector), `to`, `timestamp`, `reason` (`"busy"`, `"declined"`, `"policy"`, `"unsupported"`, or `"no_viable_path"`), `sender_credential_hash` (belongs to `from`), `recipient_credential_hash` (belongs to `to`), and `signature`:
    ```text
    SIGN_INPUT(
        "himeko-reject-v0.2",
        origin,
        session_id,
        from,
        to,
        uint64(timestamp),
        reason,
        sender_credential_hash_raw,
        recipient_credential_hash_raw
    )
    ```
  * An authenticated `connect_reject` arriving *after* a QUIC session is already established MUST NOT tear down the live QUIC connection.
* **Simultaneous offer resolution (Glare handling):**
  * If Alice has an in-flight `connect_offer` (`session_A`) to Bob and receives a verified `connect_offer` (`session_B`) from Bob before `session_A` is answered:
    1. Compare the two peers' **raw 32-byte recovery `root_key`s** using unsigned lexicographical byte comparison (NOT Base64 strings, and NOT `active_key`s; `root_key`s MUST differ).
    2. The peer with the **greater raw `root_key`** owns the **winning `session_id`**. (Note: root-key grinding can bias glare role selection, which grants ICE controller / QUIC client role only and confers zero authentication privilege.)
    3. Both peers immediately cancel the losing `session_id` (erasing its ephemeral keys, ICE state, and timers) and proceed exclusively with the winning offer (the losing offerer sends a `connect_answer` for the winning `session_id`).
  * The winning offerer acts as the **ICE controlling agent** and **QUIC client**; the answerer acts as the **ICE controlled agent** and **QUIC server**.

#### 3.1.3 Network Checks, Candidate Address Policy & Rate Limits

* **Strict IP parsing & special-purpose denylist:**
  * Parse all candidate `ip` strings strictly as canonical numeric IPv4 or IPv6 addresses to binary representation before validation or comparison — reject DNS hostnames, IPv6 zone indices (`%eth0`), and non-canonical/octal/shorthand IPv4 forms.
  * By default, permit **only globally reachable unicast IPv4 and IPv6 addresses** per the IANA IPv4 and IPv6 Special-Purpose Address Registries.
  * Unconditionally reject:
    * Unspecified (`0.0.0.0/8`, `::/128`), broadcast (`255.255.255.255`), multicast (`224.0.0.0/4`, `ff00::/8`), loopback (`127.0.0.0/8`, `::1/128`), and link-local (`169.254.0.0/16`, `fe80::/10`).
    * Carrier-Grade NAT (`100.64.0.0/10`), cloud/instance metadata endpoints, benchmarking (`198.18.0.0/15`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), future/reserved (`240.0.0.0/4`), and non-forwardable ranges.
    * Remote IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) and NAT64 translation prefixes (including well-known `64:ff9b::/96`, local-use `64:ff9b:1::/48`, and any locally configured translation prefixes unless a future explicit policy enables them).
  * **Scoped exceptions:**
    * An explicit user LAN opt-in MAY permit RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and IPv6 ULA (`fc00::/7`) **solely** for `"host"` candidates residing on locally attached permitted subnets — NEVER for `"relay"` targets, loopback, link-local, or metadata addresses.
    * Loopback and RFC 5737 / RFC 3849 documentation addresses MAY be enabled **only** under an explicit isolated test configuration flag.
  * Apply the **exact same address policy** to discovered peer-reflexive (`prflx`) addresses and every actual outgoing UDP destination. Never send arbitrary QUIC probes to unvalidated remote addresses.
* **IPv6 privacy & grammar validation:** Prefer RFC 8981 temporary IPv6 addresses for `"host"` candidates when available (never claim temporary interface IDs hide the `/64` network prefix or provide anonymity). Validate `1 <= port <= 65535`, RFC 8445 `foundation`, `priority`, `ice_ufrag`/`ice_pwd` grammar and minimum lengths, and valid `kind`, rejecting duplicate candidates.
* **Paced authenticated STUN checks & budgets:**
  * Begin HMAC-SHA1 authenticated STUN connectivity checks (RFC 8445) **only** after both signed envelopes and local user/contact consent are verified. Unauthenticated inbound STUN packets MUST NEVER allocate state or trigger outbound datagrams to unverified addresses.
  * Enforce strict check budgets: **at most 20 outgoing connectivity-check datagrams/sec and 400 total checks per session** (including retransmissions and triggered checks), **at most 120 outgoing check datagrams/sec globally**, and bounded concurrent rendezvous (**default max 2 per peer** including upgrade, **16 globally**).
  * Check timeouts: **10 seconds** for `"direct"` and `"upgrade"` modes; **15 seconds** for `"fallback"` mode. Immediately halt checks on canceled/superseded sessions.

### 3.2 Optional TURN Relay Fallback & Live Direct Upgrade (`WSS-20`, `WSS-21`)

To support peers behind incompatible symmetric NATs without routing traffic through the directory server, Himeko v0.2 supports optional **TURN over UDP (RFC 8656)** operated independently of the directory (TCP/TLS TURN for UDP-blocked networks is deferred).

* **TURN discovery & ephemeral credentials (`WSS-20`, `WSS-21`):**
  * Authenticated `relay_config` (`request_id`) returns `relay_config_result` containing `servers` (list of `{ "url": "turn:host:port?transport=udp", "realm": "..." }`) and `credentials_available` (boolean). Clients/operators MAY also configure trusted local TURN servers directly.
  * Authenticated `relay_credentials` (`request_id`, `url`) returns `relay_credentials_result` (`url`, `username`, `password`, `expires_at`). Credential issuance (e.g., TURN REST shared-secret HMAC) MUST use random opaque per-allocation usernames rather than Himeko account names (note: the directory can still correlate credential issuance timing), MUST run over TLS, MUST enforce per-account and global issuance/bandwidth quotas, and MUST NEVER share TURN credentials with peers. No open relays are permitted.

#### Relay Fallback & Direct Upgrade State Machine (see also Appendix C.2 `ICE-05`–`ICE-09`)
1. **Direct attempt first (`mode = "direct"`):**
   * `"direct"` offers and answers MUST NOT include `"relay"` candidates. Run direct ICE for up to **10 seconds**. On regular nomination, start QUIC (§4).
   * If direct checks fail/exhaust, the **controlled** peer sends signed `connect_reject(reason = "no_viable_path")` and retains the failed `session_id` reference for up to **15 seconds** awaiting either a `"fallback"` offer or a terminal rejection from the controller.
   * **Only the controlling offerer** may initiate `"fallback"` (upon its own direct timeout or receipt of the controlled peer's `no_viable_path`). If the controller's local policy forbids all relay use, it MUST immediately send signed `connect_reject(reason = "policy")` referencing the failed direct `session_id` so both peers terminate immediately without waiting 15s (a controller-sent `no_viable_path` is likewise terminal). Never trigger fallback on `"declined"`, `"busy"`, or credential failures.
2. **Bounded fallback (`mode = "fallback"`):**
   * Controller sends **at most one** `"fallback"` offer per failed direct session, using a fresh `session_id`, fresh `prekey_get` grant, fresh `answer_key` and ICE credentials, and `replaces = <failed_direct_session_id>`.
   * Each peer independently includes `"relay"` candidates if locally allowed/configured (or direct candidates only if disabled; a **single-sided** TURN allocation on either offerer or answerer suffices!). Neither peer may traverse even a *remote* `"relay"` candidate if its own user policy explicitly forbids relay traffic.
   * Run ICE for up to **15 seconds**, preferring working direct pairs over relayed pairs. If neither peer supplies an allowed relay candidate or checks fail, terminate and surface `no_viable_path` (or `relay_unavailable` locally if TURN was configured but allocation failed) — clearly distinguished from `peer_offline`. Any subsequent retry MUST start over as a fresh `"direct"` attempt with bounded backoff.
3. **Live direct upgrade (`mode = "upgrade"`):**
   * While a relayed QUIC session is active, either peer MAY initiate an `"upgrade"` offer (`replaces = <relayed_session_id>`, **direct candidates only**, max 1 concurrent upgrade per peer and default max 1/minute, using §3.1.2 glare rules).
   * Both peers permit a second concurrent QUIC connection for the same pinned root **solely** for an authenticated upgrade referencing the active relayed session. If the upgrade ICE/QUIC handshake fails, keep the existing relayed session uninterrupted.
   * Once the new direct connection completes mTLS, `HELLO`, and `CHAT_OPEN`, **freeze new application writes** on the old relayed session, **drain in-flight ACKs for up to 5 seconds** (keeping a single outbox scheduler per peer so two active outboxes never run simultaneously; late ACKs remain idempotent), pause/resume active file transfers and retry remaining unacknowledged outbox messages on the new session (§4.2, §5.3), and close the old connection with QUIC application error `0x0105 SESSION_SUPERSEDED`. No in-place QUIC `PATH_CHALLENGE` active migration across un-nominated paths is used in v0.2.

#### UDP Socket Demultiplexing (TURN + STUN/ICE + QUIC) & TURN Security
Because TURN, STUN/ICE, and QUIC share the bound local UDP socket, incoming UDP datagrams MUST be dispatched in two ordered stages:

1. **Stage 1 — Authenticated TURN Source Demultiplexing:**
   * Check whether the datagram's outer `(source_ip, source_port, local_socket)` matches an **active authenticated TURN server association**. If so, validate and decapsulate TURN control responses, `Data` indications, or `ChannelData` frames in the TURN client, and pass the inner payload along with `(relayed_peer_addr, local_allocation_context)` to Stage 2.
   * Packets from any non-TURN source are processed directly in Stage 2 as direct UDP traffic; implementations MUST NEVER trust TURN-encapsulated peer source addresses from unauthenticated sources.
2. **Stage 2 — First-Byte STUN / QUIC Demultiplexing (RFC 7983 / RFC 9000):**
   * Inspect the first byte `b0` of the (direct or TURN-decapsulated) UDP payload:
     * `0x00 <= b0 <= 0x03`: Route to the **STUN/ICE** agent.
     * `(b0 & 0x40) != 0` (QUIC fixed bit set): Route to the **pre-TLS QUIC Initial admission gate (`[QUIC-01]`)** and QUIC endpoint (§4).
     * Any other byte value: Drop silently.

* **TURN lifecycle & MTU:** Default TURN allocation lifetime is **600s** (honor server-granted lifetime), permissions **300s**, and `ChannelBind` **600s**; renew via `Refresh`, `CreatePermission`, and `ChannelBind` at roughly half-lifetime with random jitter (explicitly renewing permissions alongside active channel bindings). Use `ChannelData` after nomination where supported to reduce framing overhead, and account for TURN encapsulation overhead so paths carry QUIC's `>= 1200`-byte `Initial` UDP payload within path MTU. Relays never terminate peer TLS.
* **Mandatory TURN SSRF / Egress Denylist:** TURN operators MUST block `CreatePermission`, `ChannelBind`, allocation on restricted local interfaces, and actual packet forwarding toward all special-purpose/non-global ranges in §3.1.3 — **including RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) and IPv6 ULA (`fc00::/7`) with NO LAN exceptions on public relays**, loopback, link-local, CGNAT, multicast, broadcast, cloud metadata, IPv4-mapped IPv6, NAT64 prefixes, and operator internal/management networks — backed by OS/network egress firewall rules as defense in depth. Clients MUST also validate remote `"relay"` candidate IPs against §3.1.3. Users MAY configure relay bandwidth budgets or disable relays completely.

---

## 4. Peer-to-Peer QUIC Wire Protocol

### 4.0 Transport, Pre-TLS Admission Gate, Certificates & Framing

* **Transport & ALPN:** QUIC v1 (RFC 9000) with TLS 1.3 (RFC 9001) over UDP, negotiating ALPN **`himeko/0.2`**. Silent fallback to `himeko/0.1` is forbidden (§0.1).
* **No 0-RTT, No Resumption, No Active Migration:**
  * Endpoints MUST NOT issue or accept TLS 1.3 session tickets, PSK session resumption, or QUIC 0-RTT early data.
  * Endpoints MUST advertise the `disable_active_migration` QUIC transport parameter and reject un-nominated path changes (permitting only RFC 9000 path validation on the authorized nominated path; network interface changes require a fresh ICE rendezvous).
* **Keep-alive:** Transport liveness is maintained via QUIC idle timeouts (recommended `max_idle_timeout = 30s`) and QUIC `PING` frames; no application-layer `PING`/`PONG` frame is defined.
* **Pre-TLS QUIC Initial Admission Gate (`[QUIC-01]`):**
  * To prevent unsolicited Internet scanners from probing mapped/public UDP ports, harvesting Ed25519 identity certificates, or triggering expensive TLS handshakes, the QUIC server MUST gate incoming new QUIC `Initial` packets at the UDP socket/dispatcher layer **before handing packets to TLS/QUIC handshake processing**.
  * **`[QUIC-01]` Regular ICE nomination ordering:** Use regular ICE nomination (RFC 8445 §8.1.1). The **controlled** ICE agent MUST install the exact admission tuple `(local_socket_or_turn_allocation, remote_ip, remote_port, expected_peer_credential, session_id)` **before** transmitting the authenticated STUN `Binding` success response to the controller's `USE-CANDIDATE` check; the **controlling** agent MUST NOT transmit its QUIC `Initial` packet until it receives and verifies that STUN success response. Retransmitted `USE-CANDIDATE` checks are idempotent.
  * Unknown source tuples MUST be dropped silently before TLS (disclosing no certificate). Admission entries expire **10 seconds** after nomination, admit retransmissions solely for that bound `session_id`, and enforce a bounded pending-handshake cap.
  * **QUIC `Retry`:** Servers SHOULD issue QUIC `Retry` packets (including over TURN paths) using compact, short-lived, authenticated address-bound tokens unless recent authenticated ICE nomination already proved return-routability on that exact tuple and strict handshake/anti-amplification caps are enforced (budgeting `Initial` + TURN framing within path MTU). Never run an unconditional certificate-serving QUIC listener on mapped/public ports.
* **Mutual TLS (mTLS) with Self-Signed Ed25519 X.509 Certificates:**
  * Both QUIC client and QUIC server MUST present a self-signed X.509 v3 certificate carrying their **current `active_key`** Ed25519 public key in `SubjectPublicKeyInfo` (SPKI), proving possession of the corresponding private key via TLS 1.3 `CertificateVerify`.
  * Peers MUST skip CA chain validation and MUST **ignore `notBefore` / `notAfter` validity dates** (so certificates do not fail unexpectedly due to validity windows).
  * Both peers extract the raw 32-byte Ed25519 public key from the peer certificate's SPKI, validate it under §1.1, and verify an **exact byte-for-byte match** against the current `active_key` of the **specific pinned contact bound to that admitted ICE `session_id`**. Even a valid certificate belonging to a *different* accepted contact MUST abort the TLS handshake immediately.
* **QUIC Stream Concurrency & Startup Deadlines:**
  * Initial peer-initiated bidirectional stream limit (`initial_max_streams_bidi`): **`2` at the QUIC server** (Control + Chat) and **`0` at the QUIC client** (only the client opens Control and Chat streams).
  * Initial peer-initiated unidirectional stream limit (`initial_max_streams_uni`): default **`4` per endpoint** when `"files"` is supported (`0` if file transfers are disabled/unnegotiated).
  * Enforce a **10-second deadline** on stream-type header reads and session startup (`HELLO` + `CHAT_OPEN`); never allocate unbounded buffers prior to reading the stream header.

#### Stream Architecture & Deadlock-Free Startup
Do **not** hardcode QUIC stream IDs. Every peer-initiated QUIC stream begins with a **1-byte stream-type header** written immediately upon opening the stream:

| Stream Type Byte | Channel | Direction | Initiator | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | **Control** | Bidirectional | QUIC Client | `HELLO` session negotiation (§4.1) and file transfer signaling (§5.1) |
| `0x02` | **Chat** | Bidirectional | QUIC Client | Ordered text messages, delivery/read receipts, typing indicators (§4.2) |
| `0x03` | **File Transfer** | Unidirectional | Either (requires `"files"`) | 25-byte binary header (`0x03` + UUID + offset) followed by raw file bytes (§5.2) |

* Opening duplicate Control (`0x01`) or Chat (`0x02`) streams on one connection, opening a `0x03` stream when `"files"` was not negotiated in `HELLO`, or sending an unknown stream-type byte MUST close the connection immediately with `0x0101 PROTOCOL_ERROR`.

**Deadlock-Free Session Startup Sequence:**
1. After QUIC mTLS completes, the **QUIC client** opens a bidirectional stream, writes `0x01` (Control), and sends its `0x01 HELLO` frame (§4.1).
2. The **QUIC server** reads `0x01` and the client's `HELLO`, verifies `session_id` and credential-head consistency, selects a mutually supported encoding, and replies with its `0x01 HELLO` frame on the Control stream.
3. Immediately after validating the server's `HELLO`, the **QUIC client** opens a second bidirectional stream, writes `0x02` (Chat), and immediately sends a `0x10 CHAT_OPEN` frame (`{}`). Writing `0x02` + `CHAT_OPEN` ensures the QUIC server observes the Chat stream on the wire immediately (RFC 9000 §2) and can flush its queued outbox even when the client has no outgoing chat messages.

#### Binary Framing Format (Control `0x01` & Chat `0x02` Streams)
After the leading 1-byte stream-type header, all messages on the Control (`0x01`) and Chat (`0x02`) streams use a 5-byte length-prefixed frame:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   type (u8)   |                  length (u32,                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   big-endian) |             payload (length bytes) ...        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

* **`type`** (`uint8`, 1 byte): Frame type identifier.
* **`length`** (`uint32_be`, 4 bytes): Byte length of **`payload` only** (excluding the 5-byte header).
* **`payload`** (`length` bytes): Encoded with the negotiated serializer (UTF-8 JSON in v0.2, obeying §0.2 strict JSON rules).
* **Maximum payload size:** **`65,536` bytes (64 KiB)** for all Control and Chat frames (total frame up to `65,541` bytes). Receivers MUST verify `length <= 65536` **before** allocating a payload buffer; if `length > 65536`, close the connection immediately with `0x0103 FRAME_TOO_LARGE`.
* **Malformed payloads:** Invalid UTF-8, duplicate JSON keys, invalid field types, or missing required fields MUST close the connection immediately with `0x0101 PROTOCOL_ERROR`.
* **Unknown frame types (Forward Compatibility):**
  * `0x00`–`0x7F` (**Critical range**): Unknown frame types MUST close the connection with `0x0104 UNSUPPORTED_FRAME`.
  * `0x80`–`0xFF` (**Optional / ignorable extension range**): Receivers MUST verify `length <= 65536`, read and discard `length` bytes, and continue.

#### Connection Close & QUIC Application Error Codes
Himeko uses QUIC `CONNECTION_CLOSE` (frame type `0x1d`) with an application error code and an optional short UTF-8 reason phrase (never application-layer `BYE`/`ERROR` frames):

| Code | Name | Meaning |
| :--- | :--- | :--- |
| `0x0000` | `NORMAL_CLOSE` | Graceful user or session disconnect |
| `0x0101` | `PROTOCOL_ERROR` | Malformed JSON, duplicate/unnegotiated stream, `HELLO` mismatch, invalid `sender_root`, ID/seq conflict |
| `0x0102` | `INCOMPATIBLE_ENCODING` | No mutually supported payload serializer in `HELLO` |
| `0x0103` | `FRAME_TOO_LARGE` | Control or Chat frame `length` exceeded `65,536` bytes |
| `0x0104` | `UNSUPPORTED_FRAME` | Unknown frame type in critical range (`0x00`–`0x7F`) |
| `0x0105` | `SESSION_SUPERSEDED` | Replaced by a newer connection (e.g., §3.2 direct upgrade) between the same peers |

### 4.1 `0x01 HELLO` & Session Credential Consistency

Sent as the first frame on the Control stream (`0x01`) by both endpoints to bind the QUIC connection to the exact ICE rendezvous and verify mutual credential-head consistency before any chat or file frames are exchanged:

* **Client `HELLO`:**
  ```json
  {
    "encodings": ["json"],
    "capabilities": ["text", "files"],
    "session_id": "550e8400-e29b-41d4-a716-446655440000",
    "credential_head": {
      "generation": "1",
      "revision": "0",
      "hash": "<own-64-char-lowercase-hex-credential-hash>"
    },
    "peer_credential_hash": "<expected-peer-64-char-lowercase-hex-credential-hash>"
  }
  ```
* **Server `HELLO`:**
  ```json
  {
    "encoding": "json",
    "capabilities": ["text", "files"],
    "session_id": "550e8400-e29b-41d4-a716-446655440000",
    "credential_head": {
      "generation": "1",
      "revision": "2",
      "hash": "<own-64-char-lowercase-hex-credential-hash>"
    },
    "peer_credential_hash": "<expected-peer-64-char-lowercase-hex-credential-hash>"
  }
  ```
* **Capabilities & serializer:** `"json"` is the only standardized encoding in v0.2 (close with `0x0102 INCOMPATIBLE_ENCODING` if absent). `"text"` is mandatory; `"files"` is optional and negotiated as the set intersection. Directory-level features (`"sealed-ice"`, `"relay"`) are not `HELLO` capabilities.
* **Mandatory consistency checks:** Both peers MUST verify that `session_id`, the remote `credential_head`, and `peer_credential_hash` match the mTLS-authenticated `active_key`, their locally pinned credential head, and the admitted signed ICE `session_id`. Any mismatch MUST close the connection with `0x0101 PROTOCOL_ERROR` before opening or processing Chat/File streams, triggering a bounded `credential_get` refresh and flagging potential directory equivocation if divergent valid heads exist.
* **Revocation-suppression boundary:** `HELLO` detects inconsistent already-verified views, *not* directory suppression of a newer recovery checkpoint (since an unknown newer `active_key` cannot pass prekey/ICE verification or mTLS pinning against a peer holding a stale pin, whereas an attacker holding a compromised old `active_key` can claim the stale head). Never weaken ICE admission or mTLS pinning to accept unverified keys; if a peer receives a valid higher root checkpoint via a trusted out-of-band channel, it MUST advance its pinned floor and revoke stale sessions per §1.3.

### 4.2 Chat Frames, Outbox Persistence & Sequence Namespaces

All chat message ordering, outbox state, and deduplication in v0.2 are scoped to the peer's stable **`root_key`** (never `active_key`), surviving ordinary active-key rotations.

#### Chat Stream Frames (`0x10`–`0x1F`, plus optional `0x80+`)
* **`0x10 CHAT_OPEN`:** Sent once by the QUIC client immediately upon opening stream `0x02`:
  ```json
  {}
  ```
* **`0x11 CHAT_MSG`:**
  ```json
  {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "sender_generation": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
    "seq": "42",
    "timestamp": "1733349284123",
    "body": "hello world"
  }
  ```
  * `id`: Sender-generated UUIDv4 (or canonical lowercase UUIDv7) uniquely identifying this message across retries.
  * `sender_generation`: Random **UUIDv4** identifying the sender's local persistent store / sequence namespace. Generated once per local database and persisted durably; if an account is recovered onto a device without prior sequence state, the new store MUST generate a fresh `sender_generation` UUIDv4 starting at `seq = "1"`.
  * `seq`: Strictly increasing `uint64` decimal string (`>= "1"`) per `(sender_generation, recipient_root)`, providing deterministic ordering within that namespace independent of clock skew or reconnects (no total order is claimed across distinct recovered `sender_generation` namespaces).
  * `timestamp`: Sender's Unix epoch time in **milliseconds** as a `uint64` decimal string (informational display hint).
  * `body`: UTF-8 text message body.
* **`0x12 CHAT_ACK`:**
  ```json
  {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "delivered"
  }
  ```
  * `status`: `"delivered"` or `"read"` (keyed by `id` and authenticated peer `root_key`).
* **`0x80 TYPING` *(optional ignorable extension)*:**
  ```json
  { "active": true }
  ```

#### Outbox Reliability, Deduplication & Bounded Namespace Retention
1. **Durable persist-before-send:**
   * Before transmitting any outgoing message (even on a live QUIC session), the sender assigns `id`, `sender_generation`, and the next monotonic `seq`, and **durably commits** the entry to its local outbox.
   * Within a Chat stream, outbox messages send in FIFO `seq` order. Across reconnects or §3.2 session upgrades, unacknowledged messages retry with the **exact original `id`, `sender_generation`, and `seq`**. During session replacement, freeze new sends on the old connection while accepting late ACKs, run **only one outbox scheduler** per peer, and resume remaining unacknowledged messages on the new connection.
   * Remove a message from the sender's outbox upon receiving `CHAT_ACK` for `id` with `status == "delivered"` or `"read"` (`"read"` implies delivery).
2. **Receiver durable commit-before-ACK & conflict detection:**
   * The receiver MUST durably commit both the message and its deduplication record `(sender_root, id, sender_generation, seq, body_hash)` to local storage **before** sending `CHAT_ACK("delivered")`.
   * If `(sender_root, id)` is already retained with identical metadata, do not duplicate the message in chat history, and immediately reply `CHAT_ACK("delivered")`.
   * If a retained `id` or a retained `(sender_generation, seq)` is reused with **different** metadata/ID, close the connection immediately with `0x0101 PROTOCOL_ERROR`.
   * If a message's UUID has aged out of the UUID dedup window, yet its `sender_generation` is retained and `seq` is **at or below** that namespace's contiguous high-water mark, do NOT store a duplicate or advance the watermark, and reply `CHAT_ACK("delivered")` (since that sequence slot was previously durably committed; note this finite-retention rule assumes honest sender sequence allocation).
3. **Bounded namespace & gap quotas:**
   * Retain by default at most **32 `sender_generation` namespaces per peer** (evicting the least-recently-seen namespace only when needed after authenticating a valid message, never on unverified input, and rate-limiting new namespace creation to **default 4/day per peer** unless manually approved after peer recovery; a newly seen namespace not already retained MUST begin at `seq == "1"`).
   * Per retained namespace, store the highest **contiguous** committed `seq` watermark (never advancing the watermark past a missing `seq` gap) plus a bounded sparse committed-`seq` set, rejecting or deferring messages beyond a bounded gap window (**default `10,000`**), alongside a bounded per-peer UUID deduplication cache (**default `10,000` IDs / 30-day rolling window**). Document that replay protection is finite once a namespace or UUID record is evicted.
   * On peer credential change, immediately close sessions bound to the old credential; on contact removal/block, cancel all sessions, outboxes, and transfers.

---

## 5. Reliable File Sharing

File sharing requires `"files"` to be negotiated in `HELLO.capabilities` (§4.1). Signaling runs over the Control stream (`0x01`) using UTF-8 JSON frames (`max 65,536` bytes), while raw file contents stream over dedicated unidirectional QUIC streams (`0x03`).

### 5.1 Control Stream File Frames (`0x02`–`0x07`)

| Type | Frame Name | Direction | JSON Payload Fields |
| :--- | :--- | :--- | :--- |
| `0x02` | `FILE_OFFER` | Sender → Receiver | `id`, `name`, `size`, `sha256`, `mime` *(optional)* |
| `0x03` | `FILE_ACCEPT` | Receiver → Sender | `id`, `offset`, `prefix_sha256` |
| `0x04` | `FILE_REJECT` | Receiver → Sender | `id`, `reason` |
| `0x05` | `FILE_CANCEL` | Either → Either | `id`, `sender_root`, `reason` |
| `0x06` | `FILE_COMPLETE` | Receiver → Sender | `id`, `sha256` |
| `0x07` | `FILE_FAILED` | Either → Either | `id`, `sender_root`, `reason` |

* **Field formats & bounds:**
  * `id`: Sender-generated UUIDv4 (retained across pause/reconnect retries; terminal failures require a fresh `id`).
  * `size` & `offset`: Nonnegative `uint64` canonical decimal strings (§0.2). Default maximum `size` is **16 GiB** (`"17179869184"`), user-configurable up to local disk limits. Empty files (`size == "0"`) are valid.
  * `sha256` & `prefix_sha256`: 64-character lowercase SHA-256 hex strings.
  * `name`: Display filename only (**1–255 UTF-8 bytes**).
  * `mime`: Optional advisory media type (**max 128 UTF-8 bytes**); never trust `mime` or file extensions for execution/rendering decisions.
  * `sender_root` (in `FILE_CANCEL` and `FILE_FAILED`): Base64 32-byte raw `root_key` of the **original file sender** (disambiguating cross-direction UUID collisions since either peer can emit cancel/failed). **`[FILE-01]`:** `sender_root` MUST equal either the local user's `root_key` or the authenticated remote peer's `root_key`; any other value MUST close the QUIC connection immediately with `0x0101 PROTOCOL_ERROR`.
* **Reason enums:**
  * `FILE_REJECT`: `"declined"`, `"too_large"`, `"busy"`, `"unsupported"`, `"policy"`, `"canceled"`.
  * `FILE_CANCEL`: `"user"`, `"policy"`, `"source_changed"`, `"timeout"`.
  * `FILE_FAILED`: `"io_error"`, `"hash_mismatch"`, `"prefix_mismatch"`, `"source_changed"`, `"invalid_stream"`, `"invalid_state"`, `"metadata_conflict"`, `"busy"`, `"timeout"`, `"quota"`.
  * Receivers treat unrecognized reason strings as generic failures; NEVER include local filesystem paths in reason strings or errors.
* **Filename sanitization & quarantine:**
  * No automatic acceptance by default, and NEVER automatically execute or open received files. On TURN-relayed connections, clients SHOULD prompt before transferring large files or exceeding user relay budgets.
  * Treat `name` strictly as an untrusted display label — NEVER as a relative or absolute path. Strip/replace `/` and `\` path separators, `:` (NTFS Alternate Data Streams), NUL/control characters, and Unicode bidi formatting/override characters; normalize to NFC; reject `.` and `..`; strip trailing dots and spaces; block Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without extensions); enforce target filesystem byte limits; and handle case-insensitive / NFC collisions without overwriting existing files or following symlinks. Apply OS quarantine attributes (e.g., Mark-of-the-Web / `com.apple.quarantine`) where supported before surfacing completed files.
* **Concurrency & quota limits:** Recommended defaults: max **4 concurrent incoming transfers per peer** (**16 total**), max **16 pending offers per peer**, and an explicit user-configurable aggregate partial-download disk quota (**default 16 GiB**). Reject oversized offers before allocating disk space.

### 5.2 File Transfer Lifecycle (see also Appendix C.3 `FILE-02`–`FILE-11`)

1. **Offer (`FILE_OFFER`):** Sender hashes a stable source file (`size`, `sha256`) and sends `FILE_OFFER`. Receiver checks quotas/policy, prompts the user (unless auto-resuming an already-accepted matching transfer per §5.3), and either replies `FILE_REJECT` or durably records the accepted metadata.
2. **Accept & prefix verification (`FILE_ACCEPT`):**
   * Receiver sends `FILE_ACCEPT` with either `offset = "0"` and `prefix_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"` (SHA-256 of `""`), or the byte length and SHA-256 of its `fsync`ed contiguous partial file (`0 <= offset <= size`).
   * Sender validates `0 <= offset <= size` before performing any I/O. Accept at most **one** distinct `FILE_ACCEPT` per `(id, session)` (exact duplicate ignored without rehashing; conflicting `FILE_ACCEPT` fails transfer with `FILE_FAILED("invalid_state")`).
   * For `offset > 0`, sender verifies `prefix_sha256` against the first `offset` bytes of its source file, caching verified prefix results per immutable source file identity, bounding resume-hash checks to **at most 2 per transfer per 10 minutes** and **4 per peer per minute**, and capping concurrent global verification workers (**default 2**, rejecting excess with `"busy"`, canceling on session close). On prefix mismatch, sender emits `FILE_FAILED("prefix_mismatch")` (terminal for `id`; starting over from zero requires a new transfer UUID and user consent). Note: `offset == size` (including `size == 0`) is valid — sender verifies the full prefix and sends the 25-byte stream header + 0 payload bytes + QUIC `FIN`.
3. **Unidirectional data stream (`0x03`):**
   * Sender opens a unidirectional QUIC stream and writes a fixed **25-byte binary header** followed immediately by `size - offset` raw file bytes and QUIC `FIN`:
     ```text
     +------------------+----------------------------------+----------------------+-------------------+
     | stream_type (u8) | transfer_id (16 raw UUID bytes)  | start_offset (u64be) | raw_file_bytes... |
     |       0x03       | RFC 9562 network byte order      | 8-byte big-endian    | (size - offset) B |
     +------------------+----------------------------------+----------------------+-------------------+
     ```
   * **Sender source-mutation guard:** Sender reads from an open file descriptor, checks file identity/`size`/`mtime` before and after streaming, incrementally hashes `(prefix + streamed_bytes)` (or reads an immutable OS snapshot), verifies the full SHA-256 still equals `FILE_OFFER.sha256` **before sending `FIN`**, and aborts with stream reset + `FILE_FAILED("source_changed")` on any discrepancy.
   * **Receiver safe staging & atomic publication:**
     * Match authenticated `sender_root`, `transfer_id`, accepted state, and exact `start_offset`; reject duplicate concurrent streams for the same transfer; never preallocate `FILE_OFFER.size` upfront.
     * Stage bytes incrementally into an app-private temporary directory using unpredictable temp filenames opened with exclusive no-follow flags (`O_CREAT | O_EXCL | O_NOFOLLOW` or platform equivalent) relative to a trusted directory descriptor, reserving quota atomically per write, with bounded streaming hash buffers and read/idle timeouts (a QUIC `RESET_STREAM` / `STOP_SENDING` cancels only that file stream, leaving Control and Chat unaffected). `fsync` durable partial progress before ever advertising a nonzero resume `offset`.
     * Reject truncated streams or trailing extra bytes past `size` (`FILE_FAILED("invalid_stream")`).
     * Upon receiving exact `size - offset` bytes + `FIN`, verify full-file `SHA-256 == FILE_OFFER.sha256`. On mismatch, delete (or quarantine) the temp file and send `FILE_FAILED("hash_mismatch")`.
     * On hash match, record a **durable finalization intent**, atomically publish to the chosen destination path using a **no-clobber atomic rename** (`renameat2(..., RENAME_NOREPLACE)` or equivalent; if crossing filesystems, stage into a temp file on the destination volume, re-verify, `fsync`, and publish no-clobber), apply OS quarantine flags, **durably commit the completion record** (reconciling safely across crashes between file publication and DB commit without overwriting or duplicating files), and **only then** send `FILE_COMPLETE(id, sha256)`. Transport-level QUIC stream ACKs do NOT constitute file completion; senders MUST wait for `FILE_COMPLETE`.
4. **Cancellation (`FILE_CANCEL`):** Either peer may cancel a non-terminal transfer via `FILE_CANCEL` + QUIC stream reset; receiver deletes partial temp data unless the user explicitly opted to retain partial bytes. If a late `FILE_CANCEL` arrives *after* the receiver already durably committed completion, the receiver MUST NOT delete the completed file and replies `FILE_COMPLETE`.

### 5.3 Reconnection, Resumption & Terminal Idempotency

* **State key:** Persist transfer records keyed by `(peer_root, direction, transfer_id)`.
* **Pause & auto-resume across disconnects:** Transport loss or §3.2 session upgrade pauses non-terminal accepted transfers (never marking them terminally `FILE_FAILED` merely due to disconnect). On the new session, the sender re-sends the **identical `FILE_OFFER`** (`id`, `name`, `size`, `sha256`).
  * If previously accepted and paused with matching metadata, the receiver MAY automatically reply `FILE_ACCEPT(offset, prefix_sha256)` without re-prompting (note: after a peer root recovery, resuming paused transfers requires explicit user approval per §4.2).
  * **Terminal idempotency (`FILE-09`):** If `id` is already recorded as **completed** (with matching metadata), receiver immediately returns `FILE_COMPLETE` (recovering lost completion ACKs without re-transferring bytes); if **canceled**, returns `FILE_REJECT("canceled")`; if **terminally failed**, returns `FILE_FAILED(original_reason)`.
  * **Metadata conflict (`FILE-10`):** Reusing an existing `id` in the same direction with altered `name`, `size`, or `sha256` MUST fail with `FILE_FAILED("metadata_conflict")` and reset any associated stream without touching existing files.
* **Retention & scheduling:** Retain terminal (`completed` / `canceled` / `failed`) records for **30 days** (bounded to default **10,000 entries per peer**, evicting oldest terminal records first); partial paused downloads expire after configurable inactivity (**default 7 days**) with UI notice and temp-file cleanup. Senders MUST cap active outgoing file streams and prioritize Control and Chat frames ahead of bulk file chunks in application scheduling (while independent QUIC streams eliminate stream-level head-of-line blocking, they share connection congestion window and bandwidth).

---

## 6. Security, Threat & Privacy Model

### What the Directory Server (and Optional TURN Relay) CAN Do
* **Substitute root keys on unverified first contact (TOFU):** Before a contact's `root_key` is pinned or verified via 60-digit Safety Numbers (§1.6), a malicious directory can substitute an attacker-controlled `root_key`.
* **Observe account, social-graph & connection metadata:** The directory observes registered usernames, credential chains and `issued_at` timestamps, opt-in public profiles and avatars, the mutual contact graph, WSS client source IP addresses (which frequently equal the user's public IPv4/IPv6 address), authentication/readiness/signaling timestamps, TURN credential issuance timing, and padded HPKE ciphertext bucket sizes (`1024`–`16384` bytes). Independently operated TURN relays observe client/peer UDP endpoints, packet timing, and encrypted bandwidth volume.
* **Censor, deny service, or serve stale signed state:** A malicious directory can refuse registrations or logins, drop signaling, suppress `peer_credential_changed` notifications, refuse recovery commits, or replay older valid signed profiles or older valid root checkpoints to first-time viewers who hold no local revision/generation floor.

### What the Directory Server (and TURN Relay) CANNOT Do
* **Read or tamper with chat messages or transferred files:** All P2P application data (both direct and TURN-relayed) is encrypted and authenticated end-to-end via QUIC + TLS 1.3 mTLS directly between the two peers, and files carry end-to-end SHA-256 verification. Neither directories nor TURN relays ever store chat/file history or terminate peer TLS.
* **Impersonate a pinned contact or forge credential checkpoints:** Once a contact's `root_key` and `(generation, revision, credential_hash)` floor are pinned, mTLS and credential verification reject any key not cryptographically authorized by that pinned root without rolling back the floor.
* **Read sealed ICE candidates/passwords or forge signaling:** HPKE-sealed signaling hides LAN/mapped/IPv6/relay candidate addresses and `ice_ufrag`/`ice_pwd` from the directory, preventing the directory from constructing authenticated STUN checks from signaling traffic, while Ed25519 signatures prevent forging offers, answers, rejections, contact requests, or proof-of-possession contact invitations (`invite_seed` never touches the directory).

### Cryptographic & Operational Boundaries
* **Transport-layer E2EE boundary:** Confidentiality and authenticity in v0.2 derive from session-level QUIC + TLS 1.3 mTLS (plus HPKE for ICE signaling). Transport TLS provides forward-secret session encryption, **not** persistent message-level encryption or post-compromise per-message ratcheting. Offline messaging remains strictly sender-side local outbox queuing; any future server-side offline store-and-forward mailbox would require message-level E2EE (such as X3DH + Double Ratchet or MLS).
* **Signaling forward-secrecy window:** Short-lived X25519 signaling prekeys (max 900s) bound retrospective decryption of recorded `connect_offer` ciphertexts **only** once volatile private prekeys are erased from memory; active device compromise during a prekey's lifetime exposes offers sealed to it (one-time prekeys are deferred). Single-offer ephemeral `answer_key`s limit retrospective `connect_answer` exposure once erased.
* **Peer IP visibility & no anonymity claim:** Direct peers necessarily observe each other's reachable IP:port endpoints, and accepted malicious contacts can trigger bounded STUN check traffic (§3.1.3). Pre-TLS QUIC Initial gating (`[QUIC-01]`) and `Retry` prevent unsolicited third-party port scanners from harvesting identity certificates, and `presence_policy = "nobody"` hides passive online status feeds, **neither provides network anonymity** (IP/Tor/mixnet anonymity is not a goal of Himeko v0.2).
* **High-value recovery mnemonic & local storage:** The 24-word BIP-39 mnemonic permanently controls account identity: root compromise enables full identity takeover (`g + 1`), whereas active-key compromise allows impersonation and ordinary active rotations (`<= 1024`, rate-limited) until the owner executes root recovery and peers refresh credentials. Never treat a directory operator as a cryptographic recovery authority. Clients MUST enforce restrictive local permissions (`0600`), SHOULD store active private keys in OS keychains and encrypt local history/backups, and MUST NEVER import unverified pins or history from untrusted backups.
* **Enumeration, caching & logging hygiene:** Opt-in phonebook discovery (`discoverable = true`), authenticated exact-username lookup (`user_lookup` / `credential_get`), and `"open"` registration username checks remain enumeration surfaces. Signed profiles authenticate authorship, not freshness, and unlisting or blocking cannot erase copies already cached by peers. Operators MUST enforce IP and account rate limits across registration, challenges, invitations, profile updates, lookups, avatars, prekeys, ICE envelopes, and TURN issuance, publish clear retention/moderation policies, and ensure server/client logs NEVER record mnemonics, private keys, registration/invitation tokens, TURN passwords, ICE credentials, or message/file contents.

---

## 7. Common Errors & Protocol Limits

### WebSocket & HTTP Error Model
* **WSS standard error frame:**
  ```json
  {
    "type": "error",
    "request_id": "550e8400-e29b-41d4-a716-446655440000",
    "code": "rate_limited",
    "retry_after": 30
  }
  ```
  * Echo `request_id` whenever supplied by the client; `retry_after` (optional bounded JSON integer seconds) MAY accompany `rate_limited`.
  * For `connect_offer` / `connect_answer` / `connect_reject` (`WSS-18`, `WSS-19`), which correlate by `session_id` rather than `request_id`, directory-originated routing errors use:
    ```json
    { "type": "signaling_error", "session_id": "<uuid>", "code": "stale_prekey" }
    ```
* **Standardized error codes:**
  * `invalid_request` — Malformed JSON/fields, bad cursor, size/nesting violation, invalid key/signature format.
  * `unauthorized` — Failed challenge/signature verification or unauthenticated session.
  * `not_found` — Target username or avatar hash not found (where authorized to know).
  * `rate_limited` — Per-IP, per-session, or per-account rate budget exceeded.
  * `policy_denied` — Closed registration or operator policy restriction.
  * `stale_credential` — Session or transaction head superseded by rotation/recovery (`HTTP 409`).
  * `unknown_credential` — Referenced credential hash unknown or unverified.
  * `credential_chain_limit` — Generation reached the 1,024 active-rotation cap (applies to `"active"` rotations only; NEVER blocks `"root"` recovery).
  * `peer_unavailable` — Uniform negative result for offline, not-ready, hidden, or declined `prekey_get` / rendezvous.
  * `stale_prekey` — Previously granted offer prekey expired or invalidated before `connect_offer` routing (`WSS-18` only).
  * `relay_unavailable` — No TURN servers configured or TURN credential allocation failed.
  * `unsupported_feature` — Optional capability (`avatars`, `contact-invites`, `relay`) disabled or unknown WSS message `type`.
  * `quota_exceeded` — Active invitation cap, staged avatar cap, pending queue cap, or TURN quota reached.
  * `invite_required` / `invalid_invite` — **Registration HTTP endpoints only** (`POST /v0.2/register/challenge`, `POST /v0.2/register`); MUST NEVER be returned for `contact_request` (which uses uniform `contact_request_received` per §2.4).
* **HTTP status mapping:** `400` (`invalid_request`), `401` (`unauthorized`), `403` (`policy_denied`, `invite_required`, `invalid_invite`), `404` (`not_found`), `409` (`stale_credential`, `credential_chain_limit`), `429` (`rate_limited`, `quota_exceeded`). Never leak account state to unauthenticated HTTP callers beyond `"open"` registration username availability.

### Summary of Hard Wire & Resource Limits
* **JSON nesting & sizes:** Max **32 JSON nesting levels**; max **128 KiB** per WSS frame (max **32 KiB** for sealed `connect_offer`/`connect_answer` WSS frames; paginate credential/contact/phonebook responses at **max 64 credential records per page** without ever truncating signed objects); max **65,536 bytes (64 KiB)** per QUIC Control/Chat frame payload (`0x0103 FRAME_TOO_LARGE`).
* **Clock freshness:** Directory enforces TTLs and nonces against its server clock; clients enforce `±60s` timestamp windows on initial submissions and surface local clock-skew warnings explicitly without downgrading security.
* **Quota isolation & P2P error scoping:** Bound handshake, challenge, queue, and replay-cache memory *before* expensive cryptographic or disk work, keeping `"root"` recovery strictly isolated from `"active"` quotas. QUIC transport errors use §4.0 `CONNECTION_CLOSE` codes (`0x0000`, `0x0101`–`0x0105`); file-transfer errors stay stream-local (`FILE_FAILED` + stream reset) unless framing, negotiated capabilities, or `[FILE-01]` `sender_root` rules are violated.

---

## 8. Implementation & Verification Checklist

### Release-Gate Cryptographic Test Vectors
Before freezing v0.2 for production interoperability, publish machine-readable, language-independent test vectors (with exact input bytes and expected pass/fail outcomes, never prose descriptions alone) covering:
1. 24-word BIP-39 mnemonic entropy decoding, checksum validation/rejection, and `HKDF-SHA256("himeko-recovery-ed25519-v1")` Ed25519 key derivation (§1.2).
2. Strict RFC 8032 Ed25519 verification positive and negative vectors (non-canonical `A`/`R`, `S >= L`, small-order and mixed-order points, identity point, cofactor vs cofactorless differences) (§1.1).
3. Canonical `SIGN_INPUT` and `credential_hash` values for genesis `(1, 0)`, active rotation chains, higher-generation root checkpoints, forks, HTTP registration/credential/migration challenges, and WSS authentication (§1.3–1.5, §9).
4. Root-based 60-digit Safety Numbers (`"himeko-safety-number-root-v1"`) (§1.6).
5. Signed `profile` snapshots (including `null` vs present `avatar_hash`, NFC/bidi rejections) and signed X25519 signaling prekeys + `prekey_get`/`prekey_reply` chains (§2.1, §3.1.1).
6. HPKE Base Mode (`0x0020` / `0x0001` / `0x0003`) sealed ICE offers and answers with fixed test-only ephemeral scalars, AAD `A`, bucket padding (`1024`..`16384`), and `offer_hash` (§3.1.2) — never ship deterministic RNG or reused HPKE contexts in production builds.
7. Proof-of-possession contact invitation proofs (`[INV-01]`) and signed `contact_request` / `contact_accept` / `contact_reject` messages (§2.4–2.5).
8. Binary QUIC framing (`0x01`/`0x02`) and 25-byte unidirectional file stream header (`0x03` + RFC 9562 big-endian raw UUID + `uint64_be` offset) (§4.0, §5.2).

*(Note: This draft provides normative state machines in Appendix C and adversarial state-machine fixtures in Appendix D; publishing the byte-level cryptographic vector suite above remains a mandatory release gate.)*

### Required Regression & Interoperability Matrix
* **Credentials & recovery:** Active revision cap (`1024`) and active challenge quota exhaustion do not block root recovery; concurrent active-vs-root races in both commit orders; old-generation forks and high revisions superseded by higher root checkpoint; divergent same-generation ancestor detection; rollback rejection; multi-generation skip; role/key reuse rejection; `[REC-01]` unsigned generation overflow rejection; `[REC-02]` unexpected own-head warning; idempotent lost-response recovery commit retry.
* **Registration & sessions:** Invite-before-username-check ordering; closed mode `403`; unauthenticated/bad-signature challenge requests allocate zero victim state; nonce replay idempotency; version-floor downgrade refusal; WSS stale-head rejection and session termination on rotation.
* **Discovery, profiles, avatars & invitations:** Profile revision rollback/equivocation; NFC and bidi/control character rejection; avatar SHA-256 mismatch and RIFF/WebP structural parser bounds (`[AVA-01]`); zero automatic non-contact avatar fetch/decode (`[AVA-02]`); unlisted `user_lookup` metadata boundary; client-side `[INV-01]` proof binding against sender-substitution; uniform `contact_request_received` anti-oracle responses; harassment rate limits; `presence_policy = "nobody"` suppression and `[PRE-03]` target-mediated prekeys.
* **Confidential ICE & address policy:** Prekey rotation without credential rotation; reconnect prekey namespace reset and `[PRE-02]` readiness gating; `stale_prekey` fresh-session retry; low-order X25519 rejection; single-use `answer_key` erasure; smallest-bucket padding checks; glare resolution by raw `root_key`; 20/s & 400/session check caps; rejection of IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), loopback, link-local, CGNAT, metadata, and RFC 1918/ULA (unless explicit LAN host opt-in).
* **QUIC & admission:** Zero certificate disclosure to un-nominated UDP sources (`[QUIC-01]`); tuple installation before `USE-CANDIDATE` STUN response; wrong-contact SPKI rejection; `Retry` handling; 10s admission expiry; rejection of TLS session tickets / PSK / 0-RTT; stream concurrency caps; `HELLO` head/session mismatch closing with `0x0101 PROTOCOL_ERROR`; duplicate JSON key & `uint64` string boundary checks.
* **TURN relay & upgrade:** One-sided TURN allocation (offerer-only and answerer-only); both-disabled / controller-policy fast termination (`T-13`); allocation/permission/`ChannelBind` half-life refresh; Stage-1 TURN source demux before first-byte demux; 1200-byte QUIC `Initial` + TURN MTU budget; TURN SSRF egress denylist (including RFC 1918/ULA); live `"upgrade"` failure fallback to existing relayed session and 5s ACK drain + `SESSION_SUPERSEDED` on success.
* **Chat & files:** Outbox persist-before-send and commit-before-ACK; lost ACK dedup; `sender_generation` eviction (32 cap) and gap window (10k); recovery with fresh `sender_generation`; empty (`0`-byte) and `offset == size` file transfers; concurrent chat responsiveness during bulk transfer; resume `prefix_sha256` mismatch and worker caps; same-ID `metadata_conflict`; mid-transfer `source_changed` detection; unsafe/Windows/NTFS/bidi filename sanitization; `RENAME_NOREPLACE` no-clobber crash reconciliation and OS quarantine; `[FILE-01]` invalid `sender_root` `PROTOCOL_ERROR`; terminal `FILE_COMPLETE` / `FILE_REJECT(canceled)` / `FILE_FAILED` replay idempotency.
* **Migration & cross-network testing:** v0.1 migration from current and older pinned keys via `legacy_rotations`, missing rotation link blocking, permanent migration evidence retention across checkpoint compaction, legacy endpoint lockout, Go `-race` + Python directory integration suites, cross-language interop across real NATs/IPv6, and low-power hardware benchmarks (SQLite/WSS churn, sandboxed WebP decode, TURN, concurrent file I/O).

---

## 9. Migration from v0.1

Existing v0.1 single-key identities cannot be derived from a retroactive mnemonic. While the user still possesses their active v0.1 Ed25519 private key (`old_private`), they upgrade in place to v0.2 by generating an independent 24-word recovery mnemonic (`root_key`, §1.2) and a **brand-new independent `active_key`** (§1.1 — the legacy v0.1 key MUST NEVER be reused as a v0.2 `root_key` or `active_key`), constructing a `(1, 0)` genesis credential (§1.3), and signing a permanent migration statement with `old_private`. Migration requires no registration invitation token. Once migrated, both account and contact version floors (`"0.2"`) persist durably across restarts, and the contact's 60-digit Safety Number transitions to the root-based formula (§1.6), which clients MUST clearly surface for optional re-verification.

### Permanent Migration Proof & Legacy Rotation Chain
A permanent `migration` record links the v0.1 `old_key` to the v0.2 `genesis` credential:

* **Canonical migration statement:**
  ```text
  M = SIGN_INPUT(
      "himeko-migrate-statement-v0.2",
      origin,
      username,
      old_key_raw,
      genesis_hash_raw
  )
  migration_hash = SHA-256(M)
  signature      = Ed25519.Sign(old_private, M)
  ```
  where `genesis_hash_raw` is the 32-byte `SHA-256(C)` of the `(1, 0)` genesis credential (§1.3).
* **Legacy v0.1 rotation entries (`legacy_rotations`):**
  * Each entry in the ordered oldest-to-newest `legacy_rotations` array contains `{ "old_public_key", "new_public_key", "timestamp", "sig_old", "sig_new" }`. On the v0.2 JSON wire, `timestamp` is encoded as a canonical `uint64` decimal string (§0.2), while signature verification uses the exact v0.1 binary `ROT_BODY` layout:
    ```text
    ROT_BODY = SIGN_INPUT(
        "himeko-key-rotate-v0.1",
        origin,
        username,
        old_pubkey_raw,
        new_pubkey_raw,
        uint64_be(timestamp)
    )
    ```
  * Verifiers check both `sig_old` (under `old_public_key`) and `sig_new` (under `new_public_key`), contiguous key chaining ending at `migration.old_key`, and strictly increasing `timestamp` values.
  * Before enabling v0.2 migration, upgraded v0.1 directory servers SHOULD retain all available v0.1 rotation statements (bounded, default max 64 in a single page). Because earlier v0.1 deployments may have stored only the latest rotation statement, history is not guaranteed complete; servers and clients MUST NEVER fabricate missing links.

### Authenticated HTTP Migration Transaction
1. **Request migration challenge:** `POST /v0.2/migrate/challenge`
   * Client generates 32 random bytes `request_nonce` and signs with `old_private`:
     ```text
     SIGN_INPUT(
         "himeko-migrate-challenge-v0.2",
         origin,
         username,
         old_key_raw,
         genesis_hash_raw,
         uint64(timestamp),
         request_nonce_raw
     )
     ```
   * Request JSON: `{ "username", "old_key", "genesis_hash", "timestamp", "request_nonce", "signature" }`.
   * Directory checks IP/global rate limits, verifies the account is an unmigrated v0.1 account whose current registered v0.1 key equals `old_key`, checks `timestamp` within `±60s`, and verifies `signature` — returning a generic `401 Unauthorized` without allocating per-account state on any mismatch, and applying §1.5 120s `request_nonce` replay caching. Returns `{ "nonce": "<base64-32B>", "expires_at": "..." }` (60s TTL).
2. **Submit migration:** `POST /v0.2/migrate`
   * Client submits `{ "migration": { "username", "old_key", "genesis", "signature", "legacy_rotations"? }, "nonce", "challenge_signature" }` where `challenge_signature` is signed by `old_private`:
     ```text
     SIGN_INPUT(
         "himeko-migrate-submit-v0.2",
         origin,
         username,
         migration_hash_raw,
         nonce_raw
     )
     ```
   * Server populates authoritative retained `legacy_rotations` (and MAY incorporate client-supplied historical statements that cryptographically verify into a valid contiguous chain ending at `old_key`), verifies `migration.signature`, `challenge_signature`, current `old_key`, and `genesis` (`root` signature + `new_active` proof + key distinctness).
   * **Atomic cutover:** Server atomically marks the account migrated to v0.2, preserves existing directory contact relationships, closes all legacy v0.1 WSS sessions, permanently disables all v0.1 authentication/rotation/lookup endpoints for that account, sets the fail-closed default hidden profile until a v0.2 `profile_update` and `prekey_put` are published (§2.1, §3.1.1), and **permanently retains** the immutable migration header (`username`, `old_key`, `genesis`, `signature`, `migration_hash`, `legacy_rotations`) even across future higher-generation checkpoint compactions (the ephemeral HTTP `nonce` is discarded; peers verify `M` directly).

### Contact Retrieval & Pin Upgrade Verification (`WSS-06`, `WSS-07`)
* `user_lookup` (`WSS-04`) includes `"migrated": true` and the current v0.2 credential reference (never serving `root_key` as a legacy v0.1 active key).
* Ordinary periodic `credential_get` polling MUST omit migration payloads (`include_migration = false`).
* When a peer holding a legacy v0.1 pin `(origin, username, pinned_v01_key)` sees a migrated contact:
  1. Request `credential_get` (`WSS-06`) with `include_migration: true`, which returns the immutable `migration` header (`{ "username", "old_key", "genesis", "signature", "migration_hash", "legacy_count" }`) **without** inline rotation arrays, alongside the current v0.2 `checkpoint` and active `credentials` suffix.
  2. If `pinned_v01_key != migration.old_key` (because the peer missed intermediate v0.1 rotations while offline), page through `migration_get` (`WSS-07`: `{ "request_id", "username", "migration_hash", "cursor"? }` → `migration_result`: `{ "request_id", "migration_hash", "legacy_rotations", "next_cursor" }`, max 64 entries/page, cursor bound to `(caller, username, migration_hash, immutable_snapshot)`).
  3. Verify a complete, unbroken dual-signed `ROT_BODY` chain from `pinned_v01_key` to `migration.old_key` with strictly increasing timestamps, verify `migration.signature` over `M` under `old_key`, verify `genesis` `(1, 0)` under `genesis.root_key`, and verify the current v0.2 `checkpoint` and active suffix under `genesis.root_key`.
  4. Atomically upgrade the local pin to `(origin, username, genesis.root_key, current_credential_head, min_version="0.2")`, display a migration notice, and update the contact's Safety Number to the root-based calculation (§1.6).
  5. If any legacy rotation link is missing, oversized, or fails verification, the client MUST block automatic upgrade and require explicit out-of-band Safety Number verification. If a user lost their v0.1 private key prior to migrating, cryptographic migration is impossible; an operator may allow registering a new account, which MUST NEVER be represented as a verified continuation of the lost identity.

---

## 10. Open Decisions, Non-Goals & Normative References

### Deferred Features & Explicit Non-Goals
This specification standardizes member-only opt-in phonebook discovery, optional directory-hosted `<= 128x128` static WebP avatars, standard TURN over UDP rather than a proprietary relay wire protocol, and offline mnemonic-derived recovery root keys separated from CSPRNG active device keys. Root-authorized checkpoints bound active-chain length without trusting the directory.

The following items remain intentionally deferred to future revisions or outside protocol scope:
* **Peer-carried revocation proofs / X.509 credential extensions:** Deferred because prekeys and sealed ICE authenticate against pinned/fetched credentials *before* admitting a QUIC TLS handshake (see Appendix A).
* **Root key replacement & optional BIP-39 passphrases:** Changing `root_key` under an existing trust anchor and custom mnemonic passphrases are not supported in v0.2.
* **One-time signaling prekeys:** v0.2 uses short-lived (<= 900s) signed prekeys + single-offer ephemeral answer keys; one-time prekey pools for full per-offer forward secrecy are deferred.
* **Merkle / chunk-tree streaming file verification:** v0.2 verifies full-file and resume-prefix SHA-256 digests; sub-chunk Merkle trees (e.g., BLAKE3 trees) remain future work.
* **Voice & video calls (planned v0.3+):** Real-time media negotiated on Control (`CALL_INVITE` / `CALL_ACCEPT` / `CALL_END`) with unreliable Opus frames over QUIC Datagrams (RFC 9221) remains future work.
* **Cross-directory federation, group chat & multi-device subkeys:** `user@dir` federation, MLS/group messaging, and simultaneous per-device subkeys under `root_key` remain deferred.
* **Offline ciphertext mailboxes & compact binary serializers:** Server-side store-and-forward (requiring message-level ratcheting E2EE) and `"cbor"`/`"msgpack"` `HELLO` encodings remain deferred.
* **Operator admin provisioning, client encrypted backup format, TCP/TLS TURN & mobile push/background wakeup:** Left to implementation/deployment tooling outside the v0.2 wire specification.
* **No anonymity, formal proof, or conformance claim:** No backward compatibility with unimplemented v0.2 Drafts 1 or 2 is intended, and this document makes no claim of network anonymity, formal machine-checked security proof, or verified implementation conformance.

### Normative References
* **RFC 4648** — The Base16, Base32, and Base64 Data Encodings: https://www.rfc-editor.org/rfc/rfc4648
* **RFC 5389** — Session Traversal Utilities for NAT (STUN): https://www.rfc-editor.org/rfc/rfc5389
* **RFC 5869** — HMAC-based Extract-and-Expand Key Derivation Function (HKDF): https://www.rfc-editor.org/rfc/rfc5869
* **RFC 7748** — Elliptic Curves for Security (X25519): https://www.rfc-editor.org/rfc/rfc7748
* **RFC 7983** — Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for DTLS: https://www.rfc-editor.org/rfc/rfc7983
* **RFC 8032** — Edwards-Curve Digital Signature Algorithm (EdDSA / Ed25519): https://www.rfc-editor.org/rfc/rfc8032
* **RFC 8445** — Interactive Connectivity Establishment (ICE): https://www.rfc-editor.org/rfc/rfc8445
* **RFC 8656** — Traversal Using Relays around NAT (TURN): https://www.rfc-editor.org/rfc/rfc8656
* **RFC 8981** — Temporary Address Extensions for Stateless Address Autoconfiguration in IPv6: https://www.rfc-editor.org/rfc/rfc8981
* **RFC 9000** — QUIC: A UDP-Based Multiplexed and Secure Transport: https://www.rfc-editor.org/rfc/rfc9000
* **RFC 9001** — Using TLS to Secure QUIC: https://www.rfc-editor.org/rfc/rfc9001
* **RFC 9180** — Hybrid Public Key Encryption (HPKE): https://www.rfc-editor.org/rfc/rfc9180
* **RFC 9562** — Universally Unique IDentifiers (UUIDs): https://www.rfc-editor.org/rfc/rfc9562
* **BIP-39** — Mnemonic code for generating deterministic keys (word list & entropy checksum encoding only; PBKDF2 seed derivation is NOT used): https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
* **IANA Special-Purpose Address Registries** — IPv4 (https://www.iana.org/assignments/iana-ipv4-special-registry/) and IPv6 (https://www.iana.org/assignments/iana-ipv6-special-registry/)

---

## Appendix A. Review Disposition (Informative)

v0.2 Draft 3 incorporates both rounds of independent specification review: authenticated recovery checkpoints (`[REC-01]`), generation overflow protection, root-over-active priority and independent quotas, proof-of-possession contact invitations (`[INV-01]`), reconnect-safe signaling prekeys (`[PRE-01]`), readiness gating (`[PRE-02]`), target-mediated prekey intents for both visible and hidden presence (`[PRE-03]`), `stale_prekey` fresh-session retries, structural + sandboxed avatar validation and explicit non-contact decode gating (`[AVA-01]`, `[AVA-02]`), ordinary rotation notifications, a `1,024` active-revision cap, regular ICE nomination ordering (`[QUIC-01]`) and conditional QUIC `Retry`, fast controller relay-policy termination, separate migration rotation-chain pagination (`migration_get`), `sender_root` disambiguation (`[FILE-01]`), and exact wire error codes. All earlier v0.1 and v0.2 protections remain normative.

One review suggestion is intentionally deferred: embedding new credentials inside X.509 certificates. Because Himeko authenticates signaling prekeys and sealed ICE offers *before* admitting a QUIC TLS handshake (`[QUIC-01]`), an X.509 extension alone cannot enable a legitimate recovered device to reach TLS when a malicious directory suppresses its newer credential head. Supporting peer-carried revocation proofs independent of directory freshness would require extending signed rendezvous and TLS certificate validation together; this remains a documented availability/revocation-freshness boundary rather than a claim of globally current credentials. Root key replacement, optional recovery passphrases, one-time prekey forward secrecy, and verified chunk trees likewise remain deferred.

**Go implementation guidance:** Use a vetted `edwards25519` point library to enforce canonical 32-byte point/scalar encoding and prime-order subgroup membership (`A` and `R` torsion-free, `A` non-identity) in addition to standard Ed25519 verification — do not assume a standard-library `crypto/ed25519` call enforces the full strict profile in §1.1 without explicit point checks, and test small-order and mixed-order inputs explicitly. Implement `[QUIC-01]` ICE tuple admission directly in the UDP `PacketConn` demultiplexer (`DemuxConn`) before passing packets to the QUIC stack.

---

## Appendix B. WSS Message Catalog (Normative)

Every WSS message on `GET /v0.2/ws` is a single UTF-8 JSON object (`max 128 KiB`; `max 32 KiB` for `WSS-18`) carrying `"type"` exactly as listed below. All listed fields are required unless suffixed with `?`; `null` is permitted only where explicitly stated. `rid` denotes the literal field `"request_id"` (a UUIDv4 unique among in-flight requests on that WSS session, echoed in the corresponding response). All usernames obey the §0.2 normalized grammar (`3–32` chars, `^[a-z0-9._-]+$`); hashes are 64-character lowercase SHA-256 hex; keys, nonces, ciphertexts, proofs, images, and signatures use padded standard Base64; `uint64` fields use canonical decimal strings (§0.2). Errors follow §7 and never carry secret material. Unrecognized `"type"` values return `error` with `unsupported_feature`; unrecognized fields inside signed objects MUST be rejected. Canonical `SIGN_INPUT` definitions in §§1–3 and §9 are authoritative (never JSON serialization). Every catalog entry remains subject to the authorization, freshness, and quota rules in its defining section.

### B.1 Authentication, Profiles & Discovery

| ID | Client Request (`type` & fields) | Directory Response (`type` & fields) | Normative Rules & Failure Codes |
| :--- | :--- | :--- | :--- |
| `WSS-01` | `auth_response`: `username`, `credential_hash`, `signature` | `auth_ok`: `username`, `credential_hash`, `online_contacts` (username array), `pending_contact_requests` (array of forwarded `contact_request` objects) | Sent only in response to server `auth_challenge`: `nonce`, `expires_at` (30s TTL). On failure return generic `unauthorized` and close WSS. Pending array is bounded; full state retrievable via `contacts_list`. |
| `WSS-02` | `profile_update`: `rid`, `profile` | `profile_updated`: `rid`, `profile` | §2.1 complete current-credential signed snapshot with monotonic `profile_revision` (exact replay idempotent); `stale_credential`, `invalid_request`, `quota_exceeded`. |
| `WSS-03` | `directory_list`: `rid`, `limit?`, `cursor?`, `query?` | `directory_results`: `rid`, `profiles` (array of signed `profile` objects), `next_cursor` (string or `null`) | §2.1 `discoverable == true` accounts only, sorted by `username`, cursor bound to `(caller, query)`; `invalid_request`, `rate_limited`. |
| `WSS-04` | `user_lookup`: `rid`, `username` | `user_result`: `rid`, `username`, `credential_hash`, `generation`, `revision`, `migrated` (boolean), `profile` (object or `null`) | §2.1 & §9; `profile` is `null` for unlisted non-contacts; never includes online presence or IP; `not_found`, `rate_limited`. |
| `WSS-05` | `contacts_list`: `rid`, `limit?`, `cursor?` | `contacts_result`: `rid`, `contacts` (array), `pending` (array), `next_cursor` (string or `null`) | `contacts` entries: `{ username, root_key, online }` where `online` is `true`/`false` only when permitted by `presence_policy` (`[PRE-02]`), else `null` (`root_key` is an unverified directory hint). `pending` entries: `{ direction: "incoming"\|"outgoing", request: <signed contact_request> }`. Deterministic pagination over `contacts` (`username`) then `pending` (`username, request_id`) on an immutable snapshot (or restart). |
| `WSS-06` | `credential_get`: `rid`, `username`, `after_hash?`, `include_migration?`, `cursor?` | `credential_result`: `rid`, `username`, `checkpoint`, `credentials` (array, max 64/page), `head_hash`, `head_generation`, `head_revision`, `next_cursor`, `migration?` | §2.1 & §9; cursor fixes caller, target, parameters, and immutable `head_hash` (restart if head changes). `migration` header returned only when `include_migration == true`. Self and accepted contacts need no prior `user_lookup`; non-contacts require prior exact `user_lookup` and strict rate limits. |
| `WSS-07` | `migration_get`: `rid`, `username`, `migration_hash`, `cursor?` | `migration_result`: `rid`, `migration_hash`, `legacy_rotations` (array, max 64/page), `next_cursor` | §9; same access rules as `credential_get`; requires previously fetched `migration_hash`; cursor bound to immutable rotation snapshot (`invalid_request` -> restart). |
| `WSS-08` | `avatar_put`: `rid`, `image` (Base64 WebP) | `avatar_staged`: `rid`, `avatar_hash` | §2.2 `[AVA-01]` static WebP `<= 128x128`, `<= 32768` B, 10-min stage TTL, max 1 staged/account; `invalid_request`, `unsupported_feature`, `quota_exceeded`. |
| `WSS-09` | `avatar_get`: `rid`, `username`, `avatar_hash` | `avatar_result`: `rid`, `avatar_hash`, `image` | §2.2 `[AVA-02]`; requires `avatar_hash` active on target's current profile and caller is owner, accepted contact, or viewing discoverable profile; `not_found`, `unsupported_feature`. |

* **Asynchronous directory notifications:** `peer_online` (`username`), `peer_offline` (`username`), `peer_credential_changed` (`username`, `generation`, `revision`, `credential_hash`), and `peer_contact_removed` (`username`). `peer_credential_changed` is an untrusted hint requiring authenticated `credential_get` verification; `peer_online`/`peer_offline` strictly follow `[PRE-02]`. When an account's own WSS session is superseded by rotation/recovery, the server closes it (optionally emitting `error` with `stale_credential` first); clients MUST verify directory state rather than inferring compromise from an unsigned notification alone.

### B.2 Contacts & Contact Invitations

| ID | Client Message (`type` & fields) | Directory Response & Forwarded Event | Normative Rules |
| :--- | :--- | :--- | :--- |
| `WSS-10` | `contact_invite_create`: `rid`, `invitation_id`, `invite_pub`, `expires_at`, `sender_username` (string or `null`) | `contact_invite_created`: `rid`, `invitation_id` | §2.4 `[INV-01]`; authenticated owner only, strict Ed25519 `invite_pub` distinct from account/other invite keys, max 16 active; `invalid_request`, `quota_exceeded`, `unsupported_feature`. |
| `WSS-11` | `contact_invite_revoke`: `rid`, `invitation_id` | `contact_invite_revoked`: `rid`, `invitation_id` | §2.4; owner only, idempotent; client marks revoked locally before sending. |
| `WSS-12` | `contact_request`: `rid`, `to`, `timestamp`, `sender_credential_hash`, `recipient_root`, `invitation_id`, `invite_pub`, `invite_proof`, `signature` | `contact_request_received`: `rid`; forwarded event `contact_request` with identical fields + `from` | §2.4–2.5; `rid` (`request_id`) is the signed request UUID; invitation triple all `null` or all present; forwarded event omits no signed field; uniform `contact_request_received` regardless of target existence, blocklist, or policy. |
| `WSS-13` | `contact_accept` or `contact_reject`: `rid`, `to`, `timestamp`, `responder_credential_hash`, `requester_root`, `signature` | `contact_response_received`: `rid`; forwarded event `contact_accept` / `contact_reject` with identical fields + `from` | §2.5; `rid` references original `contact_request.request_id`; verifies pending request & current credentials; idempotent on exact replay; `invalid_request` on malformed input, uniform receipt on policy/target failure. |
| `WSS-14` | `contact_remove`: `rid`, `username` | `contact_removed`: `rid`, `username`; event `peer_contact_removed`: `username` | §2.4; idempotent mutual relationship removal, cancels pending rendezvous/grants, notifies online peer; local blocklist enforced independently. |

* **Pending contact queue integrity:** Pending queues store the exact signed contact message bytes (including any invitation proof). A queued `contact_accept`/`contact_reject` remains verifiable against its original `request_id` unless the underlying request expired, was canceled, or its sender's credential rotated. Clients refresh/verify current credentials before accepting.

### B.3 Confidential Signaling & TURN Relays

| ID | Client Message (`type` & fields) | Directory Response & Forwarded Event | Normative Rules |
| :--- | :--- | :--- | :--- |
| `WSS-15` | `prekey_put`: `rid`, `prekey` | `prekey_updated`: `rid`, `prekey_id`, `prekey_hash` | §3.1.1 `[PRE-01]`/`[PRE-02]`; current credential, valid X25519 key uniqueness, `not_before` `±60s`, `<= 900s` TTL, 120s in-session replacement rate limit; `invalid_request`, `stale_credential`, `rate_limited`. |
| `WSS-16` | `prekey_get`: `rid`, `session_id`, `to`, `timestamp`, `sender_credential_hash`, `recipient_credential_hash`, `signature` | Target event `prekey_request` (same fields + `from`); requester response `prekey_result`: `rid`, `session_id`, `prekey`, `reply_signature` | §3.1.1 `[PRE-03]`; 5s target reply window; uniform `peer_unavailable` on offline/refusal/timeout; `rate_limited` on caller quota. |
| `WSS-17` | `prekey_reply`: `rid`, `session_id`, `to`, `prekey`, `signature` | No separate ack to target; delivered to requester as `prekey_result` | §3.1.1 `[PRE-03]`; bound to exact signed intent `Q`; mismatched/late replies dropped without creating a grant. |
| `WSS-18` | `connect_offer` / `connect_answer`: `session_id`, `from`, `to`, `timestamp`, `sender_credential_hash`, `recipient_credential_hash`, `key_ref`, `enc`, `ciphertext`, `signature` | Exact signed envelope forwarded verbatim | §3.1.2; correlated by `session_id` (no `request_id`); max 32 KiB; returns `signaling_error(stale_prekey)` if granted offer prekey became invalid before routing; exact replays cached. |
| `WSS-19` | `connect_reject`: `session_id`, `from`, `to`, `timestamp`, `reason`, `sender_credential_hash`, `recipient_credential_hash`, `signature` | Exact signed object forwarded verbatim | §3.1.2; `from` MUST match authenticated session user; `reason` enum & session checks enforced. |
| `WSS-20` | `relay_config`: `rid` | `relay_config_result`: `rid`, `servers` (array of `{ url, realm }`), `credentials_available` (boolean) | §3.2; returns empty `servers` list when TURN is unconfigured. |
| `WSS-21` | `relay_credentials`: `rid`, `url` | `relay_credentials_result`: `rid`, `url`, `username`, `password`, `expires_at` | §3.2; configured `url` only, opaque per-allocation credentials; `relay_unavailable`, `rate_limited`, `quota_exceeded`. |

* **Signaling error & reconnect hygiene:** Routing failures on `WSS-18`/`WSS-19` emit `{ "type": "signaling_error", "session_id", "code" }` (a directory hint, never peer-signed consent and never triggering UDP packets). `stale_prekey` applies solely to `WSS-18` offers with a prior grant. Any WSS disconnect/reconnect cancels pending intents and grants; old-session buffered signaling events MUST NEVER be replayed into a new WSS session (established QUIC connections continue subject to credential and contact validity).

---

## Appendix C. Normative State Transitions

### C.1 Credential Recovery & Ordinary Rotation

| ID | Current State & Event | Required Normative Transition |
| :--- | :--- | :--- |
| `REC-03` | Verified pin `(g, r)`; valid same-generation credential `(g, r + 1)` extending pinned hash | Durably advance pin to `(g, r + 1)`, close/invalidate sessions bound to `(g, r)`, surface non-intrusive rotation notice. |
| `REC-04` | Valid same-generation credential on a divergent branch (fork at equal or earlier revision) | Durably set fork flag; block new sessions and close existing sessions with peer. Never pick a higher revision on a forked branch automatically. |
| `REC-05` | Valid root-signed checkpoint `(g', 0)` with `g' > g` (plus valid active suffix) | Atomically adopt new generation/head `(g', r')` and clear all lower-generation fork state, even if generation `g` hit revision `1024`. |
| `REC-06` | Credential with `g' < g`, or same-branch `r' < r` | Reject rollback; keep existing durable floor unchanged. |
| `REC-07` | Initiating root recovery challenge | Verify `checkpoint` signature/proof and `checkpoint.generation == generation` (`[REC-01]`) against local floor before signing `g + 1`. Root challenge survives concurrent active rotations (`r -> r + 1`); only a generation/checkpoint change invalidates it. Persist signed replacement before HTTP submit; retry lost responses with the exact same signed body. |
| `REC-08` | Own account head unexpectedly changed (`[REC-02]`) | Alert user of possible compromise, block automatic adoption, distinguish verified root/active replacement from unverifiable server error, offer root recovery. |

### C.2 Confidential Rendezvous, TURN Fallback & Session Upgrade

| ID | Current State & Event | Required Normative Transition |
| :--- | :--- | :--- |
| `ICE-01` | Idle + user/outbox-approved connection attempt | Refresh peer credential via `credential_get`; send signed `prekey_get` (`[PRE-03]`) with fresh `session_id` (5s deadline). |
| `ICE-02` | `prekey_result` received & verified | Seal `"direct"` `connect_offer` (or authorized `"fallback"`/`"upgrade"`) within grant TTL (`<= 30s`). On `stale_prekey`, restart `ICE-01` with a fresh `session_id` and bounded backoff. |
| `ICE-03` | Both sealed envelopes verified & decrypted | Resolve glare by raw 32-byte `root_key` (greater wins); run paced authenticated STUN checks (`10s` direct/upgrade, `15s` fallback; max 20/s, 400 total). Zero probes to unverified/denied IPs (§3.1.3). |
| `ICE-04` | Controlled agent processes valid regular nomination (`USE-CANDIDATE`) | Install `[QUIC-01]` pre-TLS admission tuple `(socket/allocation, peer_ip, peer_port, peer_credential, session_id)` **before** sending STUN success response; controller dials QUIC only after receiving verified STUN success. |
| `ICE-05` | `"direct"` ICE checks fail / time out (10s) | Controlled peer sends signed `connect_reject("no_viable_path")` and retains failed `session_id` for up to 15s. Controlling peer either initiates **one** fresh `"fallback"` offer (`replaces = direct_id`) or immediately sends terminal `connect_reject("policy" \| "no_viable_path")`. |
| `ICE-06` | `"fallback"` has no allowed `"relay"` candidates or checks fail (15s) | Terminate attempt, surface `no_viable_path` or `relay_unavailable` (distinct from `peer_offline`); future retries start fresh in `"direct"` mode with backoff. |
| `ICE-07` | Nomination + QUIC mTLS + `HELLO` + `CHAT_OPEN` succeed | Session `Established`. Any SPKI, tuple, or `HELLO` mismatch closes immediately (`0x0101 PROTOCOL_ERROR`) without downgrade. |
| `ICE-08` | Established relayed session + direct `"upgrade"` initiated | Keep relayed session live; run `ICE-01`–`ICE-04` with `mode = "upgrade"`, `replaces = relayed_id`, direct candidates only. On failure, continue relayed session unchanged. |
| `ICE-09` | `"upgrade"` QUIC session completes `HELLO` + `CHAT_OPEN` | Freeze new sends on old relayed session, drain in-flight ACKs up to 5s under a single outbox scheduler, pause/re-offer files and retry unacked messages on new direct session, close old session with `0x0105 SESSION_SUPERSEDED`. |
| `ICE-10` | Peer credential change or `contact_remove` | Cancel in-flight rendezvous/grants, close superseded QUIC sessions, pause/require re-approval (recovery) or cancel (removal) file transfers (§4.2, §5.3). |

* Setup deadline expiry (`30s`) erases ephemeral keys and ICE state while retaining 120s replay records (§3.1.2). Late `connect_reject` frames never tear down an already-established QUIC connection.

### C.3 File Transfer State Machine (Scoped per `(sender_root, direction, transfer_id)`)

| ID | Current State & Event | Required Normative Transition |
| :--- | :--- | :--- |
| `FILE-02` | Unknown `id` + valid `FILE_OFFER` | Enter `Pending`; enforce size/concurrency/disk quotas; prompt user (unless auto-resuming an already-accepted paused transfer). |
| `FILE-03` | `Pending` + user accept | Durably persist accepted metadata and verified partial `offset`; send `FILE_ACCEPT(offset, prefix_sha256)`; sender verifies prefix before opening stream `0x03`. |
| `FILE-04` | `Accepted` + matching `0x03` stream header | Enter `Streaming`; verify exact `start_offset`, stage to exclusive no-follow temp file with per-write quota reservation and streaming SHA-256; reject duplicate streams. |
| `FILE-05` | `Streaming` + exact `(size - offset)` bytes + `FIN` | Verify full SHA-256, write durable finalization intent, publish via no-clobber rename (`RENAME_NOREPLACE`), apply OS quarantine, durably commit completion record, send `FILE_COMPLETE`. |
| `FILE-06` | `Accepted` / `Streaming` + QUIC disconnect or upgrade | Enter `Paused` (non-terminal); `fsync` durable partial progress; sender re-sends identical `FILE_OFFER` on new session to resume from verified prefix. |
| `FILE-07` | Non-terminal + `FILE_CANCEL` | Enter `Canceled` (terminal); reset stream, delete partial temp file unless user chose to keep it, retain terminal record. |
| `FILE-08` | Non-terminal + I/O, hash, prefix, source, or state error | Enter `Failed` (terminal); retain failure `reason`, reset stream, send `FILE_FAILED`; any later retry MUST use a new `transfer_id` with user consent. |
| `FILE-09` | Identical `FILE_OFFER` matching retained terminal `id` | Reply idempotently with `FILE_COMPLETE`, `FILE_REJECT("canceled")`, or `FILE_FAILED(original_reason)` without allocating storage or opening streams. |
| `FILE-10` | Reused `id` with altered metadata, or conflicting second `FILE_ACCEPT` | Emit `FILE_FAILED("metadata_conflict" \| "invalid_state")`, reset stream, never touch existing completed files/records. |
| `FILE-11` | Invalid `sender_root` (`[FILE-01]`), unnegotiated `0x03` stream, or framing error | Close entire QUIC connection with `0x0101 PROTOCOL_ERROR`. |

* Receiver's durable completion record is authoritative: if `FILE_CANCEL` races with an already-committed completion, receiver preserves the published file and replies `FILE_COMPLETE`. Senders waiting for a lost `FILE_COMPLETE` after sending `FIN` re-send the identical `FILE_OFFER` on reconnect (`FILE-09`) and MUST NOT mark the transfer complete until `FILE_COMPLETE` arrives.

---

## Appendix D. Initial Adversarial Conformance Cases (Informative Test Plan)

These deterministic state-machine fixtures should be encoded alongside property-based permutation tests verifying that no active-key action can cross a generation boundary. `R(g)` denotes a valid root-signed `(g, 0)` checkpoint; `C(g, r)` denotes a valid active-signed credential at generation `g`, revision `r`. Negative variants should mutate one field or signature byte at a time.

| Case | Scenario / Input Ordering | Expected Conformance Outcome |
| :--- | :--- | :--- |
| `T-01` | `R(1)` → `C(1, 1024)` (cap reached) → submit `R(2)` | `R(2)` accepted; active revision cap cannot block root recovery. |
| `T-02` | Request root challenge at `C(1, 4)`; active rotates to `C(1, 5)`; submit `R(2)` | `R(2)` succeeds; root challenge binds `(1, hash(R(1)))`, independent of active revision. |
| `T-03` | Root challenge at `R(1)`, malicious server returns unsigned `generation = uint64_max - 1` | Client rejects before signing (`[REC-01]`: `checkpoint.generation != generation` / overflow check). |
| `T-04` | Peer holds pinned floor `R(3)`; malicious directory serves valid `R(2)` | Peer rejects rollback (`REC-06`); note a fresh device with no floor cannot detect suppression. |
| `T-05` | Pin `C(1, 4)` on branch A; receive valid `C(1, 5)` on branch B diverging at `r = 2`; later receive `R(2)` | Fork flagged & sessions blocked at `C(1, 5)` (`REC-04`); `R(2)` supersedes fork and restores communication (`REC-05`). |
| `T-06` | `POST /v0.2/credential/replace` (`R(2)`) HTTP response lost; client retries identical signed `R(2)` | Server returns committed result idempotently; client never signs a second conflicting `R(2)`. |
| `T-07` | Valid `[INV-01]` `invite_proof` bound to Alice copied into Mallory's signed `contact_request` | Rejected (`sender_username` / `sender_credential_hash` mismatch in `I`); `invite_seed` never exposed. |
| `T-08` | Exact byte-identical replay of an already-submitted `contact_request` with spent invitation | Uniform `contact_request_received`; no duplicate queue entry or error oracle. |
| `T-09` | Target has `presence_policy = "nobody"`; caller attempts passive prekey fetch | No passive endpoint exists; `[PRE-03]` requires signed `prekey_get` intent forwarded to target (which logs attempt and may decline silently -> `peer_unavailable`). |
| `T-10` | Client crashes 20s after `prekey_put`, reconnects on new WSS session | Old session prekeys & grants cleared (`[PRE-01]`); immediate new `prekey_put` permitted without 120s cooldown; `peer_online` emitted only once both valid profile + prekey are installed (`[PRE-02]`). |
| `T-11` | Granted `PK1` rotated in-session to `PK2` while `PK1` unexpired within 120s grace | Bound `PK1` offer still routed; once `PK1` expires or passes 120s grace (or session resets), returns `stale_prekey` -> fresh `session_id` & intent. |
| `T-12` | Unsolicited QUIC `Initial` sent to UDP port before `USE-CANDIDATE` STUN success | Silently dropped before TLS (zero certificate disclosure, `[QUIC-01]`); accepted only after exact nominated tuple is installed. |
| `T-13` | `"direct"` ICE fails; controlling peer local policy forbids all TURN relays | Controller immediately sends signed `connect_reject("policy")` referencing failed direct `session_id`; controlled peer stops waiting immediately. |
| `T-14` | Discoverable phonebook entry advertises `avatar_hash` | Zero automatic fetch or decode (`[AVA-02]`); explicit user click verifies `SHA-256`, RIFF/WebP structural bounds (`[AVA-01]`), and decodes in safe/sandboxed decoder. |
| `T-15` | `FILE_CANCEL` or `FILE_FAILED` carries `sender_root` equal to neither peer's `root_key` | QUIC connection closed immediately with `0x0101 PROTOCOL_ERROR` (`[FILE-01]`). |
| `T-16` | Terminally failed file `id` re-offered with identical metadata after reconnect | Receiver returns stored original `FILE_FAILED(reason)` without opening a stream (`FILE-09`). |
| `T-17` | Routine `credential_get` poll on migrated contact without `include_migration` | Response omits migration object; setting `include_migration: true` returns header only, and `migration_get` paginates `legacy_rotations` separately. |
| `T-18` | Valid mTLS handshake completes, then peer `HELLO` advertises mismatched `credential_head` or `session_id` | Connection closed with `0x0101 PROTOCOL_ERROR` before `CHAT_OPEN` or file frames (`§4.1`). |

**Recommended implementation order:**
1. Strict Ed25519 / X25519 / HPKE / BIP-39 HKDF primitives, credential chains, and known-answer byte test vectors (§1, §8).
2. Directory v0.2 HTTP/WSS authentication, credential rotation/recovery, v0.1 migration, and signed signaling prekeys (§1.4–1.5, §3.1.1, §9).
3. HPKE-sealed ICE, candidate address policy, `[QUIC-01]` pre-TLS admission gating, `HELLO` consistency, and root-scoped chat namespaces (§3.1.2–3.1.3, §4).
4. Dedicated `0x03` unidirectional file transfer streams, prefix resumption, and crash-safe finalization (§5).
5. Opt-in phonebook discovery, signed profiles, and proof-of-possession contact invitations (§2.1, §2.3–2.5).
6. Optional `<= 128x128` static WebP avatars and TURN over UDP relay fallback + direct upgrade (§2.2, §3.2).

Formal machine-checked modeling of credential forks, directory suppression boundaries, and root recovery is recommended prior to claiming formal security assurance.
