# Himeko Protocol (v0.1 Draft)

A simple, private E2EE & P2P communication protocol.

## Overview

Himeko is a protocol for communicating directly peer-to-peer over the Internet while keeping
conversations end-to-end encrypted and users easy to discover.

Himeko is split into two components:

1. **Directory Servers** — Lightweight servers that map usernames to public keys, manage
   contact-only online presence, and act as a signaling rendezvous for ICE NAT traversal.
   Directory servers never see message contents and do not store chat history.
2. **P2P Wire Protocol** — A direct **QUIC over UDP** protocol between peers, authenticated and
   encrypted via mutual TLS 1.3 using each user's Ed25519 identity keypair.

### v0.1 Scope & Explicit Boundaries

* **Single-directory only:** Both peers must be registered on the same directory server.
  Cross-directory federation (`alice@dir-a.example` ↔ `bob@dir-b.example`) is deferred to v0.2+.
* **Single-device identity:** One Ed25519 identity keypair per user, with signed key rotation
  (§1.3). Multi-device per-device subkeys are deferred to a future revision.
* **Direct P2P only (ICE):** Connections use direct UDP via ICE (RFC 8445). If no direct path
  exists (e.g., strict symmetric NATs on both ends), connection setup fails with a distinct
  `no_viable_path` result. UDP relay fallback is planned for v0.2.
* **Text messaging with JSON payloads:** Online-only delivery with client-side outbox queuing.
  File sharing, voice calls, and compact binary serialization are planned extensions (§5).

---

## 1. Identity, Cryptography & Threat Model

### 1.1 User Identity

Every Himeko user generates a long-term **Ed25519** keypair locally on their client:

* **Private key:** Stored securely on the client; never transmitted to any server or peer.
* **Public key:** 32 raw bytes, represented as standard base64 (with padding) in JSON. Serves as
  the user's canonical cryptographic identity.
* **Username format:** 3–32 ASCII characters matching `^[a-z0-9._-]+$` (case-normalized to
  lowercase before storage and signing).

### 1.2 Canonical Signing Encoding

To avoid JSON whitespace or key-ordering ambiguity, all Ed25519 signatures in Himeko are computed
over a deterministic binary encoding of ordered fields:

```text
LP(field) = uint32_be(len(field_bytes)) || field_bytes
SIGN_INPUT(f_1, ..., f_n) = LP(f_1) || LP(f_2) || ... || LP(f_n)
```

* UTF-8 strings are encoded as their raw UTF-8 bytes.
* Public keys and nonces are encoded as their raw byte values (not base64).
* Fixed-width integers (timestamps, ports, priorities) are encoded in big-endian byte order.
* Every signature begins with a domain separation string (e.g., `"himeko-register-v0.1"`) and
  includes the directory server's normalized origin (e.g., `"https://dir.example.com"`, scheme +
  lowercase host + non-default port, no trailing slash) to prevent cross-protocol and
  cross-directory replay attacks.

### 1.3 Trust Model (TOFU, Key Pinning, Safety Numbers & Rotation)

* **First contact (TOFU):** When contacting a new user, the client fetches their Ed25519 public
  key from the directory server. Once the contact is mutually accepted, the client **pins**
  `(username, directory_origin, public_key)` locally.
* **Inbound & outbound enforcement:** Once pinned, the pinned key MUST be used for both outbound
  mTLS verification and inbound contact auto-accept / offer verification.
* **Out-of-band verification (Safety Number):** Clients MUST support displaying a pairwise
  60-digit **Safety Number** for any contact:
  1. Sort the two raw 32-byte Ed25519 public keys lexicographically: `(pk_lo, pk_hi)`.
  2. Compute `digest = SHA-512("himeko-safety-number-v0.1" || pk_lo || pk_hi)` (64 bytes).
  3. Split the first 60 bytes into twelve 5-byte chunks; interpret each chunk as an unsigned
     40-bit big-endian integer, compute `chunk % 100000`, and zero-pad to 5 decimal digits.
  4. Display as 12 groups of 5 digits (e.g., `12345 67890 ...`).
* **Signed Key Rotation:** To rotate keys without triggering a false MITM alarm, a user produces a
  dual-signed rotation statement:
  ```text
  ROT_BODY = SIGN_INPUT(
      "himeko-key-rotate-v0.1",
      directory_origin,
      username,
      old_pubkey_raw,
      new_pubkey_raw,
      uint64_be(timestamp_unix_s)
  )
  sig_old = Ed25519_Sign(old_privkey, ROT_BODY)
  sig_new = Ed25519_Sign(new_privkey, ROT_BODY)
  ```
  * The user submits `(new_pubkey, timestamp, sig_old, sig_new)` to `POST /rotate-key` on the
    directory server. The directory verifies both signatures and stores the rotation statement so
    contacts can fetch it when next looking up the user (and forwards it over WSS to currently
    online contacts).
  * A peer holding `old_pubkey` pinned MAY automatically update the pin to `new_pubkey` only if
    both `sig_old` (under the currently pinned key) and `sig_new` (under `new_pubkey`) verify,
    and `timestamp` is newer than any prior rotation.
  * **Unauthenticated key replacement:** If a directory returns a different public key without a
    valid dual-signed rotation chain from the pinned key (e.g., lost device or malicious server),
    the client MUST block automatic connection, warn the user prominently, and require explicit
    manual approval (ideally after verifying the new Safety Number).

### 1.4 Threat Model

**What the directory server CAN do:**
* **Substitute keys on first contact:** Under TOFU, a malicious directory can return an
  attacker-controlled public key before a contact is pinned (mitigated by verifying Safety
  Numbers out of band).
* **Observe metadata:** The directory sees registered usernames, mutually accepted contact
  relationships (contact graph), online presence, signaling timestamps, and IP addresses
  advertised during ICE rendezvous.
* **Denial of service:** The directory can drop, delay, or refuse signaling and registration
  requests.

**What the directory server CANNOT do:**
* **Read or tamper with chat messages:** All peer-to-peer traffic is protected by QUIC + TLS 1.3
  mTLS directly between the two peers.
* **Impersonate a pinned contact:** Once a peer's public key is pinned, mTLS rejects any peer that
  cannot prove possession of the pinned private key.
* **Forge signaling offers or inject victim IPs:** Offers, answers, rejections, and contact
  requests are signed by the sending peer's Ed25519 key; peers discard any signaling message whose
  signature fails verification.

**Transport-only E2EE boundary:** In v0.1, confidentiality and authenticity come from the QUIC
mTLS transport. This remains end-to-end encrypted across direct P2P links and any future UDP relay
(which can observe metadata and drop/delay packets, but cannot decrypt or forge payloads). If a
future version adds server-side store-and-forward offline messaging, message-level E2EE (such as
X3DH + Double Ratchet or MLS) will be required.

---

## 2. Directory Server Protocol

Directory servers expose an **HTTPS** API for registration, key rotation, and discovery, plus a
**WebSocket (WSS)** endpoint for presence and ICE signaling.

Directory servers MUST enforce per-IP and per-account **rate limits** on registration, challenge
issuance, contact requests, pending request queue depth, and connection offers.

### 2.1 Registration (Expiring Single-Use Challenge)

1. **Request challenge:** `POST /register/challenge`
   * Request: `{ "username": "alice", "public_key": "<base64-32B>" }`
   * Server checks that `username` is valid and untaken, generates a random 32-byte `nonce` tied
     to `(username, public_key)` with a 60-second TTL, and returns:
     ```json
     { "nonce": "<base64-32B>", "expires_at": 1733349344 }
     ```
2. **Submit signed registration:** `POST /register`
   * Client signs:
     ```text
     SIGN_INPUT("himeko-register-v0.1", directory_origin, username, raw_pubkey, raw_nonce)
     ```
   * Request:
     ```json
     {
       "username": "alice",
       "public_key": "<base64-32B>",
       "nonce": "<base64-32B>",
       "signature": "<base64-64B>"
     }
     ```
   * Server verifies the challenge exists, has not expired or been used, consumes it atomically,
     verifies the signature, stores `(username, public_key)`, and returns `201 Created`.

### 2.2 User Discovery

* `GET /users/{username}` — Returns `{ "username", "public_key", "rotation": <optional latest signed rotation> }`.
  * **Privacy rule:** This endpoint MUST NOT expose `online` status to unauthenticated callers or
    non-contacts.
* `GET /users` — Optional directory listing (returns usernames only; disabled or restricted at the
  operator's discretion).

### 2.3 Key Rotation Endpoint

* `POST /rotate-key` — Accepts `{ "username", "new_public_key", "timestamp", "sig_old", "sig_new" }`
  as defined in §1.3. Server verifies both signatures against the currently registered key and
  `new_public_key`, updates the user's active public key, stores the rotation statement, and
  notifies online contacts over WSS with a `peer_key_rotated` event.

### 2.4 Presence & Signaling Session (WSS)

Online clients maintain a persistent WebSocket connection to `GET /ws`.

#### Authentication Handshake (Single-Use Challenge)
1. Immediately on connect, the server generates a random 32-byte `nonce` (30-second TTL) and
   sends:
   ```json
   { "type": "auth_challenge", "nonce": "<base64-32B>" }
   ```
2. The client signs:
   ```text
   SIGN_INPUT("himeko-ws-auth-v0.1", directory_origin, username, raw_pubkey, raw_nonce)
   ```
   and responds:
   ```json
   {
     "type": "auth_response",
     "username": "alice",
     "signature": "<base64-64B>"
   }
   ```
3. The server verifies the signature against the registered `public_key` for `alice`, consumes the
   nonce, marks `alice` online, and replies:
   ```json
   {
     "type": "auth_ok",
     "online_contacts": ["bob"],
     "pending_contact_requests": [ ... ]
   }
   ```
4. **Contact-only presence notifications:**
   * When `alice` comes online or disconnects, the directory sends
     `{ "type": "peer_online", "username": "alice" }` or
     `{ "type": "peer_offline", "username": "alice" }` **only** to users with whom `alice` has a
     mutually accepted contact relationship.
   * Users may remove/block a contact via `{ "type": "contact_remove", "username": "bob" }` over
     WSS, revoking presence visibility and blocking future signaling from that user.

### 2.5 First-Contact Flow (Separated from NAT Rendezvous)

First-time contact requests do **not** include IP addresses or ICE candidates. This prevents
leaking IP addresses to strangers and avoids storing stale NAT candidates while a peer is offline.

1. **Send request (`contact_request`):** Alice signs:
   ```text
   SIGN_INPUT("himeko-contact-req-v0.1", directory_origin, request_id, "alice", "bob", uint64_be(timestamp))
   ```
   and sends over WSS:
   ```json
   {
     "type": "contact_request",
     "request_id": "<uuid>",
     "to": "bob",
     "timestamp": 1733349284,
     "signature": "<base64-64B>"
   }
   ```
2. **Delivery & expiry:**
   * If Bob is online, the directory forwards the request (attaching `from: "alice"` and Alice's
     `public_key`).
   * If Bob is offline, the directory stores the request in Bob's pending queue with an explicit
     TTL (default **7 days**) and bounded queue size per recipient/sender.
3. **Consent (`contact_accept` / `contact_reject`):**
   * Bob verifies Alice's signature against the provided `public_key` and prompts the user.
   * If Bob accepts, Bob pins `(alice, directory_origin, alice_pubkey)` locally and sends a signed
     `contact_accept` referencing `request_id`:
     ```text
     SIGN_INPUT("himeko-contact-accept-v0.1", directory_origin, request_id, "bob", "alice", uint64_be(timestamp))
     ```
   * The directory records the mutual contact relationship (enabling presence and rendezvous) and
     forwards `contact_accept` to Alice (or queues it until Alice logs in).
   * Once accepted and both peers are online, either peer starts a **fresh ICE rendezvous** (§2.6)
     with current candidates.

### 2.6 ICE Connection Rendezvous & NAT Traversal

Himeko uses **ICE (RFC 8445)** over the directory WebSocket to discover working UDP paths,
perform authenticated connectivity checks, discover peer-reflexive addresses, and nominate a
candidate pair before starting QUIC.

#### Candidate Types & Privacy
Each client binds a single local UDP socket (reused for STUN/ICE and QUIC) and gathers candidates:

| `kind` | Description |
| :--- | :--- |
| `"host"` | Local interface IP (IPv6 and/or IPv4) and UDP port. Clients SHOULD offer a privacy setting to omit `"host"` candidates to avoid exposing LAN IPs. |
| `"mapped"` | External IP:port mapped via UPnP / NAT-PMP / PCP. Clients MUST request a finite lease (e.g., 300–3600s) and renew at half-lifetime while active, releasing on exit. |
| `"srflx"` | Server-reflexive public IP:port learned via STUN. |
| `"relay"` | *(Reserved for v0.2)* Relayed candidate from a TURN/UDP relay. |

* **IPv6 priority:** Clients MUST support IPv6 candidates and prioritize direct IPv6 candidate
  pairs alongside standard RFC 8445 priority ordering, as IPv6 frequently avoids NAT entirely.

#### Signed Offer & Answer Flow

1. **Offer (`connect_offer`):** Alice generates a `session_id` (UUIDv4), ICE credentials
   (`ice_ufrag`, `ice_pwd`), and her candidate list. She signs:
   ```text
   CAND_ENC = uint32_be(len(candidates)) || concat(
       LP(c.kind) || LP(c.ip) || uint16_be(c.port) || uint32_be(c.priority) || LP(c.foundation)
       for c in candidates
   )
   SIGN_INPUT(
       "himeko-offer-v0.1", directory_origin, session_id, "alice", "bob",
       uint64_be(timestamp), ice_ufrag, ice_pwd, CAND_ENC
   )
   ```
   and sends over WSS:
   ```json
   {
     "type": "connect_offer",
     "session_id": "<uuid>",
     "to": "bob",
     "timestamp": 1733349284,
     "ice_ufrag": "a1b2c3d4",
     "ice_pwd": "<>=22-char-random-token>",
     "candidates": [
       { "kind": "host", "ip": "2001:db8::42", "port": 51234, "priority": 2122260223, "foundation": "1" },
       { "kind": "srflx", "ip": "203.0.113.10", "port": 49152, "priority": 1686052607, "foundation": "2" }
     ],
     "signature": "<base64-64B>"
   }
   ```
2. **Routing:**
   * Directory verifies mutual contact status (rejecting strangers) and checks if Bob is online.
   * If Bob is offline, directory replies `{ "type": "peer_offline", "session_id": "...", "to": "bob" }`.
   * If Bob is online, directory forwards the offer with `from: "alice"`.
3. **Verification & Answer (`connect_answer`):**
   * Bob verifies `from` is a pinned contact, `timestamp` is fresh (±60s), and `signature` is
     valid under Alice's **pinned** Ed25519 public key. Invalid offers are silently dropped.
   * Bob gathers his candidates on his bound UDP socket, signs a `connect_answer` bound to the
     exact `session_id`, `"bob"`, `"alice"`, `timestamp`, his `ice_ufrag`, `ice_pwd`, and
     candidates using domain `"himeko-answer-v0.1"`, and sends it via WSS.
   * (If Bob refuses or is busy, he sends a signed `connect_reject` with domain
     `"himeko-reject-v0.1"` bound to `(session_id, "bob", "alice", timestamp, reason)`.)
   * Alice verifies Bob's signature under Bob's pinned public key before sending any UDP packets to
     Bob's candidates.

#### Simultaneous Offer Resolution (Session-Level Glare Handling)
When both peers come online with queued messages, simultaneous offers are common:
* If Alice has an in-flight `connect_offer` (`session_A`) to Bob and receives a `connect_offer`
  (`session_B`) from Bob before `session_A` is answered:
  1. Compare the two peers' **raw 32-byte Ed25519 public keys** using unsigned lexicographical
     byte comparison (NOT base64 strings).
  2. The peer with the **greater raw public key** owns the **winning `session_id`**.
  3. Both peers immediately **cancel** the losing `session_id` (discarding its ICE state,
     candidates, and timers) and proceed exclusively with the winning offer (the loser sends a
     `connect_answer` for the winning `session_id`).

#### ICE Connectivity Checks, Socket Demuxing & QUIC Startup
* **Roles:** The winning offerer acts as the **ICE controlling agent** and **QUIC client**; the
  answerer acts as the **ICE controlled agent** and **QUIC server**.
* **Authenticated checks & rate limiting:** Both peers run ICE STUN connectivity checks
  (authenticated with HMAC-SHA1 via `ice_ufrag`/`ice_pwd` per RFC 8445) from their bound UDP
  socket, rate-limited per session (e.g., max 20 checks/sec, paced per RFC 8445 §14).
* **UDP Socket Demultiplexing (RFC 7983 / RFC 9000):** Because STUN/ICE and QUIC share one UDP
  socket, the socket dispatcher inspects the first byte `b0` of each received datagram:
  * `0x00 <= b0 <= 0x03`: Route to the **STUN/ICE** handler.
  * `(b0 & 0x40) != 0` (QUIC fixed bit set): Route to the **QUIC** endpoint.
  * Any other byte value: Drop silently.
  *(Implementation note: QUIC libraries that own their UDP socket typically expose a custom socket
  abstraction — e.g., `AsyncUdpSocket` in `quinn` or a custom `DatagramProtocol` wrapper in
  `aioquic` — to perform this demuxing.)*
* **Nomination & Dial:** Once the controlling agent nominates a working candidate pair, the QUIC
  client initiates the QUIC handshake on that nominated `(local, remote)` address pair over the
  same UDP socket.
* **No Viable Path:** If ICE finishes with no working candidate pair (or times out after 10s), the
  client surfaces a distinct **`no_viable_path`** error (separate from `peer_offline`) so the UI
  and retry backoff logic can inform the user that NAT traversal failed rather than claiming the
  peer is offline.

---

## 3. Peer-to-Peer Wire Protocol

### 3.1 Transport, Certificates & Security Parameters

* **Transport:** QUIC v1 (RFC 9000) over UDP.
* **ALPN Identifier:** `himeko/0.1` (carries the wire protocol version).
* **0-RTT Disabled:** Clients and servers MUST NOT enable or accept QUIC 0-RTT early data
  (RFC 9001 §9.2) in v0.1 to avoid replay hazards on control and chat frames.
* **Keep-alive:** Transport liveness is maintained via QUIC idle timeouts (recommended
  `max_idle_timeout = 30s`) and QUIC `PING` frames; no application-layer `PING`/`PONG` frame is
  used.
* **Mutual TLS (mTLS) with Ed25519 X.509 Certificates:**
  * Both QUIC client and QUIC server MUST present a self-signed X.509 v3 certificate containing
    their Ed25519 identity public key as the SubjectPublicKeyInfo (SPKI).
  * Peers MUST skip CA chain verification and MUST **ignore `notBefore`/`notAfter` validity
    dates** (so long-lived identity certificates never unexpectedly expire).
  * Both peers extract the raw 32-byte Ed25519 public key from the remote certificate and verify
    an **exact byte-for-byte match** against the expected peer public key. Any mismatch MUST abort
    the TLS handshake immediately.

### 3.2 Stream Architecture & Startup

Do **not** rely on hardcoded QUIC stream IDs. Instead, every peer-initiated stream begins with a
**1-byte stream-type header** written immediately upon opening the stream:

| Stream Type Byte | Channel | Direction | Initiator | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | **Control** | Bidirectional | QUIC Client | Session negotiation (`HELLO`) and future call/file signaling |
| `0x02` | **Chat** | Bidirectional | QUIC Client | Ordered text messages, receipts, typing indicators |
| `0x03` *(planned v0.2)* | **File Transfer** | Unidirectional | Either | Metadata header followed by raw file bytes |
| *(planned v0.3)* | **Voice** | QUIC Datagrams (RFC 9221) | Either | Unreliable Opus audio frames |

* Opening duplicate Control (`0x01`) or Chat (`0x02`) streams on a single connection, or sending an
  unknown stream-type byte, is a protocol error (`CONNECTION_CLOSE` with `0x0101 PROTOCOL_ERROR`).

#### Session Startup Sequence (Deadlock-Free)
1. After QUIC mTLS completes, the **QUIC client** opens a bidirectional stream, writes `0x01`
   (Control), and sends `HELLO`.
2. The **QUIC server** reads `0x01` and the client's `HELLO`, selects a mutually supported encoding,
   and replies with its `HELLO` on the Control stream.
3. Immediately after receiving the server's `HELLO`, the **QUIC client** opens a second
   bidirectional stream, writes `0x02` (Chat), and immediately sends a `0x10 CHAT_OPEN` frame.
   * Writing `0x02` + `CHAT_OPEN` guarantees the QUIC server observes the Chat stream right away
     (RFC 9000 §2) and can flush its queued messages immediately, even if the client has no chat
     messages to send.

### 3.3 Binary Framing Format

After the leading 1-byte stream-type header, all Control and Chat stream messages use a
length-prefixed frame:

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
* **`length`** (`uint32`, 4 bytes, big-endian): Byte length of **`payload` only** (excluding the
  5-byte frame header).
* **`payload`** (`length` bytes): Encoded using the negotiated serializer (UTF-8 JSON in v0.1).
* **Maximum payload size:** `65,536` bytes (64 KiB) for Control and Chat frames in v0.1 (total
  frame up to `65,541` bytes). Receivers MUST validate `length <= 65536` **before** allocating a
  payload buffer; if exceeded, close the connection immediately with QUIC application error
  `0x0103 FRAME_TOO_LARGE`.
* **Malformed payloads:** Invalid UTF-8, malformed JSON, or missing required fields MUST close the
  connection immediately with `0x0101 PROTOCOL_ERROR`.
* **Unknown frame types (Forward Compatibility):**
  * `0x00`–`0x7F` (**Critical range**): Unknown frame types MUST close the connection with
    `0x0104 UNSUPPORTED_FRAME`.
  * `0x80`–`0xFF` (**Optional/ignorable extension range**): Receivers MUST validate
    `length <= 65536`, read and discard `length` bytes, and continue processing.

### 3.4 Connection Close & Application Error Codes

Himeko does **not** use application-level `ERROR` or `BYE` frames (which can be lost if followed
immediately by closing the QUIC connection). All graceful and error closures use QUIC
`CONNECTION_CLOSE` (type `0x1d`) with a Himeko application error code and an optional short UTF-8
reason phrase:

| Code | Name | Meaning |
| :--- | :--- | :--- |
| `0x0000` | `NORMAL_CLOSE` | Graceful user/session disconnect |
| `0x0101` | `PROTOCOL_ERROR` | Malformed JSON, duplicate stream, unexpected frame order |
| `0x0102` | `INCOMPATIBLE_ENCODING` | No mutually supported payload serializer |
| `0x0103` | `FRAME_TOO_LARGE` | Payload length exceeded 65,536-byte limit |
| `0x0104` | `UNSUPPORTED_FRAME` | Unknown frame type in critical range (`0x00`–`0x7F`) |
| `0x0105` | `SESSION_SUPERSEDED` | Replaced by a newer connection between the same peers |

### 3.5 Control Stream Frames (`0x01`–`0x0F`)

#### `0x01 HELLO` (Offer / Select)
Protocol version is already negotiated via ALPN (`himeko/0.1`), and peer identity is already
authenticated by mTLS (no unverified username is exchanged).

* **Client `HELLO`:** Lists supported payload encodings in preference order and optional
  capabilities:
  ```json
  {
    "encodings": ["json"],
    "capabilities": ["text"]
  }
  ```
* **Server `HELLO`:** Selects one encoding from the client's list (or closes with
  `0x0102 INCOMPATIBLE_ENCODING`) and returns the intersection of supported capabilities:
  ```json
  {
    "encoding": "json",
    "capabilities": ["text"]
  }
  ```

### 3.6 Chat Stream Frames (`0x10`–`0x1F`, plus optional `0x80+`)

#### `0x10 CHAT_OPEN`
Sent once by the QUIC client immediately after opening the Chat stream (`0x02`):
```json
{}
```

#### `0x11 CHAT_MSG`
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "seq": 42,
  "timestamp": 1733349284123,
  "body": "hello world"
}
```
* `id`: Sender-generated UUIDv4 (or UUIDv7) uniquely identifying this message across retries.
* `seq`: Strictly increasing `uint64` sequence number per `(sender, recipient)` conversation
  (starting at `1`), used for deterministic ordering regardless of clock skew or reconnect
  interleaving.
* `timestamp`: Sender's Unix epoch time in **milliseconds** (informational display hint).
* `body`: UTF-8 text message body.

#### `0x12 CHAT_ACK`
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "delivered"
}
```
* `status`: `"delivered"` or `"read"`.

#### `0x80 TYPING` *(optional ignorable extension)*
```json
{ "active": true }
```

---

## 4. Outbox Persistence, Ordering & Delivery Semantics

Himeko v0.1 is **online-only** — messages are never stored on the directory server. Outbox
reliability rules apply to **every** outgoing message, whether sent on an active connection or
while disconnected (since a live connection can drop before `CHAT_ACK` arrives):

1. **Persist before sending:**
   * When Alice composes a message to Bob, her client assigns a UUID `id` and the next monotonic
     `seq` for Bob, and **durably persists** the message in her local outbox *before* attempting
     transmission.
   * If no QUIC session is active, the client initiates an ICE rendezvous (§2.6) if Bob is online,
     or waits for a `peer_online` notification from the directory server.
2. **Sending & retries:**
   * Within a single Chat stream, outbox messages are sent in FIFO (`seq`) order.
   * Across reconnects, unacknowledged messages are retried with the **exact same `id` and `seq`**.
   * A message is removed from the sender's outbox when it receives a `CHAT_ACK` for `id` with
     `status: "delivered"` **or** `status: "read"` (a `read` receipt implies delivery).
3. **Durable commit & deduplication on receiver:**
   * The receiver MUST durably commit both the received message and its deduplication key
     `(authenticated_peer_pubkey, id)` to local storage **before** sending `CHAT_ACK(delivered)`.
   * If an incoming `(authenticated_peer_pubkey, id)` already exists in the deduplication store,
     the receiver MUST NOT store a duplicate message, but MUST still reply with
     `CHAT_ACK(delivered)` so the sender can clear its outbox.
   * **Bounded retention:** Receivers SHOULD bound the deduplication store per peer (e.g., retain
     the most recent 10,000 IDs or a rolling 30-day window alongside the highest contiguous `seq`
     watermark) so storage does not grow without limit.

---

## 5. Planned Extensions (Post-v0.1)

* **v0.2 — UDP Relay Fallback:** Add a TURN/DERP-style UDP relay (which maintains
  allocations/permissions and can observe metadata or drop/delay packets, while mTLS + QUIC
  preserve message confidentiality and integrity) as an ICE `"relay"` candidate, upgrading to
  direct P2P when holepunching succeeds.
* **v0.2 — File Sharing:** Negotiated on the Control stream (`FILE_OFFER` / `FILE_ACCEPT` /
  `FILE_REJECT` with size and BLAKE3/SHA-256 hash), then streamed over a dedicated unidirectional
  QUIC stream with stream-type byte `0x03`.
* **v0.3 — Voice Calls:** Negotiated on the Control stream (`CALL_INVITE` / `CALL_ACCEPT` /
  `CALL_END`), with Opus audio frames over QUIC Datagrams (RFC 9221):
  `[call_id: u16][seq: u32][timestamp: u32][opus_bytes]`.
* **Federation & Multi-Device:** Cross-directory signaling (`user@directory`) and long-term
  identity keys signing per-device subkeys.
* **Compact Serialization:** Negotiate `"cbor"` or `"msgpack"` via `HELLO.encodings`.
* **Offline Store-and-Forward (Optional):** Would require adding message-level E2EE (e.g.,
  X3DH + Double Ratchet or MLS) above the transport layer.
