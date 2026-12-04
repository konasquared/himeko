# Himeko (v0.1)

Himeko is a simple, private end-to-end encrypted peer-to-peer messaging system built on **QUIC over UDP** with mutual TLS 1.3 (Ed25519 identity certificates), **ICE (RFC 8445)** NAT traversal, and a lightweight **directory/signaling server**.

Directory servers handle username registration, contact-only online presence, and ICE signaling rendezvous—they never see chat contents or store message history.

## Architecture Overview

- **`directory/` (Python / FastAPI + SQLite)**
  - Challenge-response Ed25519 registration (`POST /register/challenge`, `POST /register`), user lookup (`GET /users/{username}`, `GET /users`), and dual-signed key rotation (`POST /rotate-key`).
  - WebSocket signaling & contact-only presence (`/ws`): single-use auth challenges, contact requests/accepts/rejects/removals, and signed `connect_offer` / `connect_answer` / `connect_reject` forwarding.
- **`client/` (Go + Bubble Tea TUI)**
  - `internal/crypto`: Canonical length-prefixed signing inputs (`SIGN_INPUT`, `CAND_ENC`), 60-digit Safety Numbers, and self-signed Ed25519 X.509 certificates.
  - `internal/store`: Atomic `0600` identity persistence, TOFU key pinning & key mismatch tracking, durable outbox-before-send, and bounded (10k / 30d) message deduplication.
  - `internal/directory`: HTTP + auto-reconnecting WSS signaling client with ±60s freshness checks.
  - `internal/ice`: STUN (RFC 5389), single-socket STUN/QUIC demultiplexer (`DemuxConn`), `host` / `srflx` / NAT-PMP & PCP `mapped` candidate gathering, and ICE connectivity checks & nomination.
  - `internal/p2p`: QUIC v1 (`himeko/0.1` ALPN, 0-RTT disabled) mTLS endpoint with exact 32-byte Ed25519 SPKI pinning and deadlock-free Control/Chat startup.
  - `internal/app`: Client engine orchestrating lifecycle, key rotation & mismatch blocking, simultaneous-offer glare resolution, `no_viable_path` backoff retries, and FIFO outbox delivery + read receipts.
  - `internal/tui` & `cmd/himeko`: Responsive split-pane terminal UI with first-run onboarding, delivery marks (`◷` / `✓` / `✓✓`), Safety Number verification modal, and key-mismatch warnings.

## Prerequisites

- **Python 3.11+** (a preconfigured virtualenv lives in `directory/.venv`)
- **Go 1.24+** (tested with Go 1.27)

## Running Locally (Two Clients: `alice` and `bob`)

### 1. Start the Directory Server

From the repository root (`himeko/`):

```bash
cd directory
.venv/bin/python -m himeko_dir --host 127.0.0.1 --port 8000 --db /tmp/himeko_dir.db
```

*(For TLS/HTTPS locally, pass `--tls-cert cert.pem --tls-key key.pem` and `--insecure-tls` on the clients.)*

### 2. Build the Go TUI Client

From `client/`:

```bash
cd client
go build -o /tmp/himeko ./cmd/himeko
```

### 3. Launch Alice (Terminal 1)

```bash
/tmp/himeko --profile alice --server http://127.0.0.1:8000 --username alice --no-mapped
```

*(If you omit `--username`, Himeko opens the interactive first-run onboarding screen.)*

### 4. Launch Bob (Terminal 2)

```bash
/tmp/himeko --profile bob --server http://127.0.0.1:8000 --username bob --no-mapped
```

### 5. Connect & Chat

1. In **Alice's** terminal, add Bob:
   ```text
   /add bob
   ```
2. In **Bob's** terminal, Bob sees the pending request in the left sidebar and accepts:
   ```text
   /accept alice
   ```
3. Verify each other's 60-digit Safety Number out-of-band:
   ```text
   /verify
   ```
4. Type messages in the composer and press `Enter`!
   - Delivery marks: `◷` queued in outbox, `✓` delivered, `✓✓` read.
   - Useful commands: `/help`, `/verify`, `/rotate`, `/approve-key <user>`, `/remove <user>`, `/quit`.
   - Shortcuts (when sidebar is focused via `Tab`): `Up`/`Down` select contact, `a` add contact, `v` verify Safety Number, `?` help, `PgUp`/`PgDn` scroll chat.

## CLI Flags (`himeko`)

- `--data-dir <path>`: Base profile storage directory (default: `~/.himeko`)
- `--profile <name>`: Profile subdirectory under `<data-dir>/profiles/<name>`
- `--server <url>`: Directory server URL
- `--username <name>`: Username for first-run registration
- `--stun <host:port>`: Optional STUN server(s) for `srflx` candidates (repeatable or comma-separated)
- `--omit-host-candidates`: Omit LAN `host` ICE candidates for IP privacy
- `--no-mapped`: Disable NAT-PMP / PCP port mapping
- `--insecure-tls`: Skip TLS certificate verification for self-signed dev HTTPS directory servers

## Running Tests

### Python Directory Server Tests

```bash
cd directory
.venv/bin/python -m unittest discover -s tests -v
```

### Go Client Tests

```bash
cd client
go test -race ./...
```
