package directory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	hcrypto "himeko/client/internal/crypto"
)

func TestHTTPClientRegisterLookupListRotateAndTLS(t *testing.T) {
	pub1, priv1, _ := hcrypto.GenerateKeypair()
	pub2, priv2, _ := hcrypto.GenerateKeypair()
	nonce := bytes.Repeat([]byte{0x42}, 32)

	var (
		mu         sync.Mutex
		registered = make(map[string]ed25519.PublicKey)
		rotations  = make(map[string]*Rotation)
		origin     string
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/register/challenge", func(w http.ResponseWriter, r *http.Request) {
		var req registerChallengeReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(registerChallengeResp{
			Nonce:     hcrypto.EncodeBase64(nonce),
			ExpiresAt: time.Now().Add(60 * time.Second).Unix(),
		})
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		var req registerReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		pub, err := hcrypto.DecodePublicKeyBase64(req.PublicKey)
		if err != nil {
			http.Error(w, "bad pub", http.StatusBadRequest)
			return
		}
		sig, err := hcrypto.DecodeBase64(req.Signature)
		if err != nil {
			http.Error(w, "bad sig", http.StatusBadRequest)
			return
		}
		if !hcrypto.VerifyRegister(pub, origin, req.Username, pub, nonce, sig) {
			http.Error(w, `{"detail":"invalid signature"}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		registered[req.Username] = pub
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(RegisterResult{Username: req.Username, PublicKey: pub})
	})
	mux.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		users := make([]string, 0, len(registered))
		for u := range registered {
			users = append(users, u)
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(listUsersResp{Users: users})
	})
	mux.HandleFunc("/users/", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Path[len("/users/"):]
		mu.Lock()
		pub, ok := registered[u]
		rot := rotations[u]
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"detail": "user not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(UserLookup{Username: u, PublicKey: pub, Rotation: rot})
	})
	mux.HandleFunc("/rotate-key", func(w http.ResponseWriter, r *http.Request) {
		var req rotateKeyReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		newPub, _ := hcrypto.DecodePublicKeyBase64(req.NewPublicKey)
		sigOld, _ := hcrypto.DecodeBase64(req.SigOld)
		sigNew, _ := hcrypto.DecodeBase64(req.SigNew)
		mu.Lock()
		oldPub := registered[req.Username]
		if !hcrypto.VerifyKeyRotate(oldPub, newPub, origin, req.Username, req.Timestamp, sigOld, sigNew) {
			mu.Unlock()
			http.Error(w, "bad rotation sig", http.StatusUnauthorized)
			return
		}
		rot := &Rotation{
			OldPublicKey: oldPub,
			NewPublicKey: newPub,
			Timestamp:    req.Timestamp,
			SigOld:       sigOld,
			SigNew:       sigNew,
		}
		registered[req.Username] = newPub
		rotations[req.Username] = rot
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(UserLookup{Username: req.Username, PublicKey: newPub, Rotation: rot})
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	origin = srv.URL

	c, err := NewClient(srv.URL+"/", WithInsecureSkipVerify(true))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.Origin() != srv.URL {
		t.Fatalf("Origin() = %q, want %q", c.Origin(), srv.URL)
	}

	ctx := context.Background()
	reg, err := c.Register(ctx, "Alice", priv1)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if reg.Username != "alice" || !bytes.Equal(reg.PublicKey, pub1) {
		t.Fatalf("unexpected RegisterResult: %+v", reg)
	}

	users, err := c.ListUsers(ctx)
	if err != nil || len(users) != 1 || users[0] != "alice" {
		t.Fatalf("ListUsers: users=%v err=%v", users, err)
	}

	lookup, err := c.LookupUser(ctx, "alice")
	if err != nil || !bytes.Equal(lookup.PublicKey, pub1) || lookup.Rotation != nil {
		t.Fatalf("LookupUser: %+v err=%v", lookup, err)
	}

	// Missing user returns *HTTPError with 404.
	_, err = c.LookupUser(ctx, "unknown")
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 HTTPError, got %v", err)
	}

	// Rotate key and verify rotation proof.
	rotRes, err := c.RotateKey(ctx, "alice", priv1, priv2, 1733349500)
	if err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if !bytes.Equal(rotRes.PublicKey, pub2) || rotRes.Rotation == nil {
		t.Fatalf("unexpected RotateKey result: %+v", rotRes)
	}
	if err := c.VerifyUserRotation(pub1, 0, "alice", *rotRes.Rotation); err != nil {
		t.Fatalf("VerifyUserRotation: %v", err)
	}
}

func TestWSClientHandshakeSendEventsAndReconnect(t *testing.T) {
	alicePub, alicePriv, _ := hcrypto.GenerateKeypair()
	bobPub, bobPriv, _ := hcrypto.GenerateKeypair()
	bobPub2, bobPriv2, _ := hcrypto.GenerateKeypair()

	now := time.Unix(1733350000, 0)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var (
		connCount atomic.Int32
		received  = make(chan map[string]any, 16)
		origin    string
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		n := connCount.Add(1)

		nonce := bytes.Repeat([]byte{byte(n)}, 32)
		_ = conn.WriteJSON(map[string]any{
			"type":  "auth_challenge",
			"nonce": hcrypto.EncodeBase64(nonce),
		})

		var resp struct {
			Type      string `json:"type"`
			Username  string `json:"username"`
			Signature string `json:"signature"`
		}
		if err := conn.ReadJSON(&resp); err != nil {
			return
		}
		sig, _ := hcrypto.DecodeBase64(resp.Signature)
		if resp.Type != "auth_response" || !hcrypto.VerifyWSAuth(alicePub, origin, resp.Username, alicePub, nonce, sig) {
			_ = conn.WriteJSON(map[string]any{"type": "error", "code": "auth_failed", "message": "bad sig"})
			return
		}

		_ = conn.WriteJSON(map[string]any{
			"type":                     "auth_ok",
			"online_contacts":          []string{"bob"},
			"pending_contact_requests": []any{},
		})

		if n == 1 {
			// Push all event types, then close abruptly to trigger reconnect.
			ts := uint64(now.Unix())
			crSig, _ := hcrypto.SignContactRequest(bobPriv, origin, "req-in", "bob", "alice", ts)
			caSig, _ := hcrypto.SignContactAccept(bobPriv, origin, "req-out", "bob", "alice", ts)
			cands := []hcrypto.Candidate{{Kind: "host", IP: "127.0.0.1", Port: 5000, Priority: 100, Foundation: "1"}}
			offSig, _ := hcrypto.SignConnectOffer(bobPriv, origin, "sess-1", "bob", "alice", ts, "u1", "p1-12345678901234567890", cands)
			ansSig, _ := hcrypto.SignConnectAnswer(bobPriv, origin, "sess-2", "bob", "alice", ts, "u2", "p2-12345678901234567890", cands)
			rejSig, _ := hcrypto.SignConnectReject(bobPriv, origin, "sess-3", "bob", "alice", ts, "busy")
			rotOld, rotNew, _ := hcrypto.SignKeyRotate(bobPriv, bobPriv2, origin, "bob", ts+1)

			events := []any{
				map[string]any{"type": "peer_online", "username": "bob"},
				map[string]any{"type": "peer_offline", "username": "bob"},
				map[string]any{"type": "peer_offline", "session_id": "sess-off", "to": "bob"},
				map[string]any{"type": "contact_request", "request_id": "req-in", "from": "bob", "public_key": hcrypto.EncodeBase64(bobPub), "timestamp": ts, "signature": hcrypto.EncodeBase64(crSig)},
				map[string]any{"type": "contact_accept", "request_id": "req-out", "from": "bob", "public_key": hcrypto.EncodeBase64(bobPub), "timestamp": ts, "signature": hcrypto.EncodeBase64(caSig)},
				map[string]any{"type": "connect_offer", "session_id": "sess-1", "from": "bob", "timestamp": ts, "ice_ufrag": "u1", "ice_pwd": "p1-12345678901234567890", "candidates": cands, "signature": hcrypto.EncodeBase64(offSig)},
				map[string]any{"type": "connect_answer", "session_id": "sess-2", "from": "bob", "timestamp": ts, "ice_ufrag": "u2", "ice_pwd": "p2-12345678901234567890", "candidates": cands, "signature": hcrypto.EncodeBase64(ansSig)},
				map[string]any{"type": "connect_reject", "session_id": "sess-3", "from": "bob", "timestamp": ts, "reason": "busy", "signature": hcrypto.EncodeBase64(rejSig)},
				map[string]any{"type": "peer_key_rotated", "username": "bob", "old_public_key": hcrypto.EncodeBase64(bobPub), "new_public_key": hcrypto.EncodeBase64(bobPub2), "timestamp": ts + 1, "sig_old": hcrypto.EncodeBase64(rotOld), "sig_new": hcrypto.EncodeBase64(rotNew)},
				map[string]any{"type": "error", "code": "rate_limited", "message": "slow down"},
			}
			for _, ev := range events {
				_ = conn.WriteJSON(ev)
			}
			// Read one outbound message before dropping connection.
			var msg map[string]any
			if err := conn.ReadJSON(&msg); err == nil {
				received <- msg
			}
			return
		}

		// Second connection stays open to receive remaining outbound signaling messages.
		for {
			var msg map[string]any
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			received <- msg
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	origin = srv.URL

	c, err := NewClient(srv.URL,
		WithBackoff(20*time.Millisecond, 100*time.Millisecond),
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ws, err := c.ConnectWS(ctx, "alice", alicePriv)
	if err != nil {
		t.Fatalf("ConnectWS: %v", err)
	}
	defer ws.Close()

	// Send one message on first connection, then drain the 11 initial events.
	if err := ws.SendContactRequest(ctx, "out-req-1", "bob", uint64(now.Unix())); err != nil {
		t.Fatalf("SendContactRequest: %v", err)
	}

	var gotTypes []string
	for len(gotTypes) < 12 { // 11 from conn #1 + auth_ok from reconnect conn #2
		select {
		case ev := <-ws.Events():
			switch e := ev.(type) {
			case AuthOKEvent:
				gotTypes = append(gotTypes, "auth_ok")
			case PeerOnlineEvent:
				gotTypes = append(gotTypes, "peer_online")
			case PeerOfflineEvent:
				if e.SessionID != "" {
					gotTypes = append(gotTypes, "peer_offline_offer")
				} else {
					gotTypes = append(gotTypes, "peer_offline")
				}
			case ContactRequestEvent:
				if err := ws.VerifyContactRequest(e); err != nil {
					t.Fatalf("VerifyContactRequest: %v", err)
				}
				gotTypes = append(gotTypes, "contact_request")
			case ContactAcceptEvent:
				if err := ws.VerifyContactAccept(e); err != nil {
					t.Fatalf("VerifyContactAccept: %v", err)
				}
				gotTypes = append(gotTypes, "contact_accept")
			case ConnectOfferEvent:
				if err := ws.VerifyConnectOffer(bobPub, e); err != nil {
					t.Fatalf("VerifyConnectOffer: %v", err)
				}
				// Verify stale timestamp check rejects old offer.
				stale := e
				stale.Timestamp -= 120
				if err := ws.VerifyConnectOffer(bobPub, stale); !errors.Is(err, ErrStaleTimestamp) {
					t.Fatalf("expected ErrStaleTimestamp, got %v", err)
				}
				gotTypes = append(gotTypes, "connect_offer")
			case ConnectAnswerEvent:
				if err := ws.VerifyConnectAnswer(bobPub, e); err != nil {
					t.Fatalf("VerifyConnectAnswer: %v", err)
				}
				gotTypes = append(gotTypes, "connect_answer")
			case ConnectRejectEvent:
				if err := ws.VerifyConnectReject(bobPub, e); err != nil {
					t.Fatalf("VerifyConnectReject: %v", err)
				}
				gotTypes = append(gotTypes, "connect_reject")
			case PeerKeyRotatedEvent:
				if err := ws.VerifyPeerKeyRotated(bobPub, 0, e); err != nil {
					t.Fatalf("VerifyPeerKeyRotated: %v", err)
				}
				_ = bobPriv2 // referenced for clarity
				gotTypes = append(gotTypes, "peer_key_rotated")
			case ServerErrorEvent:
				gotTypes = append(gotTypes, "error")
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for events (got %v)", gotTypes)
		}
	}

	if connCount.Load() < 2 {
		t.Fatalf("expected reconnect (connCount >= 2), got %d", connCount.Load())
	}

	// Send remaining outbound signaling methods on reconnected session.
	cands := []hcrypto.Candidate{{Kind: "srflx", IP: "203.0.113.5", Port: 4000, Priority: 200, Foundation: "2"}}
	ts := uint64(now.Unix())
	if err := ws.SendContactAccept(ctx, "req-in", "bob", ts); err != nil {
		t.Fatalf("SendContactAccept: %v", err)
	}
	if err := ws.SendContactReject(ctx, "req-rej", "bob"); err != nil {
		t.Fatalf("SendContactReject: %v", err)
	}
	if err := ws.SendContactRemove(ctx, "bob"); err != nil {
		t.Fatalf("SendContactRemove: %v", err)
	}
	if err := ws.SendConnectOffer(ctx, "s-off", "bob", ts, "u", "p-123456789012345678901", cands); err != nil {
		t.Fatalf("SendConnectOffer: %v", err)
	}
	if err := ws.SendConnectAnswer(ctx, "s-ans", "bob", ts, "u", "p-123456789012345678901", cands); err != nil {
		t.Fatalf("SendConnectAnswer: %v", err)
	}
	if err := ws.SendConnectReject(ctx, "s-rej", "bob", ts, "busy"); err != nil {
		t.Fatalf("SendConnectReject: %v", err)
	}

	// Verify server received all 7 outbound messages and signatures on signed ones.
	seenSent := make(map[string]bool)
	for len(seenSent) < 7 {
		select {
		case msg := <-received:
			typ, _ := msg["type"].(string)
			seenSent[typ] = true
			if typ == "connect_offer" {
				sigStr, _ := msg["signature"].(string)
				sig, _ := hcrypto.DecodeBase64(sigStr)
				if !hcrypto.VerifyConnectOffer(alicePub, origin, "s-off", "alice", "bob", ts, "u", "p-123456789012345678901", cands, sig) {
					t.Fatalf("server failed to verify client connect_offer signature")
				}
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for outbound messages, saw %v", seenSent)
		}
	}
}
