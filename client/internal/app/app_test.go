package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	hcrypto "himeko/client/internal/crypto"
	"himeko/client/internal/directory"
	"himeko/client/internal/ice"
	"himeko/client/internal/p2p"
	"himeko/client/internal/store"
	"himeko/client/internal/wire"
)

type mockUser struct {
	username string
	pubKey   ed25519.PublicKey
	rotation *directory.Rotation
}

type mockWSConn struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (w *mockWSConn) send(v any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.conn.WriteJSON(v)
}

type mockDirectory struct {
	srv    *httptest.Server
	origin string

	mu            sync.Mutex
	users         map[string]*mockUser
	regChallenges map[string]struct{}
	contacts      map[string]map[string]bool
	pendingReqs   map[string]directory.ContactRequestEvent
	pendingTarget map[string]string
	online        map[string]*mockWSConn

	// Test hook to intercept/delay connect_offer forwarding (used for deterministic glare).
	onConnectOffer func(from, to string, raw map[string]any) bool
}

func newMockDirectory(t *testing.T) *mockDirectory {
	t.Helper()
	m := &mockDirectory{
		users:         make(map[string]*mockUser),
		regChallenges: make(map[string]struct{}),
		contacts:      make(map[string]map[string]bool),
		pendingReqs:   make(map[string]directory.ContactRequestEvent),
		pendingTarget: make(map[string]string),
		online:        make(map[string]*mockWSConn),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/register/challenge", m.handleRegisterChallenge)
	mux.HandleFunc("/register", m.handleRegister)
	mux.HandleFunc("/users/", m.handleGetUser)
	mux.HandleFunc("/rotate-key", m.handleRotateKey)
	mux.HandleFunc("/ws", m.handleWS)

	m.srv = httptest.NewServer(mux)
	norm, err := hcrypto.NormalizeOrigin(m.srv.URL)
	if err != nil {
		t.Fatalf("NormalizeOrigin: %v", err)
	}
	m.origin = norm
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockDirectory) handleRegisterChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username  string `json:"username"`
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	nb64 := hcrypto.EncodeBase64(nonce[:])
	m.mu.Lock()
	m.regChallenges[nb64] = struct{}{}
	m.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"nonce":      nb64,
		"expires_at": time.Now().Add(60 * time.Second).Unix(),
	})
}

func (m *mockDirectory) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username  string `json:"username"`
		PublicKey string `json:"public_key"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	normUser, err := hcrypto.NormalizeUsername(req.Username)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pub, err := hcrypto.DecodePublicKeyBase64(req.PublicKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	nonce, err := hcrypto.DecodeBase64(req.Nonce)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sig, err := hcrypto.DecodeBase64(req.Signature)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !hcrypto.VerifyRegister(pub, m.origin, normUser, pub, nonce, sig) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.regChallenges[req.Nonce]; !ok {
		http.Error(w, "invalid nonce", http.StatusBadRequest)
		return
	}
	delete(m.regChallenges, req.Nonce)
	if _, exists := m.users[normUser]; exists {
		http.Error(w, "username taken", http.StatusConflict)
		return
	}
	m.users[normUser] = &mockUser{username: normUser, pubKey: pub}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"username":   normUser,
		"public_key": req.PublicKey,
	})
}

func (m *mockDirectory) handleGetUser(w http.ResponseWriter, r *http.Request) {
	u := strings.TrimPrefix(r.URL.Path, "/users/")
	normUser, err := hcrypto.NormalizeUsername(u)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	usr, ok := m.users[normUser]
	m.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(directory.UserLookup{
		Username:  usr.username,
		PublicKey: usr.pubKey,
		Rotation:  usr.rotation,
	})
}

func (m *mockDirectory) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username     string `json:"username"`
		NewPublicKey string `json:"new_public_key"`
		Timestamp    uint64 `json:"timestamp"`
		SigOld       string `json:"sig_old"`
		SigNew       string `json:"sig_new"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	normUser, _ := hcrypto.NormalizeUsername(req.Username)
	newPub, err := hcrypto.DecodePublicKeyBase64(req.NewPublicKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sigOld, _ := hcrypto.DecodeBase64(req.SigOld)
	sigNew, _ := hcrypto.DecodeBase64(req.SigNew)

	m.mu.Lock()
	usr, ok := m.users[normUser]
	if !ok {
		m.mu.Unlock()
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	oldPub := usr.pubKey
	if !hcrypto.VerifyKeyRotate(oldPub, newPub, m.origin, normUser, req.Timestamp, sigOld, sigNew) {
		m.mu.Unlock()
		http.Error(w, "invalid rotation", http.StatusUnauthorized)
		return
	}
	rot := &directory.Rotation{
		OldPublicKey: oldPub,
		NewPublicKey: newPub,
		Timestamp:    req.Timestamp,
		SigOld:       sigOld,
		SigNew:       sigNew,
	}
	usr.pubKey = newPub
	usr.rotation = rot

	var onlineContacts []*mockWSConn
	for peer := range m.contacts[normUser] {
		if ws := m.online[peer]; ws != nil {
			onlineContacts = append(onlineContacts, ws)
		}
	}
	m.mu.Unlock()

	ev := map[string]any{
		"type":           "peer_key_rotated",
		"username":       normUser,
		"old_public_key": hcrypto.EncodeBase64(oldPub),
		"new_public_key": hcrypto.EncodeBase64(newPub),
		"timestamp":      req.Timestamp,
		"sig_old":        req.SigOld,
		"sig_new":        req.SigNew,
	}
	for _, ws := range onlineContacts {
		_ = ws.send(ev)
	}

	_ = json.NewEncoder(w).Encode(directory.UserLookup{
		Username:  normUser,
		PublicKey: newPub,
		Rotation:  rot,
	})
}

func (m *mockDirectory) tamperUserKey(username string, newKey ed25519.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[username]; ok {
		u.pubKey = newKey
		u.rotation = nil
	}
}

var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

func (m *mockDirectory) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws := &mockWSConn{conn: conn}
	defer conn.Close()

	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	if err := ws.send(map[string]any{
		"type":  "auth_challenge",
		"nonce": hcrypto.EncodeBase64(nonce[:]),
	}); err != nil {
		return
	}

	var authResp struct {
		Type      string `json:"type"`
		Username  string `json:"username"`
		Signature string `json:"signature"`
	}
	if err := conn.ReadJSON(&authResp); err != nil || authResp.Type != "auth_response" {
		return
	}
	normUser, err := hcrypto.NormalizeUsername(authResp.Username)
	if err != nil {
		return
	}
	sig, err := hcrypto.DecodeBase64(authResp.Signature)
	if err != nil {
		return
	}

	m.mu.Lock()
	usr, ok := m.users[normUser]
	if !ok || !hcrypto.VerifyWSAuth(usr.pubKey, m.origin, normUser, usr.pubKey, nonce[:], sig) {
		m.mu.Unlock()
		_ = ws.send(map[string]any{"type": "error", "code": "auth_failed", "message": "unauthorized"})
		return
	}
	m.online[normUser] = ws
	var onlineContacts []string
	var onlinePeers []*mockWSConn
	for peer := range m.contacts[normUser] {
		if pws := m.online[peer]; pws != nil {
			onlineContacts = append(onlineContacts, peer)
			onlinePeers = append(onlinePeers, pws)
		}
	}
	var pending []directory.ContactRequestEvent
	for reqID, req := range m.pendingReqs {
		if m.pendingTarget[reqID] == normUser {
			pending = append(pending, req)
		}
	}
	m.mu.Unlock()

	if onlineContacts == nil {
		onlineContacts = []string{}
	}
	if pending == nil {
		pending = []directory.ContactRequestEvent{}
	}

	_ = ws.send(map[string]any{
		"type":                     "auth_ok",
		"online_contacts":          onlineContacts,
		"pending_contact_requests": pending,
	})
	for _, pws := range onlinePeers {
		_ = pws.send(map[string]any{"type": "peer_online", "username": normUser})
	}

	defer func() {
		m.mu.Lock()
		if m.online[normUser] == ws {
			delete(m.online, normUser)
		}
		var notify []*mockWSConn
		for peer := range m.contacts[normUser] {
			if pws := m.online[peer]; pws != nil {
				notify = append(notify, pws)
			}
		}
		m.mu.Unlock()
		for _, pws := range notify {
			_ = pws.send(map[string]any{"type": "peer_offline", "username": normUser})
		}
	}()

	for {
		var msg map[string]any
		if err := conn.ReadJSON(&msg); err != nil {
			return
		}
		m.handleWSMessage(normUser, ws, msg)
	}
}

func (m *mockDirectory) handleWSMessage(username string, ws *mockWSConn, msg map[string]any) {
	msgType, _ := msg["type"].(string)
	switch msgType {
	case "contact_request":
		to, _ := msg["to"].(string)
		reqID, _ := msg["request_id"].(string)
		tsFloat, _ := msg["timestamp"].(float64)
		sigB64, _ := msg["signature"].(string)
		sig, _ := hcrypto.DecodeBase64(sigB64)

		m.mu.Lock()
		sender := m.users[username]
		ev := directory.ContactRequestEvent{
			RequestID: reqID,
			From:      username,
			PublicKey: sender.pubKey,
			Timestamp: uint64(tsFloat),
			Signature: sig,
		}
		m.pendingReqs[reqID] = ev
		m.pendingTarget[reqID] = to
		targetWS := m.online[to]
		m.mu.Unlock()

		if targetWS != nil {
			_ = targetWS.send(map[string]any{
				"type":       "contact_request",
				"request_id": reqID,
				"from":       username,
				"public_key": hcrypto.EncodeBase64(sender.pubKey),
				"timestamp":  uint64(tsFloat),
				"signature":  sigB64,
			})
		}
	case "contact_accept":
		to, _ := msg["to"].(string)
		reqID, _ := msg["request_id"].(string)
		tsFloat, _ := msg["timestamp"].(float64)
		sigB64, _ := msg["signature"].(string)

		m.mu.Lock()
		accepter := m.users[username]
		delete(m.pendingReqs, reqID)
		delete(m.pendingTarget, reqID)
		if m.contacts[username] == nil {
			m.contacts[username] = make(map[string]bool)
		}
		if m.contacts[to] == nil {
			m.contacts[to] = make(map[string]bool)
		}
		m.contacts[username][to] = true
		m.contacts[to][username] = true
		targetWS := m.online[to]
		m.mu.Unlock()

		if targetWS != nil {
			_ = targetWS.send(map[string]any{
				"type":       "contact_accept",
				"request_id": reqID,
				"from":       username,
				"public_key": hcrypto.EncodeBase64(accepter.pubKey),
				"timestamp":  uint64(tsFloat),
				"signature":  sigB64,
			})
			_ = targetWS.send(map[string]any{"type": "peer_online", "username": username})
			_ = ws.send(map[string]any{"type": "peer_online", "username": to})
		}
	case "contact_reject":
		reqID, _ := msg["request_id"].(string)
		m.mu.Lock()
		delete(m.pendingReqs, reqID)
		delete(m.pendingTarget, reqID)
		m.mu.Unlock()
	case "contact_remove":
		target, _ := msg["username"].(string)
		m.mu.Lock()
		delete(m.contacts[username], target)
		delete(m.contacts[target], username)
		targetWS := m.online[target]
		m.mu.Unlock()
		if targetWS != nil {
			_ = targetWS.send(map[string]any{"type": "peer_offline", "username": username})
			_ = ws.send(map[string]any{"type": "peer_offline", "username": target})
		}
	case "connect_offer", "connect_answer", "connect_reject":
		to, _ := msg["to"].(string)
		sessionID, _ := msg["session_id"].(string)

		m.mu.Lock()
		isMutual := m.contacts[username][to]
		targetWS := m.online[to]
		hook := m.onConnectOffer
		m.mu.Unlock()

		if !isMutual {
			_ = ws.send(map[string]any{"type": "error", "code": "not_contacts", "message": "not contacts"})
			return
		}
		msg["from"] = username
		if msgType == "connect_offer" && hook != nil {
			if !hook(username, to, msg) {
				return
			}
		}
		if targetWS == nil {
			_ = ws.send(map[string]any{"type": "peer_offline", "session_id": sessionID, "to": to})
			return
		}
		_ = targetWS.send(msg)
	}
}

func newTestClient(t *testing.T, dir string, serverURL string, opts ...func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		DataDir:            dir,
		ServerURL:          serverURL,
		DisablePortMapping: true,
		ICETimeout:         4 * time.Second,
		OfferTimeout:       4 * time.Second,
		RetryBackoffMin:    100 * time.Millisecond,
		RetryBackoffMax:    500 * time.Millisecond,
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	t.Cleanup(func() {
		_ = c.Close()
	})
	return c
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func establishContact(t *testing.T, a, b *Client, nameA, nameB string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := a.SendContactRequest(ctx, nameB); err != nil {
		t.Fatalf("%s SendContactRequest(%s): %v", nameA, nameB, err)
	}
	waitUntil(t, 3*time.Second, "pending inbound request on "+nameB, func() bool {
		for _, r := range b.Store().ListPendingRequests() {
			if r.Direction == "inbound" && r.Peer == nameA {
				return true
			}
		}
		return false
	})
	if err := b.AcceptContactRequest(ctx, nameA); err != nil {
		t.Fatalf("%s AcceptContactRequest(%s): %v", nameB, nameA, err)
	}
	waitUntil(t, 3*time.Second, "mutual pin and online status", func() bool {
		_, okA := a.Store().GetContact(nameB)
		_, okB := b.Store().GetContact(nameA)
		if !okA || !okB {
			return false
		}
		snapA := a.Snapshot()
		for _, c := range snapA.Contacts {
			if c.Contact.Username == nameB && c.Online {
				return true
			}
		}
		return false
	})
}

func TestLifecycleSafetyNumberAndIdentityPermissions(t *testing.T) {
	dir := newMockDirectory(t)
	aliceDir := filepath.Join(t.TempDir(), "alice")
	bobDir := filepath.Join(t.TempDir(), "bob")

	alice := newTestClient(t, aliceDir, dir.origin)
	if !alice.NeedsOnboarding() {
		t.Fatalf("expected NeedsOnboarding() == true")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := alice.RegisterAndStart(ctx, dir.origin, "alice"); err != nil {
		t.Fatalf("alice RegisterAndStart: %v", err)
	}
	if alice.NeedsOnboarding() {
		t.Fatalf("expected NeedsOnboarding() == false after registration")
	}

	info, err := os.Stat(filepath.Join(aliceDir, "identity.json"))
	if err != nil {
		t.Fatalf("stat identity.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("identity.json permissions = %o, want 0600", info.Mode().Perm())
	}

	bob := newTestClient(t, bobDir, dir.origin)
	if err := bob.RegisterAndStart(ctx, dir.origin, "bob"); err != nil {
		t.Fatalf("bob RegisterAndStart: %v", err)
	}

	establishContact(t, alice, bob, "alice", "bob")

	snA, err := alice.SafetyNumber("bob")
	if err != nil {
		t.Fatalf("alice SafetyNumber: %v", err)
	}
	snB, err := bob.SafetyNumber("alice")
	if err != nil {
		t.Fatalf("bob SafetyNumber: %v", err)
	}
	if snA == "" || snA != snB || len(strings.Fields(snA)) != 12 {
		t.Fatalf("unexpected safety numbers: alice=%q bob=%q", snA, snB)
	}

	// Reopen alice from disk and confirm saved identity & contacts load cleanly.
	if err := alice.Close(); err != nil {
		t.Fatalf("alice Close: %v", err)
	}
	alice2, err := Open(ctx, Config{
		DataDir:            aliceDir,
		DisablePortMapping: true,
	})
	if err != nil {
		t.Fatalf("alice Open after restart: %v", err)
	}
	defer alice2.Close()
	if alice2.NeedsOnboarding() {
		t.Fatalf("expected reopened alice to have identity")
	}
	snap := alice2.Snapshot()
	if snap.Username != "alice" || len(snap.Contacts) != 1 || snap.Contacts[0].Contact.Username != "bob" {
		t.Fatalf("unexpected reopened snapshot: %+v", snap)
	}
}

func TestTwoClientE2EMessagingOutboxRetryDedupAndReadReceipts(t *testing.T) {
	dir := newMockDirectory(t)
	aliceDir := filepath.Join(t.TempDir(), "alice")
	bobDir := filepath.Join(t.TempDir(), "bob")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	alice := newTestClient(t, aliceDir, dir.origin)
	bob := newTestClient(t, bobDir, dir.origin)
	if err := alice.RegisterAndStart(ctx, dir.origin, "alice"); err != nil {
		t.Fatalf("alice RegisterAndStart: %v", err)
	}
	if err := bob.RegisterAndStart(ctx, dir.origin, "bob"); err != nil {
		t.Fatalf("bob RegisterAndStart: %v", err)
	}
	establishContact(t, alice, bob, "alice", "bob")

	// Close Bob so Bob is offline when Alice queues messages.
	_ = bob.Close()
	waitUntil(t, 3*time.Second, "alice sees bob offline", func() bool {
		for _, c := range alice.Snapshot().Contacts {
			if c.Contact.Username == "bob" && !c.Online {
				return true
			}
		}
		return false
	})

	// Alice enqueues 2 messages while Bob is offline -> must persist in outbox with seq 1, 2.
	m1, err := alice.SendMessage(ctx, "bob", "hello offline 1")
	if err != nil {
		t.Fatalf("SendMessage 1: %v", err)
	}
	m2, err := alice.SendMessage(ctx, "bob", "hello offline 2")
	if err != nil {
		t.Fatalf("SendMessage 2: %v", err)
	}
	if m1.Seq != 1 || m2.Seq != 2 {
		t.Fatalf("expected seq 1,2 got %d,%d", m1.Seq, m2.Seq)
	}

	bobContact, _ := alice.Store().GetContact("bob")
	if got := len(alice.Store().PendingOutbox(bobContact.PublicKey)); got != 2 {
		t.Fatalf("expected 2 outbox messages before reconnect, got %d", got)
	}

	// Bring Bob back online -> peer_online triggers ICE + QUIC mTLS + FIFO flush!
	bob2, err := Open(ctx, Config{
		DataDir:            bobDir,
		DisablePortMapping: true,
		ICETimeout:         4 * time.Second,
		OfferTimeout:       4 * time.Second,
	})
	if err != nil {
		t.Fatalf("bob2 Open: %v", err)
	}
	defer bob2.Close()

	waitUntil(t, 6*time.Second, "bob2 receives both queued messages in order", func() bool {
		hist := bob2.MessageHistory("alice")
		return len(hist) == 2 && hist[0].Body == "hello offline 1" && hist[1].Body == "hello offline 2"
	})
	waitUntil(t, 4*time.Second, "alice outbox cleared and delivered", func() bool {
		if len(alice.Store().PendingOutbox(bobContact.PublicKey)) != 0 {
			return false
		}
		hist := alice.MessageHistory("bob")
		return len(hist) == 2 && hist[0].Status == store.StatusDelivered && hist[1].Status == store.StatusDelivered
	})

	// Typing indicator over live P2P session.
	if err := alice.SendTyping("bob", true); err != nil {
		t.Fatalf("SendTyping: %v", err)
	}
	waitUntil(t, 3*time.Second, "bob2 sees alice typing", func() bool {
		for _, c := range bob2.Snapshot().Contacts {
			if c.Contact.Username == "alice" && c.Typing {
				return true
			}
		}
		return false
	})

	// Read receipt.
	if err := bob2.MarkChatRead("alice"); err != nil {
		t.Fatalf("MarkChatRead: %v", err)
	}
	waitUntil(t, 3*time.Second, "alice sees read receipts", func() bool {
		hist := alice.MessageHistory("bob")
		return len(hist) == 2 && hist[0].Status == store.StatusRead && hist[1].Status == store.StatusRead
	})

	// Duplicate CHAT_MSG handling: inject duplicate m1 via Store/Session and verify no duplicate stored & ACK sent.
	aliceContactOnBob, _ := bob2.Store().GetContact("alice")
	dup, err := bob2.Store().CommitIncomingMessage(aliceContactOnBob.PublicKey, store.Message{
		ID:        m1.ID,
		PeerKey:   aliceContactOnBob.PublicKey,
		Direction: store.DirectionInbound,
		Seq:       m1.Seq,
		Timestamp: m1.Timestamp,
		Body:      m1.Body,
	})
	if err != nil || !dup {
		t.Fatalf("expected duplicate=true, err=nil; got dup=%v err=%v", dup, err)
	}
	if got := len(bob2.MessageHistory("alice")); got != 2 {
		t.Fatalf("expected history length 2 after duplicate, got %d", got)
	}
}

func TestSimultaneousOfferGlareResolution(t *testing.T) {
	dir := newMockDirectory(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	alice := newTestClient(t, filepath.Join(t.TempDir(), "alice"), dir.origin)
	bob := newTestClient(t, filepath.Join(t.TempDir(), "bob"), dir.origin)
	if err := alice.RegisterAndStart(ctx, dir.origin, "alice"); err != nil {
		t.Fatalf("alice RegisterAndStart: %v", err)
	}
	if err := bob.RegisterAndStart(ctx, dir.origin, "bob"); err != nil {
		t.Fatalf("bob RegisterAndStart: %v", err)
	}
	establishContact(t, alice, bob, "alice", "bob")

	// Synchronize both connect_offers so both peers enter OutboundOffer before
	// either offer is forwarded (forcing deterministic simultaneous glare!).
	var glareMu sync.Mutex
	heldOffers := make([]struct {
		to  string
		msg map[string]any
	}, 0, 2)
	bothHeld := make(chan struct{})

	dir.mu.Lock()
	dir.onConnectOffer = func(from, to string, raw map[string]any) bool {
		cp := make(map[string]any, len(raw))
		for k, v := range raw {
			cp[k] = v
		}
		glareMu.Lock()
		heldOffers = append(heldOffers, struct {
			to  string
			msg map[string]any
		}{to: to, msg: cp})
		count := len(heldOffers)
		glareMu.Unlock()
		if count == 2 {
			close(bothHeld)
		}
		return false // hold until both are collected
	}
	dir.mu.Unlock()

	if _, err := alice.SendMessage(ctx, "bob", "glare from alice"); err != nil {
		t.Fatalf("alice SendMessage: %v", err)
	}
	if _, err := bob.SendMessage(ctx, "alice", "glare from bob"); err != nil {
		t.Fatalf("bob SendMessage: %v", err)
	}

	select {
	case <-bothHeld:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for both glare offers")
	}

	// Disable hold hook and deliver both held offers simultaneously.
	dir.mu.Lock()
	dir.onConnectOffer = nil
	for _, h := range heldOffers {
		if ws := dir.online[h.to]; ws != nil {
			_ = ws.send(h.msg)
		}
	}
	dir.mu.Unlock()

	// Both sides must resolve glare cleanly and deliver both messages!
	waitUntil(t, 8*time.Second, "alice and bob exchange messages after glare", func() bool {
		hA := alice.MessageHistory("bob")
		hB := bob.MessageHistory("alice")
		return len(hA) == 2 && len(hB) == 2
	})
}

func TestKeyRotationAndMismatchBlocking(t *testing.T) {
	dir := newMockDirectory(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	alice := newTestClient(t, filepath.Join(t.TempDir(), "alice"), dir.origin)
	bob := newTestClient(t, filepath.Join(t.TempDir(), "bob"), dir.origin)
	if err := alice.RegisterAndStart(ctx, dir.origin, "alice"); err != nil {
		t.Fatalf("alice RegisterAndStart: %v", err)
	}
	if err := bob.RegisterAndStart(ctx, dir.origin, "bob"); err != nil {
		t.Fatalf("bob RegisterAndStart: %v", err)
	}
	establishContact(t, alice, bob, "alice", "bob")

	// Send initial message before rotation.
	if _, err := alice.SendMessage(ctx, "bob", "before rotation"); err != nil {
		t.Fatalf("SendMessage before rotation: %v", err)
	}
	waitUntil(t, 6*time.Second, "bob receives pre-rotation message", func() bool {
		return len(bob.MessageHistory("alice")) == 1
	})

	bobOldContact, _ := alice.Store().GetContact("bob")

	// 1. Valid signed key rotation by Bob -> Alice auto-updates via PeerKeyRotatedEvent.
	if err := bob.RotateKey(ctx); err != nil {
		t.Fatalf("bob RotateKey: %v", err)
	}
	waitUntil(t, 4*time.Second, "alice auto-updates bob pinned key", func() bool {
		c, ok := alice.Store().GetContact("bob")
		return ok && !bytes.Equal(c.PublicKey, bobOldContact.PublicKey) && !c.KeyMismatch
	})

	// Send post-rotation message -> reconnects with new key and preserves full history.
	if _, err := alice.SendMessage(ctx, "bob", "after rotation"); err != nil {
		t.Fatalf("SendMessage after rotation: %v", err)
	}
	waitUntil(t, 6*time.Second, "bob receives post-rotation message", func() bool {
		return len(bob.MessageHistory("alice")) == 2
	})
	if got := len(alice.MessageHistory("bob")); got != 2 {
		t.Fatalf("expected 2 messages across rotation in alice history, got %d", got)
	}

	// 2. Unauthenticated key replacement on directory -> Alice flags KeyMismatch and blocks!
	roguePub, _, _ := hcrypto.GenerateKeypair()
	dir.tamperUserKey("bob", roguePub)

	_, err := alice.LookupUser(ctx, "bob")
	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch from LookupUser, got %v", err)
	}
	bobContact, _ := alice.Store().GetContact("bob")
	if !bobContact.KeyMismatch || !bytes.Equal(bobContact.UnverifiedKey, roguePub) {
		t.Fatalf("expected KeyMismatch=true with rogue key")
	}
	if alice.authorizePeer(bobContact.PublicKey) || alice.authorizePeer(roguePub) {
		t.Fatalf("expected PeerAuthorizer to reject mismatched contact")
	}
	if _, err := alice.SendMessage(ctx, "bob", "blocked"); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected SendMessage to fail with ErrKeyMismatch, got %v", err)
	}

	// Verify KeyMismatchEvent was emitted.
	sawMismatchEvent := false
	drain:
	for {
		select {
		case ev := <-alice.Events():
			if km, ok := ev.(KeyMismatchEvent); ok && km.Username == "bob" {
				sawMismatchEvent = true
			}
		default:
			break drain
		}
	}
	if !sawMismatchEvent {
		t.Fatalf("expected KeyMismatchEvent to be emitted")
	}

	// Manual approval clears mismatch.
	if err := alice.ApproveKeyChange(ctx, "bob"); err != nil {
		t.Fatalf("ApproveKeyChange: %v", err)
	}
	bobContactAfter, _ := alice.Store().GetContact("bob")
	if bobContactAfter.KeyMismatch || !bytes.Equal(bobContactAfter.PublicKey, roguePub) {
		t.Fatalf("expected mismatch cleared and roguePub pinned after manual approval")
	}

	// 3. LookupUser rotation auto-update when missed WSS event.
	carol := newTestClient(t, filepath.Join(t.TempDir(), "carol"), dir.origin)
	if err := carol.RegisterAndStart(ctx, dir.origin, "carol"); err != nil {
		t.Fatalf("carol RegisterAndStart: %v", err)
	}
	establishContact(t, alice, carol, "alice", "carol")
	carolOld, _ := alice.Store().GetContact("carol")
	// Disconnect alice WSS briefly or rotate while alice has not seen WS push? Even simpler:
	// test LookupUser directly after removing alice's WSS or rotating via dirClient directly.
	_, carolNewPriv, _ := hcrypto.GenerateKeypair()
	carolID, _ := carol.Store().Identity()
	dc, _ := directory.NewClient(dir.origin)
	if _, err := dc.RotateKey(ctx, "carol", carolID.PrivateKey, carolNewPriv, uint64(time.Now().Unix())+10); err != nil {
		t.Fatalf("dc.RotateKey: %v", err)
	}
	// Remove contact's WS push effect by checking LookupUser succeeds and updates pin.
	if _, err := alice.LookupUser(ctx, "carol"); err != nil {
		t.Fatalf("alice LookupUser carol after rotation: %v", err)
	}
	carolPinned, _ := alice.Store().GetContact("carol")
	if bytes.Equal(carolPinned.PublicKey, carolOld.PublicKey) || carolPinned.KeyMismatch {
		t.Fatalf("expected LookupUser to auto-update carol's rotated key without mismatch")
	}
}

func TestNoViablePathDistinctFromOffline(t *testing.T) {
	dir := newMockDirectory(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	alice := newTestClient(t, filepath.Join(t.TempDir(), "alice"), dir.origin, func(c *Config) {
		c.OmitHostCandidates = true
		c.ICETimeout = 350 * time.Millisecond
		c.OfferTimeout = 2 * time.Second
		c.RetryBackoffMin = 2 * time.Second
	})
	bob := newTestClient(t, filepath.Join(t.TempDir(), "bob"), dir.origin, func(c *Config) {
		c.OmitHostCandidates = true
		c.ICETimeout = 350 * time.Millisecond
		c.OfferTimeout = 2 * time.Second
		c.RetryBackoffMin = 2 * time.Second
	})

	if err := alice.RegisterAndStart(ctx, dir.origin, "alice"); err != nil {
		t.Fatalf("alice RegisterAndStart: %v", err)
	}
	if err := bob.RegisterAndStart(ctx, dir.origin, "bob"); err != nil {
		t.Fatalf("bob RegisterAndStart: %v", err)
	}
	establishContact(t, alice, bob, "alice", "bob")

	// With OmitHostCandidates=true and no STUN server, ICE has 0 remote candidates -> ErrNoViablePath!
	if _, err := alice.SendMessage(ctx, "bob", "unreachable"); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	waitUntil(t, 4*time.Second, "alice reports ConnNoViablePath (not ConnOffline)", func() bool {
		for _, c := range alice.Snapshot().Contacts {
			if c.Contact.Username == "bob" && c.Status == ConnNoViablePath && c.Online {
				return true
			}
		}
		return false
	})
}

func TestSessionSupersededCloseCode(t *testing.T) {
	dir := newMockDirectory(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	alice := newTestClient(t, filepath.Join(t.TempDir(), "alice"), dir.origin)
	if err := alice.RegisterAndStart(ctx, dir.origin, "alice"); err != nil {
		t.Fatalf("alice RegisterAndStart: %v", err)
	}

	bobPub, bobPriv, _ := hcrypto.GenerateKeypair()
	if err := alice.Store().PinContact("bob", dir.origin, bobPub); err != nil {
		t.Fatalf("PinContact: %v", err)
	}

	sock1, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	demux1 := ice.NewDemuxConn(sock1)
	defer demux1.Close()
	ep1, err := p2p.NewEndpoint(demux1, p2p.EndpointConfig{
		IdentityPrivKey: bobPriv,
		PeerAuthorizer:  func(pk ed25519.PublicKey) bool { return true },
	})
	if err != nil {
		t.Fatalf("NewEndpoint 1: %v", err)
	}
	defer ep1.Close()

	aliceID, _ := alice.Store().Identity()
	aliceAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: alice.Snapshot().UDPPort}

	sess1, err := ep1.Dial(ctx, aliceAddr, aliceID.PublicKey)
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	defer sess1.Close(wire.ErrNormalClose, "done")

	waitUntil(t, 3*time.Second, "alice attaches sess1", func() bool {
		for _, c := range alice.Snapshot().Contacts {
			if c.Contact.Username == "bob" && c.P2PConnected {
				return true
			}
		}
		return false
	})

	// Dial a second session with Bob's key -> Alice must close sess1 with ErrSessionSuperseded!
	sess2, err := ep1.Dial(ctx, aliceAddr, aliceID.PublicKey)
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	defer sess2.Close(wire.ErrNormalClose, "done")

	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev, ok := <-sess1.Incoming():
			if !ok {
				t.Fatalf("sess1 closed without EventClosed")
			}
			if ev.Kind == p2p.EventClosed {
				if ev.CloseCode != wire.ErrSessionSuperseded {
					t.Fatalf("expected ErrSessionSuperseded (0x0105), got 0x%04x", uint64(ev.CloseCode))
				}
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for sess1 superseded close event")
		}
	}
}
