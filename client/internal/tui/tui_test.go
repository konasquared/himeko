package tui

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"himeko/client/internal/app"
	hcrypto "himeko/client/internal/crypto"
	"himeko/client/internal/store"
)

func newMockRegServer(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/register/challenge", func(w http.ResponseWriter, r *http.Request) {
		var nonce [32]byte
		_, _ = rand.Read(nonce[:])
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nonce":      hcrypto.EncodeBase64(nonce[:]),
			"expires_at": time.Now().Add(60 * time.Second).Unix(),
		})
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username  string `json:"username"`
			PublicKey string `json:"public_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"username":   req.Username,
			"public_key": req.PublicKey,
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func newTestAppClientWithIdentity(t *testing.T, username string) *app.Client {
	t.Helper()
	dir := t.TempDir()
	c, err := app.New(app.Config{
		DataDir:            dir,
		DisablePortMapping: true,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	pub, priv, _ := hcrypto.GenerateKeypair()
	if err := c.Store().SaveIdentity(store.Identity{
		Username:        username,
		DirectoryOrigin: "http://127.0.0.1:8000",
		PrivateKey:      priv,
		PublicKey:       pub,
	}); err != nil {
		t.Fatalf("SaveIdentity: %v", err)
	}
	return c
}

func TestOnboardingTransition(t *testing.T) {
	dir := t.TempDir()
	c, err := app.New(app.Config{
		DataDir:            dir,
		DisablePortMapping: true,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	defer c.Close()

	srvURL := newMockRegServer(t)
	m := NewModel(c, Options{
		DefaultServer:   srvURL,
		DefaultUsername: "alice",
	})
	if m.screen != screenOnboarding {
		t.Fatalf("expected screenOnboarding when no identity exists")
	}

	view := m.View()
	if !strings.Contains(view, "First-Run Identity Setup") {
		t.Fatalf("expected onboarding view text, got:\n%s", view)
	}

	// Simulate Enter to trigger RegisterAndStart command.
	m2, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model2 := m2.(Model)
	if !model2.onboardBusy || cmd == nil {
		t.Fatalf("expected onboardBusy=true and non-nil registration cmd")
	}

	// Note: RegisterAndStart's WS dial will fail against our HTTP-only mock server,
	// so test both error handling and successful onboardingDoneMsg transition.
	msg := cmd()
	m3, _ := model2.Update(msg)
	model3 := m3.(Model)
	if model3.onboardBusy {
		t.Fatalf("expected onboardBusy=false after onboardingDoneMsg")
	}
	if model3.onboardError == "" {
		t.Fatalf("expected ws dial error against mock HTTP-only server")
	}

	// Now save identity and send onboardingDoneMsg{err: nil} to verify transition to main UI.
	pub, priv, _ := hcrypto.GenerateKeypair()
	_ = c.Store().SaveIdentity(store.Identity{
		Username:        "alice",
		DirectoryOrigin: srvURL,
		PrivateKey:      priv,
		PublicKey:       pub,
	})
	m4, _ := model3.Update(onboardingDoneMsg{err: nil})
	model4 := m4.(Model)
	if model4.screen != screenMain {
		t.Fatalf("expected transition to screenMain, got %v", model4.screen)
	}
	if !strings.Contains(model4.View(), "@alice") {
		t.Fatalf("expected main view header to contain @alice")
	}
}

func TestCommandParsingAndModals(t *testing.T) {
	c := newTestAppClientWithIdentity(t, "alice")
	bobPub, _, _ := hcrypto.GenerateKeypair()
	if err := c.Store().PinContact("bob", "http://127.0.0.1:8000", bobPub); err != nil {
		t.Fatalf("PinContact: %v", err)
	}

	m := NewModel(c, Options{})
	mAny, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = mAny.(Model)

	// /help opens help modal
	mAny, _ = m.handleCommand("/help")
	m = mAny.(Model)
	if m.modal != modalHelp {
		t.Fatalf("expected modalHelp")
	}
	if !strings.Contains(m.View(), "/approve-key") {
		t.Fatalf("expected help modal to list /approve-key")
	}
	mAny, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = mAny.(Model)
	if m.modal != modalNone {
		t.Fatalf("expected modalNone after Esc")
	}

	// /verify opens 60-digit Safety Number modal
	mAny, cmd := m.handleCommand("/verify bob")
	m = mAny.(Model)
	if cmd == nil {
		t.Fatalf("expected verify cmd")
	}
	mAny, _ = m.Update(cmd())
	m = mAny.(Model)
	if m.modal != modalVerify {
		t.Fatalf("expected modalVerify")
	}
	expectedSN, _ := c.SafetyNumber("bob")
	groups := strings.Fields(expectedSN)
	view := m.View()
	if !strings.Contains(view, "Safety Number — @bob") || !strings.Contains(view, groups[0]) || !strings.Contains(view, groups[11]) {
		t.Fatalf("expected 60-digit safety number in modal, got:\n%s", view)
	}
	mAny, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = mAny.(Model)
	if m.modal != modalNone {
		t.Fatalf("expected modal closed on Enter")
	}

	// /add without args sets usage error
	mAny, _ = m.handleCommand("/add")
	m = mAny.(Model)
	if !strings.Contains(m.errMsg, "usage: /add") {
		t.Fatalf("expected usage error for /add, got %q", m.errMsg)
	}

	// /add with user returns non-nil cmd
	mAny, cmd = m.handleCommand("/add carol")
	m = mAny.(Model)
	if cmd == nil {
		t.Fatalf("expected cmd for /add carol")
	}

	// /accept, /reject, /rotate, /approve-key, /remove return non-nil cmds
	for _, line := range []string{"/accept bob", "/reject bob", "/rotate", "/approve-key bob", "/remove bob"} {
		_, cCmd := m.handleCommand(line)
		if cCmd == nil {
			t.Fatalf("expected non-nil cmd for %q", line)
		}
	}

	// /quit returns tea.Quit
	_, quitCmd := m.handleCommand("/quit")
	if quitCmd == nil {
		t.Fatalf("expected quitCmd for /quit")
	}
	if _, ok := quitCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg from /quit")
	}
}

func TestContactSelectionAndRenderedViews(t *testing.T) {
	c := newTestAppClientWithIdentity(t, "alice")
	bobPub, _, _ := hcrypto.GenerateKeypair()
	carolPub, _, _ := hcrypto.GenerateKeypair()
	roguePub, _, _ := hcrypto.GenerateKeypair()
	_ = c.Store().PinContact("bob", "http://127.0.0.1:8000", bobPub)
	_ = c.Store().PinContact("carol", "http://127.0.0.1:8000", carolPub)
	_ = c.Store().FlagKeyMismatch("carol", roguePub)

	// Add inbound pending request from dave.
	_ = c.Store().AddPendingRequest(store.PendingContactRequest{
		RequestID: "req-1",
		Direction: "inbound",
		Peer:      "dave",
		Timestamp: uint64(time.Now().Unix()),
	})

	// Queue outbound and commit inbound messages for bob with various statuses.
	m1, _ := c.Store().EnqueueOutgoing(bobPub, "queued msg")
	m2, _ := c.Store().EnqueueOutgoing(bobPub, "delivered msg")
	_ = c.Store().AckOutbox(bobPub, m2.ID, string(store.StatusDelivered))
	m3, _ := c.Store().EnqueueOutgoing(bobPub, "read msg")
	_ = c.Store().AckOutbox(bobPub, m3.ID, string(store.StatusRead))
	_, _ = c.Store().CommitIncomingMessage(bobPub, store.Message{
		ID:        "in-1",
		PeerKey:   bobPub,
		Direction: store.DirectionInbound,
		Seq:       1,
		Timestamp: time.Now().UnixMilli(),
		Body:      "hi alice",
	})
	_ = m1

	m := NewModel(c, Options{})
	mAny, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = mAny.(Model)

	view := m.View()
	for _, want := range []string{
		"@alice",
		"http://127.0.0.1:8000",
		"bob",
		"carol",
		"KEY MISMATCH",
		"Requests (1)",
		"dave",
		"queued msg",
		"◷",
		"delivered msg",
		"✓",
		"read msg",
		"✓✓",
		"hi alice",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("expected main view to contain %q, got:\n%s", want, view)
		}
	}

	// Switch focus to sidebar (Tab), move selection down to carol -> Key Mismatch banner renders!
	mAny, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = mAny.(Model)
	if m.focus != focusSidebar {
		t.Fatalf("expected focusSidebar after Tab")
	}

	mAny, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = mAny.(Model)
	if m.selectedContact != "carol" {
		t.Fatalf("expected selectedContact=carol after Down, got %q", m.selectedContact)
	}
	carolView := m.View()
	if !strings.Contains(carolView, "WARNING: KEY MISMATCH for carol") {
		t.Fatalf("expected Key Mismatch warning banner for carol, got:\n%s", carolView)
	}

	// Pressing 'a' in sidebar opens modalAdd.
	mAny, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = mAny.(Model)
	if m.modal != modalAdd {
		t.Fatalf("expected modalAdd on 'a' shortcut")
	}
	mAny, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = mAny.(Model)

	// KeyMismatchEvent opens prominent mismatch modal.
	mAny, _ = m.Update(appEventMsg{
		ok: true,
		ev: app.KeyMismatchEvent{
			Username:      "carol",
			PinnedKey:     carolPub,
			UnverifiedKey: roguePub,
		},
	})
	m = mAny.(Model)
	if m.modal != modalKeyMismatch {
		t.Fatalf("expected modalKeyMismatch on KeyMismatchEvent")
	}
	if !strings.Contains(m.View(), "SECURITY WARNING: KEY MISMATCH") {
		t.Fatalf("expected mismatch modal text")
	}
}
