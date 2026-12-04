package directory

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	hcrypto "himeko/client/internal/crypto"
)

const wsEventBufferSize = 128

// Event is a typed signaling or presence event received over the directory WSS.
type Event interface {
	isEvent()
}

// AuthOKEvent is emitted after each successful WSS authentication handshake.
type AuthOKEvent struct {
	OnlineContacts         []string              `json:"online_contacts"`
	PendingContactRequests []ContactRequestEvent `json:"pending_contact_requests"`
}

func (AuthOKEvent) isEvent() {}

// PeerOnlineEvent notifies that a mutual contact came online.
type PeerOnlineEvent struct {
	Username string `json:"username"`
}

func (PeerOnlineEvent) isEvent() {}

// PeerOfflineEvent notifies either that a mutual contact went offline (Username set)
// or that a connect_offer target is offline (SessionID and To set).
type PeerOfflineEvent struct {
	Username  string `json:"username,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	To        string `json:"to,omitempty"`
}

func (PeerOfflineEvent) isEvent() {}

// PeerKeyRotatedEvent notifies online contacts of a peer's signed key rotation.
type PeerKeyRotatedEvent struct {
	Username string `json:"username"`
	Rotation
}

func (PeerKeyRotatedEvent) isEvent() {}

// ContactRequestEvent represents an incoming contact request from another user.
type ContactRequestEvent struct {
	RequestID string            `json:"request_id"`
	From      string            `json:"from"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	Timestamp uint64            `json:"timestamp"`
	Signature []byte            `json:"signature"`
}

func (ContactRequestEvent) isEvent() {}

// ContactAcceptEvent represents an incoming contact acceptance from another user.
type ContactAcceptEvent struct {
	RequestID string            `json:"request_id"`
	From      string            `json:"from"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	Timestamp uint64            `json:"timestamp"`
	Signature []byte            `json:"signature"`
}

func (ContactAcceptEvent) isEvent() {}

// ConnectOfferEvent represents an incoming signed ICE offer.
type ConnectOfferEvent struct {
	SessionID  string              `json:"session_id"`
	From       string              `json:"from"`
	Timestamp  uint64              `json:"timestamp"`
	ICEUfrag   string              `json:"ice_ufrag"`
	ICEPwd     string              `json:"ice_pwd"`
	Candidates []hcrypto.Candidate `json:"candidates"`
	Signature  []byte              `json:"signature"`
}

func (ConnectOfferEvent) isEvent() {}

// ConnectAnswerEvent represents an incoming signed ICE answer.
type ConnectAnswerEvent struct {
	SessionID  string              `json:"session_id"`
	From       string              `json:"from"`
	Timestamp  uint64              `json:"timestamp"`
	ICEUfrag   string              `json:"ice_ufrag"`
	ICEPwd     string              `json:"ice_pwd"`
	Candidates []hcrypto.Candidate `json:"candidates"`
	Signature  []byte              `json:"signature"`
}

func (ConnectAnswerEvent) isEvent() {}

// ConnectRejectEvent represents an incoming signed ICE rejection.
type ConnectRejectEvent struct {
	SessionID string `json:"session_id"`
	From      string `json:"from"`
	Timestamp uint64 `json:"timestamp"`
	Reason    string `json:"reason"`
	Signature []byte `json:"signature"`
}

func (ConnectRejectEvent) isEvent() {}

// ServerErrorEvent represents a directory error frame.
type ServerErrorEvent struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (ServerErrorEvent) isEvent() {}

// WSClient maintains an authenticated WSS session to the directory server with
// automatic exponential-backoff reconnects.
type WSClient struct {
	client   *Client
	username string

	keyMu sync.RWMutex
	priv  ed25519.PrivateKey

	connMu sync.Mutex
	conn   *websocket.Conn

	sendMu sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc
	events chan Event
	done   chan struct{}

	closeOnce sync.Once
}

// ConnectWS dials /ws, completes the initial challenge-response auth handshake,
// and starts the background reader/reconnect loop.
func (c *Client) ConnectWS(ctx context.Context, username string, priv ed25519.PrivateKey) (*WSClient, error) {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, hcrypto.ErrInvalidPrivateKey
	}

	wsCtx, cancel := context.WithCancel(context.Background())
	w := &WSClient{
		client:   c,
		username: normUser,
		priv:     append(ed25519.PrivateKey(nil), priv...),
		ctx:      wsCtx,
		cancel:   cancel,
		events:   make(chan Event, wsEventBufferSize),
		done:     make(chan struct{}),
	}

	conn, authOK, err := w.dialAndAuth(ctx)
	if err != nil {
		cancel()
		close(w.events)
		close(w.done)
		return nil, err
	}
	w.setConn(conn)
	w.emit(authOK)

	go w.runLoop()
	return w, nil
}

// Events returns the channel of incoming WSS events. It is closed when WSClient closes.
func (w *WSClient) Events() <-chan Event {
	return w.events
}

// SetPrivateKey updates the signing key used for subsequent auth reconnects and signaling messages.
func (w *WSClient) SetPrivateKey(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return hcrypto.ErrInvalidPrivateKey
	}
	w.keyMu.Lock()
	w.priv = append(ed25519.PrivateKey(nil), priv...)
	w.keyMu.Unlock()
	return nil
}

func (w *WSClient) getPrivateKey() ed25519.PrivateKey {
	w.keyMu.RLock()
	defer w.keyMu.RUnlock()
	return append(ed25519.PrivateKey(nil), w.priv...)
}

func (w *WSClient) setConn(conn *websocket.Conn) {
	w.connMu.Lock()
	old := w.conn
	w.conn = conn
	w.connMu.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
}

func (w *WSClient) getConn() *websocket.Conn {
	w.connMu.Lock()
	defer w.connMu.Unlock()
	return w.conn
}

// Close shuts down the WebSocket session and stops automatic reconnection.
func (w *WSClient) Close() error {
	w.closeOnce.Do(func() {
		w.cancel()
		w.connMu.Lock()
		conn := w.conn
		w.conn = nil
		w.connMu.Unlock()
		if conn != nil {
			_ = conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
				time.Now().Add(time.Second),
			)
			_ = conn.Close()
		}
		<-w.done
	})
	return nil
}

func (w *WSClient) dialAndAuth(ctx context.Context) (*websocket.Conn, AuthOKEvent, error) {
	dialer := websocket.Dialer{
		HandshakeTimeout: defaultHTTPTimeout,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: w.client.insecureSkipVerify,
		},
	}
	conn, _, err := dialer.DialContext(ctx, w.client.wsURL, http.Header{})
	if err != nil {
		return nil, AuthOKEvent{}, err
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = conn.Close()
		}
	}()

	// Respect ctx cancellation while performing the handshake.
	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopWatch()

	var challenge struct {
		Type  string `json:"type"`
		Nonce string `json:"nonce"`
		Code  string `json:"code"`
		Msg   string `json:"message"`
	}
	if err := conn.ReadJSON(&challenge); err != nil {
		return nil, AuthOKEvent{}, err
	}
	if challenge.Type == "error" {
		return nil, AuthOKEvent{}, fmt.Errorf("%w: %s: %s", ErrUnexpectedResponse, challenge.Code, challenge.Msg)
	}
	if challenge.Type != "auth_challenge" {
		return nil, AuthOKEvent{}, fmt.Errorf("%w: expected auth_challenge, got %q", ErrUnexpectedResponse, challenge.Type)
	}
	nonce, err := hcrypto.DecodeBase64(challenge.Nonce)
	if err != nil || len(nonce) != hcrypto.NonceSize {
		return nil, AuthOKEvent{}, fmt.Errorf("%w: invalid auth_challenge nonce", ErrUnexpectedResponse)
	}

	priv := w.getPrivateKey()
	pub := priv.Public().(ed25519.PublicKey)
	sig, err := hcrypto.SignWSAuth(priv, w.client.origin, w.username, pub, nonce)
	if err != nil {
		return nil, AuthOKEvent{}, err
	}

	err = conn.WriteJSON(struct {
		Type      string `json:"type"`
		Username  string `json:"username"`
		Signature string `json:"signature"`
	}{
		Type:      "auth_response",
		Username:  w.username,
		Signature: hcrypto.EncodeBase64(sig),
	})
	if err != nil {
		return nil, AuthOKEvent{}, err
	}

	_, raw, err := conn.ReadMessage()
	if err != nil {
		return nil, AuthOKEvent{}, err
	}
	ev, err := decodeWSEvent(raw)
	if err != nil {
		return nil, AuthOKEvent{}, err
	}
	switch v := ev.(type) {
	case AuthOKEvent:
		cleanup = false
		return conn, v, nil
	case ServerErrorEvent:
		return nil, AuthOKEvent{}, fmt.Errorf("%w: %s: %s", ErrUnexpectedResponse, v.Code, v.Message)
	default:
		return nil, AuthOKEvent{}, fmt.Errorf("%w: expected auth_ok, got %T", ErrUnexpectedResponse, ev)
	}
}

func (w *WSClient) runLoop() {
	defer func() {
		close(w.events)
		close(w.done)
	}()

	backoff := w.client.backoffMin
	for {
		conn := w.getConn()
		if conn != nil {
			for {
				_, raw, err := conn.ReadMessage()
				if err != nil {
					break
				}
				// Reset backoff once the connection has successfully delivered traffic.
				backoff = w.client.backoffMin
				ev, err := decodeWSEvent(raw)
				if err != nil || ev == nil {
					continue
				}
				w.emit(ev)
			}
		}

		if w.ctx.Err() != nil {
			return
		}
		w.setConn(nil)

		// Reconnect loop with exponential backoff.
		for {
			timer := time.NewTimer(backoff)
			select {
			case <-w.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			dialCtx, cancel := context.WithTimeout(w.ctx, defaultHTTPTimeout)
			newConn, authOK, err := w.dialAndAuth(dialCtx)
			cancel()
			if err == nil {
				backoff = w.client.backoffMin
				w.setConn(newConn)
				w.emit(authOK)
				break
			}
			if w.ctx.Err() != nil {
				return
			}
			backoff *= 2
			if backoff > w.client.backoffMax {
				backoff = w.client.backoffMax
			}
		}
	}
}

func (w *WSClient) emit(ev Event) {
	select {
	case w.events <- ev:
	case <-w.ctx.Done():
	}
}

func decodeWSEvent(raw []byte) (Event, error) {
	var env struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	switch env.Type {
	case "auth_ok":
		var ev AuthOKEvent
		return ev, json.Unmarshal(raw, &ev)
	case "peer_online":
		var ev PeerOnlineEvent
		return ev, json.Unmarshal(raw, &ev)
	case "peer_offline":
		var ev PeerOfflineEvent
		return ev, json.Unmarshal(raw, &ev)
	case "peer_key_rotated":
		var ev PeerKeyRotatedEvent
		return ev, json.Unmarshal(raw, &ev)
	case "contact_request":
		var ev ContactRequestEvent
		return ev, json.Unmarshal(raw, &ev)
	case "contact_accept":
		var ev ContactAcceptEvent
		return ev, json.Unmarshal(raw, &ev)
	case "connect_offer":
		var ev ConnectOfferEvent
		return ev, json.Unmarshal(raw, &ev)
	case "connect_answer":
		var ev ConnectAnswerEvent
		return ev, json.Unmarshal(raw, &ev)
	case "connect_reject":
		var ev ConnectRejectEvent
		return ev, json.Unmarshal(raw, &ev)
	case "error":
		var ev ServerErrorEvent
		return ev, json.Unmarshal(raw, &ev)
	default:
		return nil, nil
	}
}

func (w *WSClient) sendJSON(ctx context.Context, payload any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w.sendMu.Lock()
	defer w.sendMu.Unlock()
	conn := w.getConn()
	if conn == nil {
		return ErrNotConnected
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	return conn.WriteJSON(payload)
}

func (w *WSClient) resolveTimestamp(ts uint64) uint64 {
	if ts == 0 {
		return uint64(w.client.now().Unix())
	}
	return ts
}

// SendContactRequest signs and sends a contact_request over WSS (§2.5).
func (w *WSClient) SendContactRequest(ctx context.Context, requestID, toUser string, timestamp uint64) error {
	normTo, err := hcrypto.NormalizeUsername(toUser)
	if err != nil {
		return err
	}
	if requestID == "" {
		return errors.New("directory: request_id must not be empty")
	}
	ts := w.resolveTimestamp(timestamp)
	sig, err := hcrypto.SignContactRequest(w.getPrivateKey(), w.client.origin, requestID, w.username, normTo, ts)
	if err != nil {
		return err
	}
	return w.sendJSON(ctx, struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		To        string `json:"to"`
		Timestamp uint64 `json:"timestamp"`
		Signature string `json:"signature"`
	}{
		Type:      "contact_request",
		RequestID: requestID,
		To:        normTo,
		Timestamp: ts,
		Signature: hcrypto.EncodeBase64(sig),
	})
}

// SendContactAccept signs and sends a contact_accept over WSS (§2.5).
func (w *WSClient) SendContactAccept(ctx context.Context, requestID, toUser string, timestamp uint64) error {
	normTo, err := hcrypto.NormalizeUsername(toUser)
	if err != nil {
		return err
	}
	if requestID == "" {
		return errors.New("directory: request_id must not be empty")
	}
	ts := w.resolveTimestamp(timestamp)
	sig, err := hcrypto.SignContactAccept(w.getPrivateKey(), w.client.origin, requestID, w.username, normTo, ts)
	if err != nil {
		return err
	}
	return w.sendJSON(ctx, struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		To        string `json:"to"`
		Timestamp uint64 `json:"timestamp"`
		Signature string `json:"signature"`
	}{
		Type:      "contact_accept",
		RequestID: requestID,
		To:        normTo,
		Timestamp: ts,
		Signature: hcrypto.EncodeBase64(sig),
	})
}

// SendContactReject sends a contact_reject over WSS (§2.5).
func (w *WSClient) SendContactReject(ctx context.Context, requestID, toUser string) error {
	normTo, err := hcrypto.NormalizeUsername(toUser)
	if err != nil {
		return err
	}
	if requestID == "" {
		return errors.New("directory: request_id must not be empty")
	}
	return w.sendJSON(ctx, struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		To        string `json:"to"`
	}{
		Type:      "contact_reject",
		RequestID: requestID,
		To:        normTo,
	})
}

// SendContactRemove sends a contact_remove over WSS (§2.4).
func (w *WSClient) SendContactRemove(ctx context.Context, username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	return w.sendJSON(ctx, struct {
		Type     string `json:"type"`
		Username string `json:"username"`
	}{
		Type:     "contact_remove",
		Username: normUser,
	})
}

// SendConnectOffer signs and sends a connect_offer over WSS (§2.6).
func (w *WSClient) SendConnectOffer(ctx context.Context, sessionID, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []hcrypto.Candidate) error {
	return w.sendOfferOrAnswer(ctx, "connect_offer", sessionID, toUser, timestamp, iceUfrag, icePwd, candidates)
}

// SendConnectAnswer signs and sends a connect_answer over WSS (§2.6).
func (w *WSClient) SendConnectAnswer(ctx context.Context, sessionID, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []hcrypto.Candidate) error {
	return w.sendOfferOrAnswer(ctx, "connect_answer", sessionID, toUser, timestamp, iceUfrag, icePwd, candidates)
}

func (w *WSClient) sendOfferOrAnswer(ctx context.Context, msgType, sessionID, toUser string, timestamp uint64, iceUfrag, icePwd string, candidates []hcrypto.Candidate) error {
	normTo, err := hcrypto.NormalizeUsername(toUser)
	if err != nil {
		return err
	}
	if sessionID == "" {
		return errors.New("directory: session_id must not be empty")
	}
	ts := w.resolveTimestamp(timestamp)
	priv := w.getPrivateKey()
	var sig []byte
	if msgType == "connect_offer" {
		sig, err = hcrypto.SignConnectOffer(priv, w.client.origin, sessionID, w.username, normTo, ts, iceUfrag, icePwd, candidates)
	} else {
		sig, err = hcrypto.SignConnectAnswer(priv, w.client.origin, sessionID, w.username, normTo, ts, iceUfrag, icePwd, candidates)
	}
	if err != nil {
		return err
	}
	if candidates == nil {
		candidates = []hcrypto.Candidate{}
	}
	return w.sendJSON(ctx, struct {
		Type       string              `json:"type"`
		SessionID  string              `json:"session_id"`
		To         string              `json:"to"`
		Timestamp  uint64              `json:"timestamp"`
		ICEUfrag   string              `json:"ice_ufrag"`
		ICEPwd     string              `json:"ice_pwd"`
		Candidates []hcrypto.Candidate `json:"candidates"`
		Signature  string              `json:"signature"`
	}{
		Type:       msgType,
		SessionID:  sessionID,
		To:         normTo,
		Timestamp:  ts,
		ICEUfrag:   iceUfrag,
		ICEPwd:     icePwd,
		Candidates: candidates,
		Signature:  hcrypto.EncodeBase64(sig),
	})
}

// SendConnectReject signs and sends a connect_reject over WSS (§2.6).
func (w *WSClient) SendConnectReject(ctx context.Context, sessionID, toUser string, timestamp uint64, reason string) error {
	normTo, err := hcrypto.NormalizeUsername(toUser)
	if err != nil {
		return err
	}
	if sessionID == "" {
		return errors.New("directory: session_id must not be empty")
	}
	ts := w.resolveTimestamp(timestamp)
	sig, err := hcrypto.SignConnectReject(w.getPrivateKey(), w.client.origin, sessionID, w.username, normTo, ts, reason)
	if err != nil {
		return err
	}
	return w.sendJSON(ctx, struct {
		Type      string `json:"type"`
		SessionID string `json:"session_id"`
		To        string `json:"to"`
		Timestamp uint64 `json:"timestamp"`
		Reason    string `json:"reason"`
		Signature string `json:"signature"`
	}{
		Type:      "connect_reject",
		SessionID: sessionID,
		To:        normTo,
		Timestamp: ts,
		Reason:    reason,
		Signature: hcrypto.EncodeBase64(sig),
	})
}

// VerifyContactRequest verifies an incoming ContactRequestEvent addressed to this user.
func (w *WSClient) VerifyContactRequest(ev ContactRequestEvent) error {
	return w.client.VerifyContactRequest(w.username, ev)
}

// VerifyContactAccept verifies an incoming ContactAcceptEvent addressed to this user.
func (w *WSClient) VerifyContactAccept(ev ContactAcceptEvent) error {
	return w.client.VerifyContactAccept(w.username, ev)
}

// VerifyConnectOffer verifies timestamp freshness and signature of a ConnectOfferEvent.
func (w *WSClient) VerifyConnectOffer(pinnedPub ed25519.PublicKey, ev ConnectOfferEvent) error {
	return w.client.VerifyConnectOffer(pinnedPub, w.username, ev)
}

// VerifyConnectAnswer verifies timestamp freshness and signature of a ConnectAnswerEvent.
func (w *WSClient) VerifyConnectAnswer(pinnedPub ed25519.PublicKey, ev ConnectAnswerEvent) error {
	return w.client.VerifyConnectAnswer(pinnedPub, w.username, ev)
}

// VerifyConnectReject verifies timestamp freshness and signature of a ConnectRejectEvent.
func (w *WSClient) VerifyConnectReject(pinnedPub ed25519.PublicKey, ev ConnectRejectEvent) error {
	return w.client.VerifyConnectReject(pinnedPub, w.username, ev)
}

// VerifyPeerKeyRotated validates a PeerKeyRotatedEvent against the pinned key.
func (w *WSClient) VerifyPeerKeyRotated(pinnedOldPub ed25519.PublicKey, lastRotationTS uint64, ev PeerKeyRotatedEvent) error {
	return w.client.VerifyPeerKeyRotated(pinnedOldPub, lastRotationTS, ev)
}
