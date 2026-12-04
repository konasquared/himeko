package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	hcrypto "himeko/client/internal/crypto"
	"himeko/client/internal/directory"
	"himeko/client/internal/ice"
	"himeko/client/internal/p2p"
	"himeko/client/internal/store"
	"himeko/client/internal/wire"
)

const (
	defaultICETimeout      = 10 * time.Second
	defaultOfferTimeout    = 10 * time.Second
	defaultRetryBackoffMin = 2 * time.Second
	defaultRetryBackoffMax = 30 * time.Second
	keyAliasesFileName     = "key_aliases.json"
)

// Client is the main Himeko client engine orchestrating storage, directory
// HTTP/WSS signaling, ICE rendezvous, QUIC mTLS sessions, and chat delivery.
type Client struct {
	cfg        Config
	profileDir string
	store      *store.Store
	now        func() time.Time

	mu            sync.RWMutex
	started       bool
	closed        bool
	dirClient     *directory.Client
	wsClient      *directory.WSClient
	wsStatus      WSSStatus
	demux         *ice.DemuxConn
	endpoint      *p2p.Endpoint
	udpPort       int
	portMapCloser io.Closer
	peers         map[string]*peerState
	keyAliases    map[string][]ed25519.PublicKey

	rotateMu    sync.Mutex
	keyUpdateMu sync.Mutex

	ctx      context.Context
	cancel   context.CancelFunc
	closedCh chan struct{}
	events   chan Event
	wg       sync.WaitGroup
}

// New initializes a Client backed by the profile store in Config.
// Call Start (if identity exists) or RegisterAndStart (for first-run onboarding).
func New(cfg Config) (*Client, error) {
	if cfg.ICETimeout <= 0 {
		cfg.ICETimeout = defaultICETimeout
	}
	if cfg.OfferTimeout <= 0 {
		cfg.OfferTimeout = defaultOfferTimeout
	}
	if cfg.RetryBackoffMin <= 0 {
		cfg.RetryBackoffMin = defaultRetryBackoffMin
	}
	if cfg.RetryBackoffMax <= 0 {
		cfg.RetryBackoffMax = defaultRetryBackoffMax
	}
	nowFn := cfg.Clock
	if nowFn == nil {
		nowFn = time.Now
	}

	profileDir := ResolveProfileDir(cfg.DataDir, cfg.Profile)
	st, err := store.Open(profileDir)
	if err != nil {
		return nil, err
	}
	if cfg.Clock != nil {
		st.SetClock(cfg.Clock)
	}

	c := &Client{
		cfg:        cfg,
		profileDir: profileDir,
		store:      st,
		now:        nowFn,
		wsStatus:   WSSDisconnected,
		peers:      make(map[string]*peerState),
		keyAliases: make(map[string][]ed25519.PublicKey),
		closedCh:   make(chan struct{}),
		events:     make(chan Event, 512),
	}
	if err := c.loadKeyAliases(); err != nil {
		return nil, err
	}
	return c, nil
}

// Open initializes a Client and automatically starts networking if an identity
// already exists in the profile store.
func Open(ctx context.Context, cfg Config) (*Client, error) {
	c, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if !c.NeedsOnboarding() {
		if err := c.Start(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return c, nil
}

// NeedsOnboarding reports whether the profile store lacks a local identity.
func (c *Client) NeedsOnboarding() bool {
	_, ok := c.store.Identity()
	return !ok
}

// Store returns the underlying durable profile store.
func (c *Client) Store() *store.Store {
	return c.store
}

// Events returns the channel of asynchronous engine events for UI consumers.
func (c *Client) Events() <-chan Event {
	return c.events
}

func (c *Client) emit(ev Event) {
	select {
	case c.events <- ev:
	case <-c.closedCh:
	default:
	}
}

// RegisterAndStart registers a new Ed25519 identity on serverURL, persists it
// with 0600 permissions, and starts the networking engine.
func (c *Client) RegisterAndStart(ctx context.Context, serverURL, username string) error {
	normOrigin, err := hcrypto.NormalizeOrigin(serverURL)
	if err != nil {
		return err
	}
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}

	dirClient, err := directory.NewClient(
		normOrigin,
		directory.WithInsecureSkipVerify(c.cfg.InsecureTLS),
		directory.WithClock(c.now),
	)
	if err != nil {
		return err
	}

	pub, priv, err := hcrypto.GenerateKeypair()
	if err != nil {
		return err
	}
	res, err := dirClient.Register(ctx, normUser, priv)
	if err != nil {
		return err
	}

	if err := c.store.SaveIdentity(store.Identity{
		Username:        res.Username,
		DirectoryOrigin: normOrigin,
		PrivateKey:      priv,
		PublicKey:       pub,
	}); err != nil {
		return err
	}
	return c.Start(ctx)
}

// Start binds the shared UDP socket, starts the P2P QUIC Endpoint, and connects WSS.
func (c *Client) Start(ctx context.Context) error {
	id, ok := c.store.Identity()
	if !ok {
		return ErrNotInitialized
	}

	origin := id.DirectoryOrigin
	if c.cfg.ServerURL != "" {
		normServer, err := hcrypto.NormalizeOrigin(c.cfg.ServerURL)
		if err != nil {
			return err
		}
		if normServer != origin {
			return fmt.Errorf("app: configured server %q does not match saved identity origin %q", normServer, origin)
		}
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if c.started {
		c.mu.Unlock()
		return ErrAlreadyStarted
	}
	c.mu.Unlock()

	dirClient, err := directory.NewClient(
		origin,
		directory.WithInsecureSkipVerify(c.cfg.InsecureTLS),
		directory.WithClock(c.now),
	)
	if err != nil {
		return err
	}

	udpConn, err := listenUDP()
	if err != nil {
		return err
	}
	demux := ice.NewDemuxConn(udpConn)
	ep, err := p2p.NewEndpoint(demux, p2p.EndpointConfig{
		IdentityPrivKey: id.PrivateKey,
		PeerAuthorizer:  c.authorizePeer,
	})
	if err != nil {
		_ = demux.Close()
		return err
	}

	wsClient, err := dirClient.ConnectWS(ctx, id.Username, id.PrivateKey)
	if err != nil {
		_ = ep.Close()
		_ = demux.Close()
		return err
	}

	udpPort := 0
	if ua, ok := udpConn.LocalAddr().(*net.UDPAddr); ok {
		udpPort = ua.Port
	}

	engineCtx, cancel := context.WithCancel(context.Background())

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		cancel()
		_ = wsClient.Close()
		_ = ep.Close()
		_ = demux.Close()
		return ErrClosed
	}
	c.started = true
	c.ctx = engineCtx
	c.cancel = cancel
	c.dirClient = dirClient
	c.wsClient = wsClient
	c.wsStatus = WSSConnecting
	c.demux = demux
	c.endpoint = ep
	c.udpPort = udpPort
	c.mu.Unlock()

	c.emit(WSSStatusEvent{Status: WSSConnecting})

	c.wg.Add(2)
	go c.acceptLoop(ep)
	go c.wsEventLoop(wsClient)

	return nil
}

// Close gracefully closes all active QUIC sessions (NormalClose), WSS, port
// mappings, and the underlying UDP socket.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closedCh)
	cancel := c.cancel
	wsClient := c.wsClient
	ep := c.endpoint
	demux := c.demux
	pmCloser := c.portMapCloser
	c.portMapCloser = nil

	var sessions []*p2p.Session
	for _, ps := range c.peers {
		if ps.offerCancel != nil {
			ps.offerCancel()
			ps.offerCancel = nil
		}
		if ps.iceCancel != nil {
			ps.iceCancel()
			ps.iceCancel = nil
		}
		if ps.retryTimer != nil {
			ps.retryTimer.Stop()
			ps.retryTimer = nil
		}
		if ps.session != nil {
			sessions = append(sessions, ps.session)
			ps.session = nil
		}
	}
	c.wsStatus = WSSDisconnected
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, s := range sessions {
		_ = s.Close(wire.ErrNormalClose, "client shutdown")
	}
	if wsClient != nil {
		_ = wsClient.Close()
	}
	if pmCloser != nil {
		_ = pmCloser.Close()
	}
	if ep != nil {
		_ = ep.Close()
	}
	if demux != nil {
		_ = demux.Close()
	}

	c.wg.Wait()
	return nil
}

func listenUDP() (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err == nil {
		return conn, nil
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}

func (c *Client) authorizePeer(pubKey ed25519.PublicKey) bool {
	contact, ok := c.store.GetContactByPubKey(pubKey)
	if !ok {
		return false
	}
	return !contact.KeyMismatch
}

func (c *Client) getServices() (*directory.Client, *directory.WSClient, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return nil, nil, ErrClosed
	}
	if !c.started || c.dirClient == nil || c.wsClient == nil {
		return nil, nil, ErrNotInitialized
	}
	return c.dirClient, c.wsClient, nil
}

// LookupUser fetches a user from the directory and verifies any key changes
// against locally pinned contacts (§1.3).
func (c *Client) LookupUser(ctx context.Context, username string) (*directory.UserLookup, error) {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	dirClient, _, err := c.getServices()
	if err != nil {
		return nil, err
	}

	res, err := dirClient.LookupUser(ctx, normUser)
	if err != nil {
		return nil, err
	}

	if _, ok := c.store.GetContact(normUser); ok {
		c.keyUpdateMu.Lock()
		contact, stillOK := c.store.GetContact(normUser)
		if stillOK && !bytes.Equal(res.PublicKey, contact.PublicKey) {
			err = c.applyDirectoryKeyChangeLocked(dirClient, contact, res.PublicKey, res.Rotation)
		} else {
			err = nil
		}
		c.keyUpdateMu.Unlock()
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

func (c *Client) applyDirectoryKeyChangeLocked(
	dirClient *directory.Client,
	contact store.Contact,
	newKey ed25519.PublicKey,
	rot *directory.Rotation,
) error {
	if rot != nil && bytes.Equal(rot.NewPublicKey, newKey) {
		if err := dirClient.VerifyUserRotation(contact.PublicKey, contact.LastRotationTS, contact.Username, *rot); err == nil {
			if err := c.store.ApplyKeyRotation(contact.Username, rot.OldPublicKey, rot.NewPublicKey, rot.Timestamp, rot.SigOld, rot.SigNew); err == nil {
				c.recordKeyAlias(contact.Username, contact.PublicKey)
				c.emit(PeerKeyRotatedEvent{
					Username: contact.Username,
					OldKey:   append(ed25519.PublicKey(nil), contact.PublicKey...),
					NewKey:   append(ed25519.PublicKey(nil), newKey...),
				})
				c.emit(ContactsUpdatedEvent{})
				return nil
			}
		}
	}

	if err := c.store.FlagKeyMismatch(contact.Username, newKey); err != nil {
		return err
	}
	c.closePeerSessionOnMismatch(contact.Username)
	c.emit(KeyMismatchEvent{
		Username:      contact.Username,
		PinnedKey:     append(ed25519.PublicKey(nil), contact.PublicKey...),
		UnverifiedKey: append(ed25519.PublicKey(nil), newKey...),
	})
	c.emit(PeerConnectionStatusEvent{
		Username: contact.Username,
		Status:   ConnKeyMismatch,
		Err:      ErrKeyMismatch,
	})
	c.emit(ContactsUpdatedEvent{})
	return ErrKeyMismatch
}

func (c *Client) closePeerSessionOnMismatch(username string) {
	c.mu.Lock()
	ps, ok := c.peers[username]
	var oldSess *p2p.Session
	if ok {
		if ps.offerCancel != nil {
			ps.offerCancel()
			ps.offerCancel = nil
		}
		if ps.iceCancel != nil {
			ps.iceCancel()
			ps.iceCancel = nil
		}
		if ps.retryTimer != nil {
			ps.retryTimer.Stop()
			ps.retryTimer = nil
		}
		ps.phase = phaseIdle
		ps.sessionID = ""
		oldSess = ps.session
		ps.session = nil
	}
	c.mu.Unlock()

	if oldSess != nil {
		_ = oldSess.Close(wire.ErrProtocolError, "peer key mismatch")
	}
}

// SendContactRequest looks up username, persists an outbound pending request,
// and sends a signed contact_request over WSS (§2.5).
func (c *Client) SendContactRequest(ctx context.Context, username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	id, ok := c.store.Identity()
	if !ok {
		return ErrNotInitialized
	}
	if normUser == id.Username {
		return errors.New("app: cannot add yourself as a contact")
	}

	lookup, err := c.LookupUser(ctx, normUser)
	if err != nil {
		return err
	}

	_, wsClient, err := c.getServices()
	if err != nil {
		return err
	}

	reqID, err := newUUIDv4()
	if err != nil {
		return err
	}
	ts := uint64(c.now().Unix())

	if err := c.store.AddPendingRequest(store.PendingContactRequest{
		RequestID: reqID,
		Direction: "outbound",
		Peer:      normUser,
		PublicKey: lookup.PublicKey,
		Timestamp: ts,
	}); err != nil {
		return err
	}

	if err := wsClient.SendContactRequest(ctx, reqID, normUser, ts); err != nil {
		_ = c.store.RemovePendingRequest(reqID)
		return err
	}
	c.emit(PendingRequestsChangedEvent{})
	return nil
}

// AcceptContactRequest accepts an inbound pending contact request (identified by
// peer username or request_id), pins the contact's key, and sends contact_accept.
func (c *Client) AcceptContactRequest(ctx context.Context, peerOrRequestID string) error {
	req, err := c.findInboundRequest(peerOrRequestID)
	if err != nil {
		return err
	}
	id, ok := c.store.Identity()
	if !ok {
		return ErrNotInitialized
	}
	_, wsClient, err := c.getServices()
	if err != nil {
		return err
	}

	if err := c.store.PinContact(req.Peer, id.DirectoryOrigin, req.PublicKey); err != nil {
		if errors.Is(err, store.ErrKeyMismatch) {
			if existing, exists := c.store.GetContact(req.Peer); exists {
				c.emit(KeyMismatchEvent{
					Username:      req.Peer,
					PinnedKey:     existing.PublicKey,
					UnverifiedKey: req.PublicKey,
				})
				c.emit(PeerConnectionStatusEvent{
					Username: req.Peer,
					Status:   ConnKeyMismatch,
					Err:      ErrKeyMismatch,
				})
			}
		}
		return err
	}

	if err := wsClient.SendContactAccept(ctx, req.RequestID, req.Peer, uint64(c.now().Unix())); err != nil {
		return err
	}
	_ = c.store.RemovePendingRequest(req.RequestID)
	c.emit(PendingRequestsChangedEvent{})
	c.emit(ContactsUpdatedEvent{})
	return nil
}

// RejectContactRequest rejects an inbound pending contact request (by peer
// username or request_id) and sends contact_reject over WSS.
func (c *Client) RejectContactRequest(ctx context.Context, peerOrRequestID string) error {
	req, err := c.findInboundRequest(peerOrRequestID)
	if err != nil {
		return err
	}
	_, wsClient, err := c.getServices()
	if err != nil {
		return err
	}
	if err := wsClient.SendContactReject(ctx, req.RequestID, req.Peer); err != nil {
		return err
	}
	_ = c.store.RemovePendingRequest(req.RequestID)
	c.emit(PendingRequestsChangedEvent{})
	return nil
}

func (c *Client) findInboundRequest(peerOrRequestID string) (store.PendingContactRequest, error) {
	if req, ok := c.store.GetPendingRequest(peerOrRequestID); ok && req.Direction == "inbound" {
		return req, nil
	}
	normUser, err := hcrypto.NormalizeUsername(peerOrRequestID)
	if err == nil {
		for _, req := range c.store.ListPendingRequests() {
			if req.Direction == "inbound" && req.Peer == normUser {
				return req, nil
			}
		}
	}
	return store.PendingContactRequest{}, store.ErrNotFound
}

// RemoveContact removes and blocks a contact on the directory and locally.
func (c *Client) RemoveContact(ctx context.Context, username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}

	c.mu.Lock()
	wsClient := c.wsClient
	ps, ok := c.peers[normUser]
	var oldSess *p2p.Session
	if ok {
		if ps.offerCancel != nil {
			ps.offerCancel()
			ps.offerCancel = nil
		}
		if ps.iceCancel != nil {
			ps.iceCancel()
			ps.iceCancel = nil
		}
		if ps.retryTimer != nil {
			ps.retryTimer.Stop()
			ps.retryTimer = nil
		}
		oldSess = ps.session
		delete(c.peers, normUser)
	}
	c.mu.Unlock()

	if oldSess != nil {
		_ = oldSess.Close(wire.ErrNormalClose, "contact removed")
	}
	if wsClient != nil {
		_ = wsClient.SendContactRemove(ctx, normUser)
	}
	if err := c.store.RemoveContact(normUser); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	c.emit(ContactsUpdatedEvent{})
	return nil
}

// SafetyNumber computes the 60-digit pairwise Safety Number against username's
// currently pinned Ed25519 key (§1.3).
func (c *Client) SafetyNumber(username string) (string, error) {
	id, ok := c.store.Identity()
	if !ok {
		return "", ErrNotInitialized
	}
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return "", err
	}
	contact, ok := c.store.GetContact(normUser)
	if !ok {
		return "", ErrNotContact
	}
	return hcrypto.SafetyNumber(id.PublicKey, contact.PublicKey), nil
}

// UnverifiedSafetyNumber computes the 60-digit Safety Number for a contact's
// unverified replacement key when KeyMismatch is flagged.
func (c *Client) UnverifiedSafetyNumber(username string) (string, error) {
	id, ok := c.store.Identity()
	if !ok {
		return "", ErrNotInitialized
	}
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return "", err
	}
	contact, ok := c.store.GetContact(normUser)
	if !ok {
		return "", ErrNotContact
	}
	if !contact.KeyMismatch || len(contact.UnverifiedKey) != ed25519.PublicKeySize {
		return "", store.ErrNotFound
	}
	return hcrypto.SafetyNumber(id.PublicKey, contact.UnverifiedKey), nil
}

// ApproveKeyChange manually approves an unverified key replacement for username (§1.3).
func (c *Client) ApproveKeyChange(ctx context.Context, username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	c.keyUpdateMu.Lock()
	contact, ok := c.store.GetContact(normUser)
	if !ok {
		c.keyUpdateMu.Unlock()
		return ErrNotContact
	}
	oldKey := append(ed25519.PublicKey(nil), contact.PublicKey...)
	if err := c.store.ApproveKeyMismatch(normUser); err != nil {
		c.keyUpdateMu.Unlock()
		return err
	}
	c.keyUpdateMu.Unlock()
	c.recordKeyAlias(normUser, oldKey)

	c.mu.RLock()
	ps := c.peers[normUser]
	online := ps != nil && ps.online
	c.mu.RUnlock()

	status := ConnOffline
	if online {
		status = ConnOnline
	}
	c.emit(PeerConnectionStatusEvent{Username: normUser, Status: status})
	c.emit(ContactsUpdatedEvent{})

	if online && c.hasPendingOutbox(normUser) {
		_ = c.ConnectPeer(ctx, normUser)
	}
	return nil
}

// RotateKey generates a new Ed25519 keypair, submits a dual-signed rotation to
// POST /rotate-key, updates local identity, recreates the P2P Endpoint/cert,
// and updates the WSS signing key (§1.3, §2.3).
func (c *Client) RotateKey(ctx context.Context) error {
	c.rotateMu.Lock()
	defer c.rotateMu.Unlock()

	dirClient, wsClient, err := c.getServices()
	if err != nil {
		return err
	}
	id, ok := c.store.Identity()
	if !ok {
		return ErrNotInitialized
	}

	newPub, newPriv, err := hcrypto.GenerateKeypair()
	if err != nil {
		return err
	}
	ts := uint64(c.now().Unix())
	if _, err := dirClient.RotateKey(ctx, id.Username, id.PrivateKey, newPriv, ts); err != nil {
		return err
	}

	if err := c.store.RotateIdentityKey(newPriv); err != nil {
		return err
	}
	if err := wsClient.SetPrivateKey(newPriv); err != nil {
		return err
	}

	// Close existing sessions and recreate Endpoint with the new TLS certificate
	// on the same bound DemuxConn.
	c.mu.Lock()
	demux := c.demux
	oldEP := c.endpoint
	var sessions []*p2p.Session
	for _, ps := range c.peers {
		if ps.offerCancel != nil {
			ps.offerCancel()
			ps.offerCancel = nil
		}
		if ps.iceCancel != nil {
			ps.iceCancel()
			ps.iceCancel = nil
		}
		ps.phase = phaseIdle
		ps.sessionID = ""
		if ps.session != nil {
			sessions = append(sessions, ps.session)
			ps.session = nil
		}
	}
	c.mu.Unlock()

	for _, s := range sessions {
		_ = s.Close(wire.ErrNormalClose, "identity key rotated")
	}
	if oldEP != nil {
		_ = oldEP.Close()
	}

	newEP, err := p2p.NewEndpoint(demux, p2p.EndpointConfig{
		IdentityPrivKey: newPriv,
		PeerAuthorizer:  c.authorizePeer,
	})
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = newEP.Close()
		return ErrClosed
	}
	c.endpoint = newEP
	c.mu.Unlock()

	c.wg.Add(1)
	go c.acceptLoop(newEP)

	c.emit(IdentityRotatedEvent{PublicKey: newPub})
	return nil
}

// SendMessage durably enqueues a chat message into the outbox before attempting
// delivery, triggering ICE rendezvous if the peer is online without a session (§4).
func (c *Client) SendMessage(ctx context.Context, username, body string) (store.Message, error) {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return store.Message{}, err
	}
	contact, ok := c.store.GetContact(normUser)
	if !ok {
		return store.Message{}, ErrNotContact
	}
	if contact.KeyMismatch {
		return store.Message{}, ErrKeyMismatch
	}

	msg, err := c.store.EnqueueOutgoing(contact.PublicKey, body)
	if err != nil {
		return store.Message{}, err
	}
	c.emit(MessageUpdatedEvent{
		Username:  normUser,
		MessageID: msg.ID,
		Status:    msg.Status,
	})

	c.mu.RLock()
	ps := c.peers[normUser]
	hasSess := ps != nil && ps.session != nil
	online := ps != nil && ps.online
	c.mu.RUnlock()

	if hasSess {
		go c.flushOutbox(normUser)
	} else if online {
		_ = c.ConnectPeer(ctx, normUser)
	}
	return msg, nil
}

// MarkChatRead sends CHAT_ACK(read) for unread inbound messages from username
// and updates their local status to StatusRead.
func (c *Client) MarkChatRead(username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	history := c.MessageHistory(normUser)

	c.mu.Lock()
	ps := c.peers[normUser]
	var sess *p2p.Session
	if ps != nil {
		sess = ps.session
	}
	c.mu.Unlock()

	for _, m := range history {
		if m.Direction != store.DirectionInbound || m.Status == store.StatusRead {
			continue
		}
		_ = c.store.AckOutbox(m.PeerKey, m.ID, string(store.StatusRead))
		c.emit(MessageUpdatedEvent{
			Username:  normUser,
			MessageID: m.ID,
			Status:    store.StatusRead,
		})
		if sess != nil {
			if err := sess.SendAck(wire.ChatAck{ID: m.ID, Status: string(store.StatusRead)}); err != nil {
				c.queuePendingReadAck(normUser, m.ID)
			}
		} else {
			c.queuePendingReadAck(normUser, m.ID)
		}
	}
	return nil
}

func (c *Client) queuePendingReadAck(username, msgID string) {
	c.mu.Lock()
	ps := c.getOrCreatePeerLocked(username)
	if !slices.Contains(ps.pendingReadAcks, msgID) {
		ps.pendingReadAcks = append(ps.pendingReadAcks, msgID)
	}
	c.mu.Unlock()
}

// SendTyping sends an optional 0x80 TYPING frame if a P2P session is active.
func (c *Client) SendTyping(username string, active bool) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	c.mu.RLock()
	ps := c.peers[normUser]
	var sess *p2p.Session
	if ps != nil {
		sess = ps.session
	}
	c.mu.RUnlock()
	if sess == nil {
		return nil
	}
	return sess.SendTyping(active)
}

// MessageHistory returns the full persisted conversation history for username
// across any rotated keys, ordered by send/commit progression.
func (c *Client) MessageHistory(username string) []store.Message {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return nil
	}
	contact, ok := c.store.GetContact(normUser)
	if !ok {
		return nil
	}
	keys := c.allKeysForContact(normUser, contact.PublicKey)
	if len(keys) == 1 {
		return c.store.MessageHistory(keys[0])
	}
	var combined []store.Message
	for _, k := range keys {
		combined = append(combined, c.store.MessageHistory(k)...)
	}
	sort.SliceStable(combined, func(i, j int) bool {
		if combined[i].Timestamp != combined[j].Timestamp {
			return combined[i].Timestamp < combined[j].Timestamp
		}
		return combined[i].Seq < combined[j].Seq
	})
	return combined
}

// Snapshot returns a consistent point-in-time snapshot of client state for UI rendering.
func (c *Client) Snapshot() ClientSnapshot {
	id, hasID := c.store.Identity()
	contacts := c.store.ListContacts()
	pending := c.store.ListPendingRequests()

	c.mu.RLock()
	wss := c.wsStatus
	udpPort := c.udpPort

	snapshots := make([]ContactSnapshot, 0, len(contacts))
	for _, contact := range contacts {
		ps := c.peers[contact.Username]
		var online, p2pConn, typing bool
		var noViable bool
		var lastErr string
		var phase rendezvousPhase
		if ps != nil {
			online = ps.online
			p2pConn = ps.session != nil
			typing = ps.typing
			noViable = ps.noViablePath
			lastErr = ps.lastError
			phase = ps.phase
		}

		status := computePeerStatus(contact, online, p2pConn, phase, noViable)
		pendingOutbox := c.pendingOutboxCountLocked(contact.Username, contact.PublicKey)
		unread := c.unreadCountLocked(contact.Username, contact.PublicKey)

		snapshots = append(snapshots, ContactSnapshot{
			Contact:       contact,
			Status:        status,
			Online:        online,
			P2PConnected:  p2pConn,
			UnreadCount:   unread,
			PendingOutbox: pendingOutbox,
			Typing:        typing,
			LastError:     lastErr,
		})
	}
	c.mu.RUnlock()

	var pubCopy ed25519.PublicKey
	if hasID {
		pubCopy = append(ed25519.PublicKey(nil), id.PublicKey...)
	}

	return ClientSnapshot{
		HasIdentity:     hasID,
		Username:        id.Username,
		DirectoryOrigin: id.DirectoryOrigin,
		PublicKey:       pubCopy,
		WSSStatus:       wss,
		UDPPort:         udpPort,
		Contacts:        snapshots,
		PendingRequests: pending,
	}
}

func computePeerStatus(contact store.Contact, online, p2pConn bool, phase rendezvousPhase, noViable bool) PeerConnStatus {
	if contact.KeyMismatch {
		return ConnKeyMismatch
	}
	if p2pConn {
		return ConnConnected
	}
	if phase != phaseIdle {
		return ConnConnecting
	}
	if noViable {
		return ConnNoViablePath
	}
	if online {
		return ConnOnline
	}
	return ConnOffline
}

func (c *Client) pendingOutboxCountLocked(username string, currentKey ed25519.PublicKey) int {
	total := 0
	for _, k := range c.allKeysForContactLocked(username, currentKey) {
		total += len(c.store.PendingOutbox(k))
	}
	return total
}

func (c *Client) hasPendingOutboxLocked(username string) bool {
	contact, ok := c.store.GetContact(username)
	if !ok {
		return false
	}
	return c.pendingOutboxCountLocked(username, contact.PublicKey) > 0
}

func (c *Client) hasPendingOutbox(username string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hasPendingOutboxLocked(username)
}

func (c *Client) unreadCountLocked(username string, currentKey ed25519.PublicKey) int {
	unread := 0
	for _, k := range c.allKeysForContactLocked(username, currentKey) {
		for _, m := range c.store.MessageHistory(k) {
			if m.Direction == store.DirectionInbound && m.Status != store.StatusRead {
				unread++
			}
		}
	}
	return unread
}

func (c *Client) allKeysForContactLocked(username string, currentKey ed25519.PublicKey) []ed25519.PublicKey {
	aliases := c.keyAliases[username]
	out := make([]ed25519.PublicKey, 0, len(aliases)+1)
	for _, a := range aliases {
		if !bytes.Equal(a, currentKey) {
			out = append(out, append(ed25519.PublicKey(nil), a...))
		}
	}
	out = append(out, append(ed25519.PublicKey(nil), currentKey...))
	return out
}

func (c *Client) allKeysForContact(username string, currentKey ed25519.PublicKey) []ed25519.PublicKey {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.allKeysForContactLocked(username, currentKey)
}

func (c *Client) recordKeyAlias(username string, oldKey ed25519.PublicKey) {
	if len(oldKey) != ed25519.PublicKeySize {
		return
	}
	c.mu.Lock()
	existing := c.keyAliases[username]
	if !slices.ContainsFunc(existing, func(k ed25519.PublicKey) bool { return bytes.Equal(k, oldKey) }) {
		c.keyAliases[username] = append(existing, append(ed25519.PublicKey(nil), oldKey...))
	}
	snapshot := make(map[string][]string, len(c.keyAliases))
	for u, keys := range c.keyAliases {
		list := make([]string, len(keys))
		for i, k := range keys {
			list[i] = hex.EncodeToString(k)
		}
		snapshot[u] = list
	}
	c.mu.Unlock()

	_ = c.saveKeyAliases(snapshot)
}

func (c *Client) loadKeyAliases() error {
	path := filepath.Join(c.profileDir, keyAliasesFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	var raw map[string][]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for u, hexKeys := range raw {
		for _, hk := range hexKeys {
			b, err := hex.DecodeString(hk)
			if err == nil && len(b) == ed25519.PublicKeySize {
				c.keyAliases[u] = append(c.keyAliases[u], ed25519.PublicKey(b))
			}
		}
	}
	return nil
}

func (c *Client) saveKeyAliases(snapshot map[string][]string) error {
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(c.profileDir, ".key_aliases.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(c.profileDir, keyAliasesFileName)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
