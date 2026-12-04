package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"sort"
	"time"

	"github.com/quic-go/quic-go"

	hcrypto "himeko/client/internal/crypto"
	"himeko/client/internal/directory"
	"himeko/client/internal/ice"
	"himeko/client/internal/p2p"
	"himeko/client/internal/store"
	"himeko/client/internal/wire"
)

type rendezvousPhase int

const (
	phaseIdle rendezvousPhase = iota
	phaseOutboundOffer
	phaseRunningICE
)

type peerState struct {
	username string
	online   bool
	typing   bool

	phase       rendezvousPhase
	sessionID   string
	localUfrag  string
	localPwd    string
	localCands  []ice.Candidate
	offerCancel context.CancelFunc
	iceCancel   context.CancelFunc

	noViablePath  bool
	lastError     string
	retryAttempts int
	retryTimer    *time.Timer

	session         *p2p.Session
	sentInSession   map[string]bool
	pendingReadAcks []string
	flushMu         syncMutex
}

type syncMutex struct {
	ch chan struct{}
}

func newSyncMutex() syncMutex {
	return syncMutex{ch: make(chan struct{}, 1)}
}

func (m *syncMutex) lock() {
	m.ch <- struct{}{}
}

func (m *syncMutex) unlock() {
	<-m.ch
}

func (c *Client) getOrCreatePeerLocked(username string) *peerState {
	ps, ok := c.peers[username]
	if !ok {
		ps = &peerState{
			username: username,
			flushMu:  newSyncMutex(),
		}
		c.peers[username] = ps
	}
	return ps
}

func (c *Client) wsEventLoop(wsClient *directory.WSClient) {
	defer c.wg.Done()

	for {
		select {
		case <-c.ctx.Done():
			return
		case ev, ok := <-wsClient.Events():
			if !ok {
				c.mu.Lock()
				if !c.closed {
					c.wsStatus = WSSDisconnected
				}
				c.mu.Unlock()
				c.emit(WSSStatusEvent{Status: WSSDisconnected})
				return
			}
			c.handleWSEvent(wsClient, ev)
		}
	}
}

func (c *Client) handleWSEvent(wsClient *directory.WSClient, ev directory.Event) {
	switch v := ev.(type) {
	case directory.AuthOKEvent:
		c.handleAuthOK(wsClient, v)
	case directory.PeerOnlineEvent:
		c.handlePeerOnline(v)
	case directory.PeerOfflineEvent:
		c.handlePeerOffline(v)
	case directory.PeerKeyRotatedEvent:
		c.handlePeerKeyRotated(v)
	case directory.ContactRequestEvent:
		c.handleContactRequest(wsClient, v)
	case directory.ContactAcceptEvent:
		c.handleContactAccept(wsClient, v)
	case directory.ConnectOfferEvent:
		c.handleConnectOffer(wsClient, v)
	case directory.ConnectAnswerEvent:
		c.handleConnectAnswer(wsClient, v)
	case directory.ConnectRejectEvent:
		c.handleConnectReject(wsClient, v)
	case directory.ServerErrorEvent:
		c.emit(ErrorEvent{Message: v.Code + ": " + v.Message})
	}
}

func (c *Client) handleAuthOK(wsClient *directory.WSClient, ev directory.AuthOKEvent) {
	onlineSet := make(map[string]struct{}, len(ev.OnlineContacts))
	for _, u := range ev.OnlineContacts {
		if norm, err := hcrypto.NormalizeUsername(u); err == nil {
			onlineSet[norm] = struct{}{}
		}
	}

	var toConnect []string
	var statusEvents []PeerConnectionStatusEvent

	c.mu.Lock()
	c.wsStatus = WSSOnline
	for _, contact := range c.store.ListContacts() {
		ps := c.getOrCreatePeerLocked(contact.Username)
		_, isOnline := onlineSet[contact.Username]
		wasOnline := ps.online
		ps.online = isOnline
		if isOnline {
			if !contact.KeyMismatch && ps.session == nil && ps.phase == phaseIdle && c.hasPendingOutboxLocked(contact.Username) {
				toConnect = append(toConnect, contact.Username)
			}
			if !wasOnline && ps.session == nil && !contact.KeyMismatch {
				statusEvents = append(statusEvents, PeerConnectionStatusEvent{
					Username: contact.Username,
					Status:   ConnOnline,
				})
			}
		} else if wasOnline {
			ps.typing = false
			if ps.session == nil && ps.phase == phaseIdle && !contact.KeyMismatch {
				statusEvents = append(statusEvents, PeerConnectionStatusEvent{
					Username: contact.Username,
					Status:   ConnOffline,
				})
			}
		}
	}
	c.mu.Unlock()

	c.emit(WSSStatusEvent{Status: WSSOnline})
	for _, sev := range statusEvents {
		c.emit(sev)
	}

	reqChanged := false
	for _, req := range ev.PendingContactRequests {
		if c.storeInboundContactRequest(wsClient, req) {
			reqChanged = true
		}
	}
	if reqChanged {
		c.emit(PendingRequestsChangedEvent{})
	}

	for _, u := range toConnect {
		_ = c.ConnectPeer(c.ctx, u)
	}
}

func (c *Client) handlePeerOnline(ev directory.PeerOnlineEvent) {
	normUser, err := hcrypto.NormalizeUsername(ev.Username)
	if err != nil {
		return
	}
	contact, ok := c.store.GetContact(normUser)
	if !ok {
		return
	}

	c.mu.Lock()
	ps := c.getOrCreatePeerLocked(normUser)
	ps.online = true
	ps.noViablePath = false
	ps.retryAttempts = 0
	hasSess := ps.session != nil
	phase := ps.phase
	c.mu.Unlock()

	if !contact.KeyMismatch && !hasSess && phase == phaseIdle {
		c.emit(PeerConnectionStatusEvent{Username: normUser, Status: ConnOnline})
		if c.hasPendingOutbox(normUser) {
			_ = c.ConnectPeer(c.ctx, normUser)
		}
	}
}

func (c *Client) handlePeerOffline(ev directory.PeerOfflineEvent) {
	if ev.SessionID != "" && ev.To != "" {
		normTo, err := hcrypto.NormalizeUsername(ev.To)
		if err != nil {
			return
		}
		c.mu.Lock()
		ps, ok := c.peers[normTo]
		if ok && ps.phase == phaseOutboundOffer && ps.sessionID == ev.SessionID {
			if ps.offerCancel != nil {
				ps.offerCancel()
				ps.offerCancel = nil
			}
			ps.phase = phaseIdle
			ps.sessionID = ""
			ps.online = false
			ps.noViablePath = false
			if ps.retryTimer != nil {
				ps.retryTimer.Stop()
				ps.retryTimer = nil
			}
		}
		c.mu.Unlock()
		c.emit(PeerConnectionStatusEvent{Username: normTo, Status: ConnOffline})
		return
	}

	if ev.Username == "" {
		return
	}
	normUser, err := hcrypto.NormalizeUsername(ev.Username)
	if err != nil {
		return
	}
	c.mu.Lock()
	ps, ok := c.peers[normUser]
	var emitOffline bool
	if ok {
		ps.online = false
		ps.typing = false
		if ps.retryTimer != nil {
			ps.retryTimer.Stop()
			ps.retryTimer = nil
		}
		emitOffline = ps.session == nil && ps.phase == phaseIdle
	}
	c.mu.Unlock()

	if emitOffline {
		c.emit(PeerConnectionStatusEvent{Username: normUser, Status: ConnOffline})
	}
}

func (c *Client) handlePeerKeyRotated(ev directory.PeerKeyRotatedEvent) {
	normUser, err := hcrypto.NormalizeUsername(ev.Username)
	if err != nil {
		return
	}
	dirClient, _, err := c.getServices()
	if err != nil {
		return
	}

	c.keyUpdateMu.Lock()
	defer c.keyUpdateMu.Unlock()

	contact, ok := c.store.GetContact(normUser)
	if !ok {
		return
	}
	if bytes.Equal(ev.NewPublicKey, contact.PublicKey) {
		return
	}

	if err := dirClient.VerifyPeerKeyRotated(contact.PublicKey, contact.LastRotationTS, ev); err == nil {
		if err := c.store.ApplyKeyRotation(normUser, ev.OldPublicKey, ev.NewPublicKey, ev.Timestamp, ev.SigOld, ev.SigNew); err == nil {
			c.recordKeyAlias(normUser, contact.PublicKey)
			c.closePeerSessionForRotation(normUser)
			c.emit(PeerKeyRotatedEvent{
				Username: normUser,
				OldKey:   append(ed25519.PublicKey(nil), contact.PublicKey...),
				NewKey:   append(ed25519.PublicKey(nil), ev.NewPublicKey...),
			})
			c.emit(ContactsUpdatedEvent{})
			return
		}
	}

	if len(ev.NewPublicKey) == ed25519.PublicKeySize && !bytes.Equal(ev.NewPublicKey, contact.PublicKey) {
		_ = c.store.FlagKeyMismatch(normUser, ev.NewPublicKey)
		c.closePeerSessionOnMismatch(normUser)
		c.emit(KeyMismatchEvent{
			Username:      normUser,
			PinnedKey:     append(ed25519.PublicKey(nil), contact.PublicKey...),
			UnverifiedKey: append(ed25519.PublicKey(nil), ev.NewPublicKey...),
		})
		c.emit(PeerConnectionStatusEvent{
			Username: normUser,
			Status:   ConnKeyMismatch,
			Err:      ErrKeyMismatch,
		})
		c.emit(ContactsUpdatedEvent{})
	}
}

func (c *Client) closePeerSessionForRotation(username string) {
	c.mu.Lock()
	ps, ok := c.peers[username]
	var oldSess *p2p.Session
	var online bool
	if ok {
		online = ps.online
		oldSess = ps.session
		ps.session = nil
	}
	c.mu.Unlock()
	if oldSess != nil {
		_ = oldSess.Close(wire.ErrNormalClose, "peer rotated key")
	}
	if online && c.hasPendingOutbox(username) {
		_ = c.ConnectPeer(c.ctx, username)
	}
}

func (c *Client) handleContactRequest(wsClient *directory.WSClient, ev directory.ContactRequestEvent) {
	if c.storeInboundContactRequest(wsClient, ev) {
		c.emit(PendingRequestsChangedEvent{})
	}
}

func (c *Client) storeInboundContactRequest(wsClient *directory.WSClient, ev directory.ContactRequestEvent) bool {
	normFrom, err := hcrypto.NormalizeUsername(ev.From)
	if err != nil {
		return false
	}
	if err := wsClient.VerifyContactRequest(ev); err != nil {
		return false
	}

	if contact, ok := c.store.GetContact(normFrom); ok {
		if !bytes.Equal(contact.PublicKey, ev.PublicKey) {
			_ = c.store.FlagKeyMismatch(normFrom, ev.PublicKey)
			c.closePeerSessionOnMismatch(normFrom)
			c.emit(KeyMismatchEvent{
				Username:      normFrom,
				PinnedKey:     contact.PublicKey,
				UnverifiedKey: ev.PublicKey,
			})
			c.emit(ContactsUpdatedEvent{})
		}
		return false
	}

	req := store.PendingContactRequest{
		RequestID: ev.RequestID,
		Direction: "inbound",
		Peer:      normFrom,
		PublicKey: ev.PublicKey,
		Timestamp: ev.Timestamp,
		Signature: ev.Signature,
	}
	if err := c.store.AddPendingRequest(req); err != nil {
		return false
	}
	c.emit(ContactRequestReceivedEvent{Request: req})
	return true
}

func (c *Client) handleContactAccept(wsClient *directory.WSClient, ev directory.ContactAcceptEvent) {
	normFrom, err := hcrypto.NormalizeUsername(ev.From)
	if err != nil {
		return
	}
	if err := wsClient.VerifyContactAccept(ev); err != nil {
		return
	}
	req, ok := c.store.GetPendingRequest(ev.RequestID)
	if !ok || req.Direction != "outbound" || req.Peer != normFrom {
		return
	}
	id, ok := c.store.Identity()
	if !ok {
		return
	}

	if len(req.PublicKey) == ed25519.PublicKeySize && !bytes.Equal(req.PublicKey, ev.PublicKey) {
		// Directory returned a different key on accept than what was looked up when sending request.
		_ = c.store.RemovePendingRequest(ev.RequestID)
		_ = c.store.PinContact(normFrom, id.DirectoryOrigin, req.PublicKey)
		_ = c.store.FlagKeyMismatch(normFrom, ev.PublicKey)
		c.emit(KeyMismatchEvent{
			Username:      normFrom,
			PinnedKey:     req.PublicKey,
			UnverifiedKey: ev.PublicKey,
		})
		c.emit(PendingRequestsChangedEvent{})
		c.emit(ContactsUpdatedEvent{})
		return
	}

	if err := c.store.PinContact(normFrom, id.DirectoryOrigin, ev.PublicKey); err != nil {
		if errors.Is(err, store.ErrKeyMismatch) {
			if existing, exists := c.store.GetContact(normFrom); exists {
				c.emit(KeyMismatchEvent{
					Username:      normFrom,
					PinnedKey:     existing.PublicKey,
					UnverifiedKey: ev.PublicKey,
				})
			}
			c.emit(ContactsUpdatedEvent{})
		}
		return
	}

	_ = c.store.RemovePendingRequest(ev.RequestID)
	c.emit(PendingRequestsChangedEvent{})
	c.emit(ContactsUpdatedEvent{})
}

// ConnectPeer initiates an ICE rendezvous + QUIC dial to an online pinned contact.
func (c *Client) ConnectPeer(ctx context.Context, username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	_, wsClient, err := c.getServices()
	if err != nil {
		return err
	}
	contact, ok := c.store.GetContact(normUser)
	if !ok {
		return ErrNotContact
	}
	if contact.KeyMismatch {
		return ErrKeyMismatch
	}

	sessionID, err := newUUIDv4()
	if err != nil {
		return err
	}
	ufrag, pwd, err := ice.GenerateCredentials()
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.closed || !c.started {
		c.mu.Unlock()
		return ErrClosed
	}
	ps := c.getOrCreatePeerLocked(normUser)
	if ps.session != nil || ps.phase != phaseIdle || !ps.online {
		c.mu.Unlock()
		return nil
	}
	if ps.retryTimer != nil {
		ps.retryTimer.Stop()
		ps.retryTimer = nil
	}
	offerCtx, offerCancel := context.WithTimeout(c.ctx, c.cfg.OfferTimeout)
	ps.phase = phaseOutboundOffer
	ps.sessionID = sessionID
	ps.localUfrag = ufrag
	ps.localPwd = pwd
	ps.localCands = nil
	ps.offerCancel = offerCancel
	ps.noViablePath = false
	ps.lastError = ""
	c.mu.Unlock()

	c.emit(PeerConnectionStatusEvent{Username: normUser, Status: ConnConnecting})

	c.wg.Add(1)
	go c.runOutboundOffer(offerCtx, wsClient, normUser, sessionID, ufrag, pwd)
	return nil
}

func (c *Client) runOutboundOffer(
	offerCtx context.Context,
	wsClient *directory.WSClient,
	peerUser string,
	sessionID string,
	ufrag string,
	pwd string,
) {
	defer c.wg.Done()

	gatherCtx, gatherCancel := context.WithTimeout(offerCtx, 3*time.Second)
	cands, err := c.gatherCandidates(gatherCtx)
	gatherCancel()
	if err != nil || offerCtx.Err() != nil {
		c.failOutboundOffer(peerUser, sessionID, err)
		return
	}

	c.mu.Lock()
	ps, ok := c.peers[peerUser]
	if !ok || ps.phase != phaseOutboundOffer || ps.sessionID != sessionID || offerCtx.Err() != nil {
		c.mu.Unlock()
		return
	}
	ps.localCands = cands
	c.mu.Unlock()

	if err := wsClient.SendConnectOffer(offerCtx, sessionID, peerUser, uint64(c.now().Unix()), ufrag, pwd, toCryptoCandidates(cands)); err != nil {
		c.failOutboundOffer(peerUser, sessionID, err)
		return
	}

	<-offerCtx.Done()
	if errors.Is(offerCtx.Err(), context.DeadlineExceeded) {
		c.failOutboundOffer(peerUser, sessionID, ice.ErrNoViablePath)
	}
}

func (c *Client) failOutboundOffer(peerUser, sessionID string, err error) {
	c.mu.Lock()
	ps, ok := c.peers[peerUser]
	if !ok || ps.phase != phaseOutboundOffer || ps.sessionID != sessionID {
		c.mu.Unlock()
		return
	}
	if ps.offerCancel != nil {
		ps.offerCancel()
		ps.offerCancel = nil
	}
	ps.phase = phaseIdle
	ps.sessionID = ""
	ps.localUfrag = ""
	ps.localPwd = ""
	ps.localCands = nil
	online := ps.online
	closed := c.closed
	if errors.Is(err, ice.ErrNoViablePath) {
		ps.noViablePath = true
		ps.lastError = err.Error()
	} else if err != nil {
		ps.lastError = err.Error()
	}
	c.mu.Unlock()

	if closed {
		return
	}
	if errors.Is(err, ice.ErrNoViablePath) {
		c.emit(PeerConnectionStatusEvent{Username: peerUser, Status: ConnNoViablePath, Err: ice.ErrNoViablePath})
		if online && c.hasPendingOutbox(peerUser) {
			c.scheduleRetry(peerUser)
		}
	} else if online {
		c.emit(PeerConnectionStatusEvent{Username: peerUser, Status: ConnOnline, Err: err})
		if c.hasPendingOutbox(peerUser) {
			c.scheduleRetry(peerUser)
		}
	} else {
		c.emit(PeerConnectionStatusEvent{Username: peerUser, Status: ConnOffline})
	}
}

func (c *Client) handleConnectOffer(wsClient *directory.WSClient, ev directory.ConnectOfferEvent) {
	normFrom, err := hcrypto.NormalizeUsername(ev.From)
	if err != nil {
		return
	}
	contact, ok := c.store.GetContact(normFrom)
	if !ok || contact.KeyMismatch {
		return
	}
	if err := wsClient.VerifyConnectOffer(contact.PublicKey, ev); err != nil {
		return
	}
	myID, ok := c.store.Identity()
	if !ok {
		return
	}

	ufrag, pwd, err := ice.GenerateCredentials()
	if err != nil {
		return
	}

	c.mu.Lock()
	if c.closed || !c.started {
		c.mu.Unlock()
		return
	}
	ps := c.getOrCreatePeerLocked(normFrom)
	ps.online = true

	// §2.6 Simultaneous Offer Glare Resolution:
	// Greater raw 32-byte Ed25519 public key owns the winning session_id.
	if ps.phase == phaseOutboundOffer {
		cmp := hcrypto.ComparePublicKeys(myID.PublicKey, contact.PublicKey)
		if cmp >= 0 {
			// We own the winning offer; ignore the losing incoming offer.
			c.mu.Unlock()
			return
		}
		// We lost glare: immediately cancel our losing outbound offer.
		if ps.offerCancel != nil {
			ps.offerCancel()
			ps.offerCancel = nil
		}
		ps.localUfrag = ""
		ps.localPwd = ""
		ps.localCands = nil
	} else if ps.phase == phaseRunningICE {
		if ps.sessionID == ev.SessionID {
			c.mu.Unlock()
			return
		}
		if ps.iceCancel != nil {
			ps.iceCancel()
			ps.iceCancel = nil
		}
	}

	if ps.retryTimer != nil {
		ps.retryTimer.Stop()
		ps.retryTimer = nil
	}
	iceCtx, iceCancel := context.WithCancel(c.ctx)
	ps.phase = phaseRunningICE
	ps.sessionID = ev.SessionID
	ps.localUfrag = ufrag
	ps.localPwd = pwd
	ps.localCands = nil
	ps.iceCancel = iceCancel
	ps.noViablePath = false
	ps.lastError = ""
	c.mu.Unlock()

	c.emit(PeerConnectionStatusEvent{Username: normFrom, Status: ConnConnecting})

	remoteCands := fromCryptoCandidates(ev.Candidates)
	c.wg.Add(1)
	go c.runControlledICE(iceCtx, wsClient, normFrom, ev.SessionID, ufrag, pwd, ev.ICEUfrag, ev.ICEPwd, remoteCands)
}

func (c *Client) handleConnectAnswer(wsClient *directory.WSClient, ev directory.ConnectAnswerEvent) {
	normFrom, err := hcrypto.NormalizeUsername(ev.From)
	if err != nil {
		return
	}
	contact, ok := c.store.GetContact(normFrom)
	if !ok || contact.KeyMismatch {
		return
	}
	if err := wsClient.VerifyConnectAnswer(contact.PublicKey, ev); err != nil {
		return
	}

	c.mu.Lock()
	ps, ok := c.peers[normFrom]
	if !ok || ps.phase != phaseOutboundOffer || ps.sessionID != ev.SessionID || c.closed {
		c.mu.Unlock()
		return
	}
	if ps.offerCancel != nil {
		ps.offerCancel()
		ps.offerCancel = nil
	}
	iceCtx, iceCancel := context.WithCancel(c.ctx)
	ps.phase = phaseRunningICE
	ps.iceCancel = iceCancel
	localUfrag := ps.localUfrag
	localPwd := ps.localPwd
	localCands := append([]ice.Candidate(nil), ps.localCands...)
	c.mu.Unlock()

	remoteCands := fromCryptoCandidates(ev.Candidates)
	c.wg.Add(1)
	go c.runControllingICE(iceCtx, normFrom, contact.PublicKey, ev.SessionID, localUfrag, localPwd, localCands, ev.ICEUfrag, ev.ICEPwd, remoteCands)
}

func (c *Client) handleConnectReject(wsClient *directory.WSClient, ev directory.ConnectRejectEvent) {
	normFrom, err := hcrypto.NormalizeUsername(ev.From)
	if err != nil {
		return
	}
	contact, ok := c.store.GetContact(normFrom)
	if !ok || contact.KeyMismatch {
		return
	}
	if err := wsClient.VerifyConnectReject(contact.PublicKey, ev); err != nil {
		return
	}

	c.mu.Lock()
	ps, ok := c.peers[normFrom]
	if !ok || ps.phase != phaseOutboundOffer || ps.sessionID != ev.SessionID {
		c.mu.Unlock()
		return
	}
	if ps.offerCancel != nil {
		ps.offerCancel()
		ps.offerCancel = nil
	}
	ps.phase = phaseIdle
	ps.sessionID = ""
	ps.lastError = "rejected: " + ev.Reason
	online := ps.online
	c.mu.Unlock()

	status := ConnOffline
	if online {
		status = ConnOnline
	}
	c.emit(PeerConnectionStatusEvent{Username: normFrom, Status: status})
}

func (c *Client) runControllingICE(
	iceCtx context.Context,
	peerUser string,
	peerPubKey ed25519.PublicKey,
	sessionID string,
	localUfrag, localPwd string,
	localCands []ice.Candidate,
	remoteUfrag, remotePwd string,
	remoteCands []ice.Candidate,
) {
	defer c.wg.Done()

	c.mu.RLock()
	demux := c.demux
	c.mu.RUnlock()
	if demux == nil {
		return
	}

	iceSess, err := ice.NewSession(demux, ice.SessionConfig{
		Role:             ice.RoleControlling,
		LocalUfrag:       localUfrag,
		LocalPwd:         localPwd,
		RemoteUfrag:      remoteUfrag,
		RemotePwd:        remotePwd,
		LocalCandidates:  localCands,
		RemoteCandidates: remoteCands,
		Timeout:          c.cfg.ICETimeout,
	})
	if err != nil {
		c.failICESession(peerUser, sessionID, err)
		return
	}

	nomPair, err := iceSess.Run(iceCtx)
	if err != nil {
		if iceCtx.Err() != nil {
			return
		}
		c.failICESession(peerUser, sessionID, err)
		return
	}

	c.mu.RLock()
	ep := c.endpoint
	c.mu.RUnlock()
	if ep == nil || iceCtx.Err() != nil {
		return
	}

	dialCtx, cancel := context.WithTimeout(iceCtx, 8*time.Second)
	defer cancel()
	sess, err := ep.Dial(dialCtx, nomPair.RemoteAddr, peerPubKey)
	if err != nil {
		if iceCtx.Err() != nil {
			return
		}
		c.failICESession(peerUser, sessionID, ice.ErrNoViablePath)
		return
	}

	c.attachSession(peerUser, sess, sessionID)
}

func (c *Client) runControlledICE(
	iceCtx context.Context,
	wsClient *directory.WSClient,
	peerUser string,
	sessionID string,
	localUfrag, localPwd string,
	remoteUfrag, remotePwd string,
	remoteCands []ice.Candidate,
) {
	defer c.wg.Done()

	gatherCtx, gatherCancel := context.WithTimeout(iceCtx, 3*time.Second)
	localCands, err := c.gatherCandidates(gatherCtx)
	gatherCancel()
	if err != nil || iceCtx.Err() != nil {
		if iceCtx.Err() == nil {
			c.failICESession(peerUser, sessionID, err)
		}
		return
	}

	if err := wsClient.SendConnectAnswer(iceCtx, sessionID, peerUser, uint64(c.now().Unix()), localUfrag, localPwd, toCryptoCandidates(localCands)); err != nil {
		if iceCtx.Err() == nil {
			c.failICESession(peerUser, sessionID, err)
		}
		return
	}

	c.mu.RLock()
	demux := c.demux
	c.mu.RUnlock()
	if demux == nil {
		return
	}

	iceSess, err := ice.NewSession(demux, ice.SessionConfig{
		Role:             ice.RoleControlled,
		LocalUfrag:       localUfrag,
		LocalPwd:         localPwd,
		RemoteUfrag:      remoteUfrag,
		RemotePwd:        remotePwd,
		LocalCandidates:  localCands,
		RemoteCandidates: remoteCands,
		Timeout:          c.cfg.ICETimeout,
	})
	if err != nil {
		c.failICESession(peerUser, sessionID, err)
		return
	}

	_, err = iceSess.Run(iceCtx)
	if err != nil {
		if iceCtx.Err() != nil {
			return
		}
		c.failICESession(peerUser, sessionID, err)
		return
	}

	// Wait for Controlling peer's QUIC Dial to be accepted by acceptLoop,
	// which cancels iceCtx upon attachSession.
	waitTimer := time.NewTimer(8 * time.Second)
	defer waitTimer.Stop()
	select {
	case <-iceCtx.Done():
		return
	case <-waitTimer.C:
		c.failICESession(peerUser, sessionID, ice.ErrNoViablePath)
	}
}

func (c *Client) failICESession(peerUser, sessionID string, err error) {
	c.mu.Lock()
	ps, ok := c.peers[peerUser]
	if !ok || ps.phase != phaseRunningICE || ps.sessionID != sessionID {
		c.mu.Unlock()
		return
	}
	if ps.iceCancel != nil {
		ps.iceCancel()
		ps.iceCancel = nil
	}
	ps.phase = phaseIdle
	ps.sessionID = ""
	online := ps.online
	closed := c.closed

	isNoViable := errors.Is(err, ice.ErrNoViablePath)
	if isNoViable {
		ps.noViablePath = true
		ps.lastError = err.Error()
	} else if err != nil {
		ps.lastError = err.Error()
	}
	c.mu.Unlock()

	if closed {
		return
	}
	if isNoViable {
		c.emit(PeerConnectionStatusEvent{
			Username: peerUser,
			Status:   ConnNoViablePath,
			Err:      ice.ErrNoViablePath,
		})
	} else {
		status := ConnOffline
		if online {
			status = ConnOnline
		}
		c.emit(PeerConnectionStatusEvent{
			Username: peerUser,
			Status:   status,
			Err:      err,
		})
	}
	if online && c.hasPendingOutbox(peerUser) {
		c.scheduleRetry(peerUser)
	}
}

func (c *Client) scheduleRetry(peerUser string) {
	c.mu.Lock()
	if c.closed || !c.started {
		c.mu.Unlock()
		return
	}
	ps := c.getOrCreatePeerLocked(peerUser)
	if !ps.online || ps.session != nil || ps.phase != phaseIdle {
		c.mu.Unlock()
		return
	}
	if ps.retryTimer != nil {
		ps.retryTimer.Stop()
	}
	delay := c.cfg.RetryBackoffMin << ps.retryAttempts
	if delay > c.cfg.RetryBackoffMax || delay <= 0 {
		delay = c.cfg.RetryBackoffMax
	}
	if ps.retryAttempts < 10 {
		ps.retryAttempts++
	}
	ps.retryTimer = time.AfterFunc(delay, func() {
		if c.ctx != nil && c.ctx.Err() == nil && c.hasPendingOutbox(peerUser) {
			_ = c.ConnectPeer(c.ctx, peerUser)
		}
	})
	c.mu.Unlock()
}

func (c *Client) gatherCandidates(ctx context.Context) ([]ice.Candidate, error) {
	c.mu.RLock()
	demux := c.demux
	c.mu.RUnlock()
	if demux == nil {
		return nil, ErrClosed
	}

	cands, closer, err := ice.GatherCandidates(ctx, demux, ice.GatherConfig{
		OmitHostCandidates: c.cfg.OmitHostCandidates,
		STUNServers:        c.cfg.STUNServers,
		EnablePortMapping:  !c.cfg.DisablePortMapping,
	})
	if err != nil {
		if closer != nil {
			_ = closer.Close()
		}
		return nil, err
	}

	if closer != nil {
		c.mu.Lock()
		var oldCloser io.Closer
		if c.closed {
			oldCloser = closer
		} else {
			oldCloser = c.portMapCloser
			c.portMapCloser = closer
		}
		c.mu.Unlock()
		if oldCloser != nil {
			_ = oldCloser.Close()
		}
	}
	return cands, nil
}

func (c *Client) acceptLoop(ep *p2p.Endpoint) {
	defer c.wg.Done()
	for {
		sess, err := ep.Accept(c.ctx)
		if err != nil {
			return
		}
		contact, ok := c.store.GetContactByPubKey(sess.PeerPubKey())
		if !ok || contact.KeyMismatch {
			_ = sess.Close(wire.ErrProtocolError, "unauthorized peer")
			continue
		}
		c.attachSession(contact.Username, sess, "")
	}
}

func (c *Client) attachSession(username string, sess *p2p.Session, expectedSessionID string) {
	contact, ok := c.store.GetContact(username)
	if !ok || contact.KeyMismatch || !bytes.Equal(contact.PublicKey, sess.PeerPubKey()) {
		_ = sess.Close(wire.ErrProtocolError, "peer key mismatch or unpinned")
		return
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = sess.Close(wire.ErrNormalClose, "client closing")
		return
	}
	ps := c.getOrCreatePeerLocked(username)
	if expectedSessionID != "" && ps.sessionID != "" && ps.sessionID != expectedSessionID {
		c.mu.Unlock()
		_ = sess.Close(wire.ErrSessionSuperseded, "superseded before attach")
		return
	}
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
	oldSess := ps.session
	ps.phase = phaseIdle
	ps.sessionID = ""
	ps.noViablePath = false
	ps.lastError = ""
	ps.retryAttempts = 0
	ps.session = sess
	ps.sentInSession = make(map[string]bool)
	c.mu.Unlock()

	if oldSess != nil && oldSess != sess {
		_ = oldSess.Close(wire.ErrSessionSuperseded, "session superseded")
	}

	c.emit(PeerConnectionStatusEvent{
		Username: username,
		Status:   ConnConnected,
	})

	c.wg.Add(1)
	go c.readSessionLoop(username, sess)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.flushOutbox(username)
	}()
}

func (c *Client) readSessionLoop(username string, sess *p2p.Session) {
	defer c.wg.Done()
	peerPub := sess.PeerPubKey()

	for ev := range sess.Incoming() {
		switch ev.Kind {
		case p2p.EventChatMsg:
			if ev.Msg != nil {
				c.handleIncomingChatMsg(username, peerPub, sess, *ev.Msg)
			}
		case p2p.EventChatAck:
			if ev.Ack != nil {
				c.handleIncomingChatAck(username, peerPub, *ev.Ack)
			}
		case p2p.EventTyping:
			if ev.Typing != nil {
				c.mu.Lock()
				if ps, ok := c.peers[username]; ok && ps.session == sess {
					ps.typing = ev.Typing.Active
				}
				c.mu.Unlock()
				c.emit(TypingEvent{Username: username, Active: ev.Typing.Active})
			}
		case p2p.EventClosed:
			c.handleSessionClosed(username, sess, ev.CloseCode)
			return
		}
	}
	c.handleSessionClosed(username, sess, wire.ErrNormalClose)
}

func (c *Client) handleIncomingChatMsg(username string, peerPub ed25519.PublicKey, sess *p2p.Session, m wire.ChatMsg) {
	// Check across rotated alias keys to prevent duplicate storage after key rotation.
	if c.seenInPriorKeys(username, peerPub, m.ID) {
		_ = sess.SendAck(wire.ChatAck{ID: m.ID, Status: "delivered"})
		return
	}

	msg := store.Message{
		ID:        m.ID,
		PeerKey:   peerPub,
		Direction: store.DirectionInbound,
		Seq:       m.Seq,
		Timestamp: m.Timestamp,
		Body:      m.Body,
	}
	dup, err := c.store.CommitIncomingMessage(peerPub, msg)
	if err != nil {
		return
	}

	// §4: Even on duplicate == true, receiver MUST send CHAT_ACK(delivered) after durable commit.
	_ = sess.SendAck(wire.ChatAck{ID: m.ID, Status: "delivered"})
	if !dup {
		msg.Status = store.StatusDelivered
		c.emit(MessageReceivedEvent{
			Username: username,
			Message:  msg,
		})
	}
}

func (c *Client) seenInPriorKeys(username string, currentKey ed25519.PublicKey, msgID string) bool {
	c.mu.RLock()
	aliases := c.keyAliases[username]
	c.mu.RUnlock()
	for _, k := range aliases {
		if bytes.Equal(k, currentKey) {
			continue
		}
		for _, m := range c.store.MessageHistory(k) {
			if m.Direction == store.DirectionInbound && m.ID == msgID {
				return true
			}
		}
	}
	return false
}

func (c *Client) handleIncomingChatAck(username string, peerPub ed25519.PublicKey, ack wire.ChatAck) {
	err := c.store.AckOutbox(peerPub, ack.ID, ack.Status)
	if errors.Is(err, store.ErrNotFound) {
		c.mu.RLock()
		aliases := append([]ed25519.PublicKey(nil), c.keyAliases[username]...)
		c.mu.RUnlock()
		for _, k := range aliases {
			if e := c.store.AckOutbox(k, ack.ID, ack.Status); e == nil {
				err = nil
				break
			}
		}
	}
	if err == nil {
		c.emit(MessageUpdatedEvent{
			Username:  username,
			MessageID: ack.ID,
			Status:    store.MessageStatus(ack.Status),
		})
	}
}

func (c *Client) handleSessionClosed(username string, sess *p2p.Session, closeCode quic.ApplicationErrorCode) {
	c.mu.Lock()
	ps, ok := c.peers[username]
	if !ok || ps.session != sess {
		c.mu.Unlock()
		return
	}
	ps.session = nil
	ps.sentInSession = nil
	ps.typing = false
	online := ps.online
	closed := c.closed
	c.mu.Unlock()

	if closed {
		return
	}

	status := ConnOffline
	if online {
		status = ConnOnline
	}
	c.emit(PeerConnectionStatusEvent{Username: username, Status: status})

	if closeCode == wire.ErrSessionSuperseded {
		return
	}
	if online && c.hasPendingOutbox(username) {
		c.scheduleRetry(username)
	}
}

func (c *Client) flushOutbox(username string) {
	c.mu.RLock()
	ps, ok := c.peers[username]
	c.mu.RUnlock()
	if !ok {
		return
	}

	ps.flushMu.lock()
	defer ps.flushMu.unlock()

	c.mu.RLock()
	sess := ps.session
	sentMap := ps.sentInSession
	c.mu.RUnlock()
	if sess == nil {
		return
	}

	c.mu.Lock()
	readAcks := append([]string(nil), ps.pendingReadAcks...)
	ps.pendingReadAcks = nil
	c.mu.Unlock()

	for _, id := range readAcks {
		if err := sess.SendAck(wire.ChatAck{ID: id, Status: string(store.StatusRead)}); err != nil {
			c.queuePendingReadAck(username, id)
			_ = sess.Close(wire.ErrNormalClose, "send read ack failed")
			return
		}
	}

	contact, ok := c.store.GetContact(username)
	if !ok || contact.KeyMismatch {
		return
	}

	var pending []store.Message
	for _, k := range c.allKeysForContact(username, contact.PublicKey) {
		pending = append(pending, c.store.PendingOutbox(k)...)
	}
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].Timestamp != pending[j].Timestamp {
			return pending[i].Timestamp < pending[j].Timestamp
		}
		return pending[i].Seq < pending[j].Seq
	})

	for _, m := range pending {
		if sentMap != nil && sentMap[m.ID] {
			continue
		}
		if err := sess.SendMessage(wire.ChatMsg{
			ID:        m.ID,
			Seq:       m.Seq,
			Timestamp: m.Timestamp,
			Body:      m.Body,
		}); err != nil {
			_ = sess.Close(wire.ErrNormalClose, "send failed")
			return
		}
		if sentMap != nil {
			sentMap[m.ID] = true
		}
	}
}

func toCryptoCandidates(in []ice.Candidate) []hcrypto.Candidate {
	out := make([]hcrypto.Candidate, len(in))
	for i, c := range in {
		out[i] = hcrypto.Candidate{
			Kind:       c.Kind,
			IP:         c.IP,
			Port:       uint16(c.Port),
			Priority:   c.Priority,
			Foundation: c.Foundation,
		}
	}
	return out
}

func fromCryptoCandidates(in []hcrypto.Candidate) []ice.Candidate {
	out := make([]ice.Candidate, len(in))
	for i, c := range in {
		out[i] = ice.Candidate{
			Kind:       c.Kind,
			IP:         c.IP,
			Port:       int(c.Port),
			Priority:   c.Priority,
			Foundation: c.Foundation,
		}
	}
	return out
}
