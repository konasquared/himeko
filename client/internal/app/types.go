// Package app implements the Himeko v0.1 client engine, coordinating identity
// lifecycle, directory HTTP/WSS signaling, ICE rendezvous with glare
// resolution, P2P QUIC mTLS sessions, key rotation, and durable outbox delivery.
package app

import (
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"time"

	"himeko/client/internal/store"
)

var (
	ErrNotInitialized = errors.New("app: identity not initialized")
	ErrAlreadyStarted = errors.New("app: client already started")
	ErrClosed         = errors.New("app: client closed")
	ErrNotContact     = errors.New("app: user is not a pinned contact")
	ErrKeyMismatch    = errors.New("app: contact key mismatch requires manual approval")
)

// WSSStatus describes the directory WebSocket connection state.
type WSSStatus string

const (
	WSSDisconnected WSSStatus = "disconnected"
	WSSConnecting   WSSStatus = "connecting"
	WSSOnline       WSSStatus = "online"
)

// PeerConnStatus describes the presence and P2P connection state for a contact.
type PeerConnStatus string

const (
	ConnOffline       PeerConnStatus = "offline"
	ConnOnline        PeerConnStatus = "online"
	ConnConnecting    PeerConnStatus = "connecting"
	ConnConnected     PeerConnStatus = "connected"
	ConnNoViablePath  PeerConnStatus = "no_viable_path"
	ConnKeyMismatch   PeerConnStatus = "key_mismatch"
)

// Config configures a Himeko Client engine.
type Config struct {
	DataDir            string
	Profile            string
	ServerURL          string
	STUNServers        []string
	OmitHostCandidates bool
	InsecureTLS        bool
	DisablePortMapping bool

	ICETimeout      time.Duration
	OfferTimeout    time.Duration
	RetryBackoffMin time.Duration
	RetryBackoffMax time.Duration
	Clock           func() time.Time
}

// ResolveProfileDir returns the storage directory for (dataDir, profile).
func ResolveProfileDir(dataDir, profile string) string {
	if dataDir == "" {
		dataDir = ".himeko"
	}
	if profile == "" {
		return dataDir
	}
	return filepath.Join(dataDir, "profiles", profile)
}

// Event is a notification emitted by Client for UI consumers and tests.
type Event interface {
	isAppEvent()
}

// WSSStatusEvent reports changes in the directory WebSocket state.
type WSSStatusEvent struct {
	Status WSSStatus
	Err    error
}

func (WSSStatusEvent) isAppEvent() {}

// ContactsUpdatedEvent reports that the contact list changed.
type ContactsUpdatedEvent struct{}

func (ContactsUpdatedEvent) isAppEvent() {}

// PendingRequestsChangedEvent reports that pending contact requests changed.
type PendingRequestsChangedEvent struct{}

func (PendingRequestsChangedEvent) isAppEvent() {}

// ContactRequestReceivedEvent reports a newly arrived inbound contact request.
type ContactRequestReceivedEvent struct {
	Request store.PendingContactRequest
}

func (ContactRequestReceivedEvent) isAppEvent() {}

// PeerConnectionStatusEvent reports a peer's presence or P2P state transition.
type PeerConnectionStatusEvent struct {
	Username string
	Status   PeerConnStatus
	Err      error
}

func (PeerConnectionStatusEvent) isAppEvent() {}

// KeyMismatchEvent warns the user that the directory returned an unverified
// key change for a pinned contact (§1.3).
type KeyMismatchEvent struct {
	Username      string
	PinnedKey     ed25519.PublicKey
	UnverifiedKey ed25519.PublicKey
}

func (KeyMismatchEvent) isAppEvent() {}

// PeerKeyRotatedEvent reports a verified signed key rotation for a contact.
type PeerKeyRotatedEvent struct {
	Username string
	OldKey   ed25519.PublicKey
	NewKey   ed25519.PublicKey
}

func (PeerKeyRotatedEvent) isAppEvent() {}

// IdentityRotatedEvent reports that the local user's identity key rotated.
type IdentityRotatedEvent struct {
	PublicKey ed25519.PublicKey
}

func (IdentityRotatedEvent) isAppEvent() {}

// MessageReceivedEvent reports a newly committed incoming chat message.
type MessageReceivedEvent struct {
	Username string
	Message  store.Message
}

func (MessageReceivedEvent) isAppEvent() {}

// MessageUpdatedEvent reports a delivery/read status update for a message.
type MessageUpdatedEvent struct {
	Username  string
	MessageID string
	Status    store.MessageStatus
}

func (MessageUpdatedEvent) isAppEvent() {}

// TypingEvent reports a peer's typing indicator state.
type TypingEvent struct {
	Username string
	Active   bool
}

func (TypingEvent) isAppEvent() {}

// ErrorEvent reports a non-fatal background error.
type ErrorEvent struct {
	Message string
	Err     error
}

func (ErrorEvent) isAppEvent() {}

// ContactSnapshot captures a contact's persisted and live connection state for UI rendering.
type ContactSnapshot struct {
	Contact       store.Contact
	Status        PeerConnStatus
	Online        bool
	P2PConnected  bool
	UnreadCount   int
	PendingOutbox int
	Typing        bool
	LastError     string
}

// ClientSnapshot captures a point-in-time view of the client state for UI rendering.
type ClientSnapshot struct {
	HasIdentity     bool
	Username        string
	DirectoryOrigin string
	PublicKey       ed25519.PublicKey
	WSSStatus       WSSStatus
	UDPPort         int
	Contacts        []ContactSnapshot
	PendingRequests []store.PendingContactRequest
}
