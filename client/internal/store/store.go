// Package store implements durable, crash-safe local profile storage for
// Himeko identities, pinned contacts, outbox queues, chat history, and bounded
// message deduplication (§1.3, §4).
package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	hcrypto "himeko/client/internal/crypto"
)

const (
	DefaultMaxDedupEntries = 10000
	DefaultMaxDedupAge     = 30 * 24 * time.Hour

	identityFileName = "identity.json"
	contactsFileName = "contacts.json"
	messagesFileName = "messages.json"
)

var (
	ErrNotFound         = errors.New("store: not found")
	ErrInvalidMessage   = errors.New("store: invalid message")
	ErrInvalidStatus    = errors.New("store: invalid ack status")
	ErrKeyMismatch      = errors.New("store: contact public key mismatch")
	ErrInvalidRotation  = errors.New("store: invalid key rotation")
)

// Identity holds the local user's long-term profile and Ed25519 keypair.
type Identity struct {
	Username        string             `json:"username"`
	DirectoryOrigin string             `json:"directory_origin"`
	PrivateKey      ed25519.PrivateKey `json:"private_key"`
	PublicKey       ed25519.PublicKey  `json:"public_key"`
}

// Contact holds a pinned contact and optional unverified key mismatch state (§1.3).
type Contact struct {
	Username        string            `json:"username"`
	DirectoryOrigin string            `json:"directory_origin"`
	PublicKey       ed25519.PublicKey `json:"public_key"`
	LastRotationTS  uint64            `json:"last_rotation_ts,omitempty"`
	KeyMismatch     bool              `json:"key_mismatch,omitempty"`
	UnverifiedKey   ed25519.PublicKey `json:"unverified_key,omitempty"`
}

// PendingContactRequest represents an inbound or outbound contact request.
type PendingContactRequest struct {
	RequestID string            `json:"request_id"`
	Direction string            `json:"direction"` // "inbound" or "outbound"
	Peer      string            `json:"peer"`
	PublicKey ed25519.PublicKey `json:"public_key,omitempty"`
	Timestamp uint64            `json:"timestamp"`
	Signature []byte            `json:"signature,omitempty"`
}

// MessageDirection indicates whether a message was sent or received.
type MessageDirection string

const (
	DirectionOutbound MessageDirection = "outbound"
	DirectionInbound  MessageDirection = "inbound"
)

// MessageStatus tracks outbox/delivery state for messages.
type MessageStatus string

const (
	StatusPending   MessageStatus = "pending"
	StatusDelivered MessageStatus = "delivered"
	StatusRead      MessageStatus = "read"
)

// Message is a persisted chat message (outbound or inbound).
type Message struct {
	ID        string           `json:"id"`
	PeerKey   []byte           `json:"peer_key"`
	Direction MessageDirection `json:"direction"`
	Seq       uint64           `json:"seq"`
	Timestamp int64            `json:"timestamp"`
	Body      string           `json:"body"`
	Status    MessageStatus    `json:"status"`
}

// DedupEntry records a seen incoming message ID for bounded retention (§4).
type DedupEntry struct {
	ID     string `json:"id"`
	Seq    uint64 `json:"seq"`
	SeenAt int64  `json:"seen_at"` // Unix seconds
}

type contactsState struct {
	Contacts        map[string]*Contact               `json:"contacts"`
	PendingRequests map[string]*PendingContactRequest `json:"pending_requests"`
}

type peerMessagesState struct {
	NextSeq       uint64       `json:"next_seq"`
	Outbox        []Message    `json:"outbox"`
	History       []Message    `json:"history"`
	Dedup         []DedupEntry `json:"dedup"`
	ContiguousSeq uint64       `json:"contiguous_seq"`
	AboveSeqs     []uint64     `json:"above_seqs,omitempty"`
}

type messagesState struct {
	Peers map[string]*peerMessagesState `json:"peers"`
}

// Store is a mutex-protected, crash-safe file-backed profile store.
type Store struct {
	mu              sync.Mutex
	dir             string
	maxDedupEntries int
	maxDedupAge     time.Duration
	now             func() time.Time

	identity *Identity
	contacts contactsState
	messages messagesState
}

// Open opens or initializes a profile store in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:             dir,
		maxDedupEntries: DefaultMaxDedupEntries,
		maxDedupAge:     DefaultMaxDedupAge,
		now:             time.Now,
		contacts: contactsState{
			Contacts:        make(map[string]*Contact),
			PendingRequests: make(map[string]*PendingContactRequest),
		},
		messages: messagesState{
			Peers: make(map[string]*peerMessagesState),
		},
	}

	var id Identity
	ok, err := readJSONFile(filepath.Join(dir, identityFileName), &id)
	if err != nil {
		return nil, err
	}
	if ok {
		s.identity = &id
	}

	if _, err := readJSONFile(filepath.Join(dir, contactsFileName), &s.contacts); err != nil {
		return nil, err
	}
	if s.contacts.Contacts == nil {
		s.contacts.Contacts = make(map[string]*Contact)
	}
	if s.contacts.PendingRequests == nil {
		s.contacts.PendingRequests = make(map[string]*PendingContactRequest)
	}

	if _, err := readJSONFile(filepath.Join(dir, messagesFileName), &s.messages); err != nil {
		return nil, err
	}
	if s.messages.Peers == nil {
		s.messages.Peers = make(map[string]*peerMessagesState)
	}

	return s, nil
}

// SetDedupBounds overrides the dedup retention limits (primarily for testing).
func (s *Store) SetDedupBounds(maxEntries int, maxAge time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxEntries > 0 {
		s.maxDedupEntries = maxEntries
	}
	if maxAge > 0 {
		s.maxDedupAge = maxAge
	}
}

// SetClock overrides the time source (primarily for testing).
func (s *Store) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now != nil {
		s.now = now
	}
}

func readJSONFile(path string, dst any) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return false, fmt.Errorf("store: decode %s: %w", filepath.Base(path), err)
	}
	return true, nil
}

func writeAtomicJSON(dir, name string, perm os.FileMode, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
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

	if err := tmp.Chmod(perm); err != nil {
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
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	cleanup = false

	// Best-effort parent directory fsync for rename durability.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// SaveIdentity validates and atomically persists the profile identity (mode 0600).
func (s *Store) SaveIdentity(id Identity) error {
	normUser, err := hcrypto.NormalizeUsername(id.Username)
	if err != nil {
		return err
	}
	normOrigin, err := hcrypto.NormalizeOrigin(id.DirectoryOrigin)
	if err != nil {
		return err
	}
	if len(id.PrivateKey) != ed25519.PrivateKeySize {
		return hcrypto.ErrInvalidPrivateKey
	}
	if len(id.PublicKey) != ed25519.PublicKeySize {
		return hcrypto.ErrInvalidPublicKey
	}
	derived := id.PrivateKey.Public().(ed25519.PublicKey)
	if !bytes.Equal(derived, id.PublicKey) {
		return hcrypto.ErrInvalidPublicKey
	}

	stored := Identity{
		Username:        normUser,
		DirectoryOrigin: normOrigin,
		PrivateKey:      append(ed25519.PrivateKey(nil), id.PrivateKey...),
		PublicKey:       append(ed25519.PublicKey(nil), id.PublicKey...),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeAtomicJSON(s.dir, identityFileName, 0o600, &stored); err != nil {
		return err
	}
	s.identity = &stored
	return nil
}

// Identity returns a copy of the stored identity, or false if none is saved.
func (s *Store) Identity() (Identity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.identity == nil {
		return Identity{}, false
	}
	return Identity{
		Username:        s.identity.Username,
		DirectoryOrigin: s.identity.DirectoryOrigin,
		PrivateKey:      append(ed25519.PrivateKey(nil), s.identity.PrivateKey...),
		PublicKey:       append(ed25519.PublicKey(nil), s.identity.PublicKey...),
	}, true
}

// RotateIdentityKey updates the stored keypair after a key rotation.
func (s *Store) RotateIdentityKey(newPriv ed25519.PrivateKey) error {
	if len(newPriv) != ed25519.PrivateKeySize {
		return hcrypto.ErrInvalidPrivateKey
	}
	newPub := newPriv.Public().(ed25519.PublicKey)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.identity == nil {
		return ErrNotFound
	}
	updated := Identity{
		Username:        s.identity.Username,
		DirectoryOrigin: s.identity.DirectoryOrigin,
		PrivateKey:      append(ed25519.PrivateKey(nil), newPriv...),
		PublicKey:       append(ed25519.PublicKey(nil), newPub...),
	}
	if err := writeAtomicJSON(s.dir, identityFileName, 0o600, &updated); err != nil {
		return err
	}
	s.identity = &updated
	return nil
}

func cloneContact(c *Contact) Contact {
	out := *c
	out.PublicKey = append(ed25519.PublicKey(nil), c.PublicKey...)
	if len(c.UnverifiedKey) > 0 {
		out.UnverifiedKey = append(ed25519.PublicKey(nil), c.UnverifiedKey...)
	}
	return out
}

func (s *Store) saveContactsLocked() error {
	return writeAtomicJSON(s.dir, contactsFileName, 0o600, &s.contacts)
}

// PinContact pins a contact's public key on first contact (TOFU). If the contact
// already exists with a different key, it flags key_mismatch and returns ErrKeyMismatch.
func (s *Store) PinContact(username, origin string, pubKey []byte) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	normOrigin, err := hcrypto.NormalizeOrigin(origin)
	if err != nil {
		return err
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return hcrypto.ErrInvalidPublicKey
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.contacts.Contacts[normUser]; ok {
		if bytes.Equal(existing.PublicKey, pubKey) {
			return nil
		}
		existing.KeyMismatch = true
		existing.UnverifiedKey = append(ed25519.PublicKey(nil), pubKey...)
		if err := s.saveContactsLocked(); err != nil {
			return err
		}
		return ErrKeyMismatch
	}

	s.contacts.Contacts[normUser] = &Contact{
		Username:        normUser,
		DirectoryOrigin: normOrigin,
		PublicKey:       append(ed25519.PublicKey(nil), pubKey...),
	}
	return s.saveContactsLocked()
}

// GetContact returns the pinned contact for username.
func (s *Store) GetContact(username string) (Contact, bool) {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return Contact{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts.Contacts[normUser]
	if !ok {
		return Contact{}, false
	}
	return cloneContact(c), true
}

// GetContactByPubKey looks up a contact by its currently pinned public key.
func (s *Store) GetContactByPubKey(pubKey []byte) (Contact, bool) {
	if len(pubKey) != ed25519.PublicKeySize {
		return Contact{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.contacts.Contacts {
		if bytes.Equal(c.PublicKey, pubKey) {
			return cloneContact(c), true
		}
	}
	return Contact{}, false
}

// ListContacts returns all contacts sorted by username.
func (s *Store) ListContacts() []Contact {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Contact, 0, len(s.contacts.Contacts))
	for _, c := range s.contacts.Contacts {
		out = append(out, cloneContact(c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// RemoveContact removes a pinned contact.
func (s *Store) RemoveContact(username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.contacts.Contacts[normUser]; !ok {
		return ErrNotFound
	}
	delete(s.contacts.Contacts, normUser)
	return s.saveContactsLocked()
}

// ApplyKeyRotation validates a dual-signed key rotation statement against the
// pinned contact key and updates the pin if timestamp is strictly newer (§1.3).
func (s *Store) ApplyKeyRotation(username string, oldKey, newKey []byte, timestamp uint64, sigOld, sigNew []byte) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	if len(oldKey) != ed25519.PublicKeySize || len(newKey) != ed25519.PublicKeySize {
		return hcrypto.ErrInvalidPublicKey
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts.Contacts[normUser]
	if !ok {
		return ErrNotFound
	}
	if !bytes.Equal(c.PublicKey, oldKey) || timestamp <= c.LastRotationTS {
		return ErrInvalidRotation
	}
	if !hcrypto.VerifyKeyRotate(c.PublicKey, newKey, c.DirectoryOrigin, c.Username, timestamp, sigOld, sigNew) {
		return ErrInvalidRotation
	}
	c.PublicKey = append(ed25519.PublicKey(nil), newKey...)
	c.LastRotationTS = timestamp
	c.KeyMismatch = false
	c.UnverifiedKey = nil
	return s.saveContactsLocked()
}

// FlagKeyMismatch records an unverified public key on a contact without
// overwriting the pinned key (§1.3).
func (s *Store) FlagKeyMismatch(username string, unverifiedKey []byte) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	if len(unverifiedKey) != ed25519.PublicKeySize {
		return hcrypto.ErrInvalidPublicKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts.Contacts[normUser]
	if !ok {
		return ErrNotFound
	}
	c.KeyMismatch = true
	c.UnverifiedKey = append(ed25519.PublicKey(nil), unverifiedKey...)
	return s.saveContactsLocked()
}

// ApproveKeyMismatch manually promotes the unverified key to the pinned key (§1.3).
func (s *Store) ApproveKeyMismatch(username string) error {
	normUser, err := hcrypto.NormalizeUsername(username)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts.Contacts[normUser]
	if !ok {
		return ErrNotFound
	}
	if !c.KeyMismatch || len(c.UnverifiedKey) != ed25519.PublicKeySize {
		return ErrNotFound
	}
	c.PublicKey = append(ed25519.PublicKey(nil), c.UnverifiedKey...)
	c.UnverifiedKey = nil
	c.KeyMismatch = false
	return s.saveContactsLocked()
}

// AddPendingRequest persists an inbound or outbound contact request.
func (s *Store) AddPendingRequest(req PendingContactRequest) error {
	normPeer, err := hcrypto.NormalizeUsername(req.Peer)
	if err != nil {
		return err
	}
	if req.RequestID == "" {
		return ErrInvalidMessage
	}
	cp := PendingContactRequest{
		RequestID: req.RequestID,
		Direction: req.Direction,
		Peer:      normPeer,
		Timestamp: req.Timestamp,
	}
	if len(req.PublicKey) > 0 {
		cp.PublicKey = append(ed25519.PublicKey(nil), req.PublicKey...)
	}
	if len(req.Signature) > 0 {
		cp.Signature = append([]byte(nil), req.Signature...)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.contacts.PendingRequests[cp.RequestID] = &cp
	return s.saveContactsLocked()
}

// GetPendingRequest returns a pending contact request by ID.
func (s *Store) GetPendingRequest(requestID string) (PendingContactRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.contacts.PendingRequests[requestID]
	if !ok {
		return PendingContactRequest{}, false
	}
	return *req, true
}

// ListPendingRequests returns all pending contact requests sorted by timestamp then ID.
func (s *Store) ListPendingRequests() []PendingContactRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PendingContactRequest, 0, len(s.contacts.PendingRequests))
	for _, r := range s.contacts.PendingRequests {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Timestamp != out[j].Timestamp {
			return out[i].Timestamp < out[j].Timestamp
		}
		return out[i].RequestID < out[j].RequestID
	})
	return out
}

// RemovePendingRequest deletes a pending contact request by ID.
func (s *Store) RemovePendingRequest(requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.contacts.PendingRequests[requestID]; !ok {
		return ErrNotFound
	}
	delete(s.contacts.PendingRequests, requestID)
	return s.saveContactsLocked()
}

func peerKeyID(peerPubKey []byte) (string, error) {
	if len(peerPubKey) != ed25519.PublicKeySize {
		return "", hcrypto.ErrInvalidPublicKey
	}
	return hex.EncodeToString(peerPubKey), nil
}

func (s *Store) getOrCreatePeerLocked(keyID string) *peerMessagesState {
	p, ok := s.messages.Peers[keyID]
	if !ok {
		p = &peerMessagesState{NextSeq: 1}
		s.messages.Peers[keyID] = p
	}
	if p.NextSeq == 0 {
		p.NextSeq = 1
	}
	return p
}

func (s *Store) saveMessagesLocked() error {
	return writeAtomicJSON(s.dir, messagesFileName, 0o600, &s.messages)
}

func cloneMessage(m Message) Message {
	out := m
	out.PeerKey = append([]byte(nil), m.PeerKey...)
	return out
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

// EnqueueOutgoing assigns a new UUID and monotonic per-peer seq (starting at 1)
// and durably persists the message to the outbox and history before sending (§4).
func (s *Store) EnqueueOutgoing(peerPubKey []byte, body string) (Message, error) {
	keyID, err := peerKeyID(peerPubKey)
	if err != nil {
		return Message{}, err
	}
	id, err := newUUIDv4()
	if err != nil {
		return Message{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.getOrCreatePeerLocked(keyID)
	msg := Message{
		ID:        id,
		PeerKey:   append([]byte(nil), peerPubKey...),
		Direction: DirectionOutbound,
		Seq:       p.NextSeq,
		Timestamp: s.now().UnixMilli(),
		Body:      body,
		Status:    StatusPending,
	}
	p.NextSeq++
	p.Outbox = append(p.Outbox, msg)
	p.History = append(p.History, msg)

	if err := s.saveMessagesLocked(); err != nil {
		// Roll back in-memory mutation if disk commit fails.
		p.NextSeq--
		p.Outbox = p.Outbox[:len(p.Outbox)-1]
		p.History = p.History[:len(p.History)-1]
		return Message{}, err
	}
	return cloneMessage(msg), nil
}

// PendingOutbox returns all unacknowledged outbound messages for peerPubKey
// in FIFO order by seq (§4).
func (s *Store) PendingOutbox(peerPubKey []byte) []Message {
	keyID, err := peerKeyID(peerPubKey)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.messages.Peers[keyID]
	if !ok {
		return nil
	}
	out := make([]Message, len(p.Outbox))
	for i, m := range p.Outbox {
		out[i] = cloneMessage(m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

// AckOutbox removes msgID from the peer's outbox on "delivered" or "read" and
// updates the corresponding history entry's status (§4).
func (s *Store) AckOutbox(peerPubKey []byte, msgID string, status string) error {
	keyID, err := peerKeyID(peerPubKey)
	if err != nil {
		return err
	}
	var newStatus MessageStatus
	switch MessageStatus(status) {
	case StatusDelivered:
		newStatus = StatusDelivered
	case StatusRead:
		newStatus = StatusRead
	default:
		return ErrInvalidStatus
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.messages.Peers[keyID]
	if !ok {
		return ErrNotFound
	}

	found := false
	filtered := p.Outbox[:0]
	for _, m := range p.Outbox {
		if m.ID == msgID {
			found = true
			continue
		}
		filtered = append(filtered, m)
	}
	p.Outbox = filtered

	for i := range p.History {
		if p.History[i].ID == msgID {
			found = true
			// Never downgrade "read" back to "delivered".
			if p.History[i].Status != StatusRead || newStatus == StatusRead {
				p.History[i].Status = newStatus
			}
		}
	}
	if !found {
		return ErrNotFound
	}
	return s.saveMessagesLocked()
}

// CommitIncomingMessage durably commits an inbound message and its (peerPubKey, id)
// deduplication entry before returning. If already seen, it returns duplicate=true
// without storing a second copy (§4).
func (s *Store) CommitIncomingMessage(peerPubKey []byte, msg Message) (duplicate bool, err error) {
	keyID, err := peerKeyID(peerPubKey)
	if err != nil {
		return false, err
	}
	if msg.ID == "" {
		return false, ErrInvalidMessage
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.getOrCreatePeerLocked(keyID)

	nowSec := s.now().Unix()
	cutoff := nowSec - int64(s.maxDedupAge.Seconds())

	// Prune expired dedup entries first so stale IDs don't linger beyond maxAge.
	pruned := p.Dedup[:0]
	for _, e := range p.Dedup {
		if e.SeenAt >= cutoff {
			pruned = append(pruned, e)
		}
	}
	p.Dedup = pruned

	for _, e := range p.Dedup {
		if e.ID == msg.ID {
			return true, nil
		}
	}

	stored := Message{
		ID:        msg.ID,
		PeerKey:   append([]byte(nil), peerPubKey...),
		Direction: DirectionInbound,
		Seq:       msg.Seq,
		Timestamp: msg.Timestamp,
		Body:      msg.Body,
		Status:    StatusDelivered,
	}
	p.History = append(p.History, stored)
	p.Dedup = append(p.Dedup, DedupEntry{
		ID:     msg.ID,
		Seq:    msg.Seq,
		SeenAt: nowSec,
	})
	if len(p.Dedup) > s.maxDedupEntries {
		drop := len(p.Dedup) - s.maxDedupEntries
		p.Dedup = append([]DedupEntry(nil), p.Dedup[drop:]...)
	}

	if msg.Seq > p.ContiguousSeq {
		advanceContiguousSeq(p, msg.Seq)
	}

	if err := s.saveMessagesLocked(); err != nil {
		return false, err
	}
	return false, nil
}

func advanceContiguousSeq(p *peerMessagesState, newSeq uint64) {
	above := make(map[uint64]struct{}, len(p.AboveSeqs)+1)
	for _, seq := range p.AboveSeqs {
		if seq > p.ContiguousSeq {
			above[seq] = struct{}{}
		}
	}
	above[newSeq] = struct{}{}
	for {
		if _, ok := above[p.ContiguousSeq+1]; !ok {
			break
		}
		p.ContiguousSeq++
		delete(above, p.ContiguousSeq)
	}
	p.AboveSeqs = p.AboveSeqs[:0]
	for seq := range above {
		p.AboveSeqs = append(p.AboveSeqs, seq)
	}
	sort.Slice(p.AboveSeqs, func(i, j int) bool { return p.AboveSeqs[i] < p.AboveSeqs[j] })
}

// MessageHistory returns all persisted messages for peerPubKey in stored order.
func (s *Store) MessageHistory(peerPubKey []byte) []Message {
	keyID, err := peerKeyID(peerPubKey)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.messages.Peers[keyID]
	if !ok {
		return nil
	}
	out := make([]Message, len(p.History))
	for i, m := range p.History {
		out[i] = cloneMessage(m)
	}
	return out
}

// ContiguousSeq returns the highest contiguous incoming seq watermark for peerPubKey.
func (s *Store) ContiguousSeq(peerPubKey []byte) uint64 {
	keyID, err := peerKeyID(peerPubKey)
	if err != nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.messages.Peers[keyID]
	if !ok {
		return 0
	}
	return p.ContiguousSeq
}

// DedupCount returns the number of deduplication IDs currently retained for peerPubKey.
func (s *Store) DedupCount(peerPubKey []byte) int {
	keyID, err := peerKeyID(peerPubKey)
	if err != nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.messages.Peers[keyID]
	if !ok {
		return 0
	}
	return len(p.Dedup)
}
