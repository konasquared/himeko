package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	hcrypto "himeko/client/internal/crypto"
)

func TestIdentityPersistenceAndPermissions(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, ok := s.Identity(); ok {
		t.Fatalf("expected no identity initially")
	}

	pub, priv, err := hcrypto.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	err = s.SaveIdentity(Identity{
		Username:        "Alice",
		DirectoryOrigin: "HTTPS://DIR.EXAMPLE.COM/",
		PrivateKey:      priv,
		PublicKey:       pub,
	})
	if err != nil {
		t.Fatalf("SaveIdentity: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, identityFileName))
	if err != nil {
		t.Fatalf("Stat identity.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("identity.json permissions = %o, want 0600", perm)
	}

	// Reopen store from disk to verify persistence.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, ok := s2.Identity()
	if !ok {
		t.Fatalf("expected identity after reopen")
	}
	if got.Username != "alice" || got.DirectoryOrigin != "https://dir.example.com" {
		t.Fatalf("unexpected normalized fields: %+v", got)
	}
	if !bytes.Equal(got.PublicKey, pub) || !bytes.Equal(got.PrivateKey, priv) {
		t.Fatalf("keypair mismatch after reload")
	}

	// Rotate identity key.
	pub2, priv2, _ := hcrypto.GenerateKeypair()
	if err := s2.RotateIdentityKey(priv2); err != nil {
		t.Fatalf("RotateIdentityKey: %v", err)
	}
	got2, _ := s2.Identity()
	if !bytes.Equal(got2.PublicKey, pub2) {
		t.Fatalf("rotated public key mismatch")
	}
}

func TestContactsPinRotationAndKeyMismatch(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	origin := "https://dir.example.com"
	bobPub1, bobPriv1, _ := hcrypto.GenerateKeypair()
	bobPub2, bobPriv2, _ := hcrypto.GenerateKeypair()
	evilPub, _, _ := hcrypto.GenerateKeypair()

	if err := s.PinContact("Bob", origin, bobPub1); err != nil {
		t.Fatalf("PinContact: %v", err)
	}
	c, ok := s.GetContactByPubKey(bobPub1)
	if !ok || c.Username != "bob" {
		t.Fatalf("GetContactByPubKey failed: ok=%v contact=%+v", ok, c)
	}

	// Valid dual-signed rotation updates pin.
	ts := uint64(1733349284)
	sigOld, sigNew, err := hcrypto.SignKeyRotate(bobPriv1, bobPriv2, origin, "bob", ts)
	if err != nil {
		t.Fatalf("SignKeyRotate: %v", err)
	}
	if err := s.ApplyKeyRotation("bob", bobPub1, bobPub2, ts, sigOld, sigNew); err != nil {
		t.Fatalf("ApplyKeyRotation: %v", err)
	}
	// Replay with same or older timestamp must fail.
	if err := s.ApplyKeyRotation("bob", bobPub2, bobPub1, ts, sigNew, sigOld); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("expected ErrInvalidRotation on stale timestamp, got %v", err)
	}

	// Unauthenticated replacement triggers mismatch without overwriting pinned key.
	if err := s.PinContact("bob", origin, evilPub); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}
	c, _ = s.GetContact("bob")
	if !c.KeyMismatch || !bytes.Equal(c.PublicKey, bobPub2) || !bytes.Equal(c.UnverifiedKey, evilPub) {
		t.Fatalf("unexpected mismatch state: %+v", c)
	}
	if err := s.ApproveKeyMismatch("bob"); err != nil {
		t.Fatalf("ApproveKeyMismatch: %v", err)
	}
	c, _ = s.GetContact("bob")
	if c.KeyMismatch || !bytes.Equal(c.PublicKey, evilPub) || len(c.UnverifiedKey) != 0 {
		t.Fatalf("unexpected state after approval: %+v", c)
	}

	// Pending requests round-trip across reopen.
	if err := s.AddPendingRequest(PendingContactRequest{
		RequestID: "req-1",
		Direction: "inbound",
		Peer:      "Carol",
		Timestamp: 100,
	}); err != nil {
		t.Fatalf("AddPendingRequest: %v", err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	reqs := s2.ListPendingRequests()
	if len(reqs) != 1 || reqs[0].Peer != "carol" {
		t.Fatalf("unexpected pending requests after reopen: %+v", reqs)
	}
	if err := s2.RemovePendingRequest("req-1"); err != nil {
		t.Fatalf("RemovePendingRequest: %v", err)
	}
	if len(s2.ListPendingRequests()) != 0 {
		t.Fatalf("expected pending request removed")
	}
}

func TestOutboxPersistenceFIFOAndAck(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	peerPub, _, _ := hcrypto.GenerateKeypair()

	m1, err := s.EnqueueOutgoing(peerPub, "first")
	if err != nil {
		t.Fatalf("EnqueueOutgoing 1: %v", err)
	}
	m2, err := s.EnqueueOutgoing(peerPub, "second")
	if err != nil {
		t.Fatalf("EnqueueOutgoing 2: %v", err)
	}
	if m1.Seq != 1 || m2.Seq != 2 {
		t.Fatalf("expected seq 1, 2; got %d, %d", m1.Seq, m2.Seq)
	}

	// Reopen and verify FIFO outbox survives crash/restart.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	pending := s2.PendingOutbox(peerPub)
	if len(pending) != 2 || pending[0].ID != m1.ID || pending[1].ID != m2.ID {
		t.Fatalf("unexpected pending outbox: %+v", pending)
	}

	// Ack m1 as delivered, m2 as read.
	if err := s2.AckOutbox(peerPub, m1.ID, "delivered"); err != nil {
		t.Fatalf("AckOutbox delivered: %v", err)
	}
	if err := s2.AckOutbox(peerPub, m2.ID, "read"); err != nil {
		t.Fatalf("AckOutbox read: %v", err)
	}
	// Follow-up delivered should not downgrade m2 from read.
	if err := s2.AckOutbox(peerPub, m2.ID, "delivered"); err != nil {
		t.Fatalf("AckOutbox late delivered: %v", err)
	}
	if len(s2.PendingOutbox(peerPub)) != 0 {
		t.Fatalf("expected empty outbox after acks")
	}
	hist := s2.MessageHistory(peerPub)
	if len(hist) != 2 || hist[0].Status != StatusDelivered || hist[1].Status != StatusRead {
		t.Fatalf("unexpected history statuses: %+v", hist)
	}
	// Next outgoing message after reopen must keep monotonic seq=3.
	m3, err := s2.EnqueueOutgoing(peerPub, "third")
	if err != nil || m3.Seq != 3 {
		t.Fatalf("expected seq=3 after reopen, got %+v, err=%v", m3, err)
	}
}

func TestIncomingCommitDedupBoundedAndWatermark(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Unix(1700000000, 0)
	s.SetClock(func() time.Time { return now })
	s.SetDedupBounds(5, 24*time.Hour)

	peerPub, _, _ := hcrypto.GenerateKeypair()

	// Out-of-order arrival: seq 2 then seq 1 advances contiguous watermark to 2.
	dup, err := s.CommitIncomingMessage(peerPub, Message{ID: "id-2", Seq: 2, Body: "two"})
	if err != nil || dup {
		t.Fatalf("commit id-2: dup=%v err=%v", dup, err)
	}
	if w := s.ContiguousSeq(peerPub); w != 0 {
		t.Fatalf("expected watermark 0 before seq 1, got %d", w)
	}
	dup, err = s.CommitIncomingMessage(peerPub, Message{ID: "id-1", Seq: 1, Body: "one"})
	if err != nil || dup {
		t.Fatalf("commit id-1: dup=%v err=%v", dup, err)
	}
	if w := s.ContiguousSeq(peerPub); w != 2 {
		t.Fatalf("expected watermark 2, got %d", w)
	}

	// Duplicate must return duplicate=true and not grow history.
	dup, err = s.CommitIncomingMessage(peerPub, Message{ID: "id-2", Seq: 2, Body: "two"})
	if err != nil || !dup {
		t.Fatalf("expected duplicate=true for id-2, got dup=%v err=%v", dup, err)
	}
	if hist := s.MessageHistory(peerPub); len(hist) != 2 {
		t.Fatalf("expected 2 history items, got %d", len(hist))
	}

	// Insert 6 more messages -> bounded to 5 dedup IDs.
	for i := 3; i <= 8; i++ {
		dup, err = s.CommitIncomingMessage(peerPub, Message{
			ID:   fmt.Sprintf("id-%d", i),
			Seq:  uint64(i),
			Body: "x",
		})
		if err != nil || dup {
			t.Fatalf("commit id-%d: dup=%v err=%v", i, dup, err)
		}
	}
	if cnt := s.DedupCount(peerPub); cnt != 5 {
		t.Fatalf("expected bounded dedup count 5, got %d", cnt)
	}
	if w := s.ContiguousSeq(peerPub); w != 8 {
		t.Fatalf("expected watermark 8, got %d", w)
	}

	// Advance clock past maxAge (24h) and commit one new message; expired entries are pruned.
	now = now.Add(25 * time.Hour)
	dup, err = s.CommitIncomingMessage(peerPub, Message{ID: "id-9", Seq: 9, Body: "nine"})
	if err != nil || dup {
		t.Fatalf("commit id-9: dup=%v err=%v", dup, err)
	}
	if cnt := s.DedupCount(peerPub); cnt != 1 {
		t.Fatalf("expected dedup count 1 after age pruning, got %d", cnt)
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	peerPub, _, _ := hcrypto.GenerateKeypair()

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if _, err := s.EnqueueOutgoing(peerPub, fmt.Sprintf("g%d-%d", gid, i)); err != nil {
					t.Errorf("EnqueueOutgoing: %v", err)
				}
				_, _ = s.CommitIncomingMessage(peerPub, Message{
					ID:  fmt.Sprintf("in-%d-%d", gid, i),
					Seq: uint64(gid*10 + i + 1),
				})
			}
		}(g)
	}
	wg.Wait()
	if len(s.PendingOutbox(peerPub)) != 40 {
		t.Fatalf("expected 40 pending outbox items, got %d", len(s.PendingOutbox(peerPub)))
	}
}
