package ice

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// ErrNoViablePath is returned when ICE finishes or times out without finding
// a working nominated candidate pair (§2.6).
var ErrNoViablePath = errors.New("ice: no viable path")

// Role specifies the ICE agent role (§2.6).
type Role int

const (
	// RoleControlling is the offerer / QUIC client role.
	RoleControlling Role = iota + 1
	// RoleControlled is the answerer / QUIC server role.
	RoleControlled
)

const (
	defaultICETimeout    = 10 * time.Second
	maxCheckRatePerSec   = 20
	retransmitInterval   = 200 * time.Millisecond
	responderLingerDelay = 300 * time.Millisecond
)

const credAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// GenerateCredentials generates random ICE credentials (ufrag >= 8 chars, pwd >= 24 chars).
func GenerateCredentials() (ufrag, pwd string, err error) {
	ufrag, err = randToken(8)
	if err != nil {
		return "", "", err
	}
	pwd, err = randToken(24)
	if err != nil {
		return "", "", err
	}
	return ufrag, pwd, nil
}

func randToken(n int) (string, error) {
	b := make([]byte, n)
	max := big.NewInt(int64(len(credAlphabet)))
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = credAlphabet[idx.Int64()]
	}
	return string(b), nil
}

// PairState represents the connectivity check state of a candidate pair.
type PairState int

const (
	PairWaiting PairState = iota
	PairInProgress
	PairSucceeded
	PairFailed
)

// CandidatePair represents a local/remote candidate pair with RFC 8445 ordering.
type CandidatePair struct {
	Local      Candidate
	Remote     Candidate
	Priority   uint64
	State      PairState
	Nominated  bool
	localAddr  *net.UDPAddr
	remoteAddr *net.UDPAddr

	lastSent        time.Time
	attempts        int
	nominatedByPeer bool
	nominationSent  bool
	triggered       bool
}

// NominatedPair is the result of a successful ICE session.
type NominatedPair struct {
	Local      Candidate
	Remote     Candidate
	LocalAddr  *net.UDPAddr
	RemoteAddr *net.UDPAddr
}

// SessionConfig configures an ICE connectivity check session.
type SessionConfig struct {
	Role             Role
	LocalUfrag       string
	LocalPwd         string
	RemoteUfrag      string
	RemotePwd        string
	LocalCandidates  []Candidate
	RemoteCandidates []Candidate
	Timeout          time.Duration
	CheckRatePerSec  int
	Tiebreaker       uint64
}

type pendingTxInfo struct {
	pairIdx      int
	isNomination bool
}

// Session runs ICE connectivity checks, peer-reflexive discovery, and nomination
// over a shared DemuxConn.
type Session struct {
	conn *DemuxConn
	cfg  SessionConfig

	mu    sync.RWMutex
	pairs []*CandidatePair
}

// NewSession creates an ICE Session configured with local/remote credentials and candidates.
func NewSession(conn *DemuxConn, cfg SessionConfig) (*Session, error) {
	if conn == nil {
		return nil, errors.New("ice: nil DemuxConn")
	}
	if cfg.Role != RoleControlling && cfg.Role != RoleControlled {
		return nil, errors.New("ice: invalid ICE role")
	}
	if cfg.LocalUfrag == "" || len(cfg.LocalPwd) < 22 || cfg.RemoteUfrag == "" || len(cfg.RemotePwd) < 22 {
		return nil, errors.New("ice: invalid ICE credentials (ice_pwd must be >= 22 chars)")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultICETimeout
	}
	if cfg.CheckRatePerSec <= 0 || cfg.CheckRatePerSec > maxCheckRatePerSec {
		cfg.CheckRatePerSec = maxCheckRatePerSec
	}
	if cfg.Tiebreaker == 0 {
		var tb [8]byte
		if _, err := rand.Read(tb[:]); err != nil {
			return nil, err
		}
		cfg.Tiebreaker = binary.BigEndian.Uint64(tb[:])
	}

	s := &Session{
		conn: conn,
		cfg:  cfg,
	}
	s.pairs = s.formPairs()
	return s, nil
}

// Pairs returns a snapshot of the session's candidate pairs.
func (s *Session) Pairs() []CandidatePair {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CandidatePair, len(s.pairs))
	for i, p := range s.pairs {
		out[i] = *p
	}
	return out
}

func (s *Session) formPairs() []*CandidatePair {
	locals := s.cfg.LocalCandidates
	if len(locals) == 0 {
		// Even if host candidates were omitted, keep an internal socket-base fallback
		// so outbound connectivity checks can still be paired with remote candidates.
		if ua, ok := s.conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
			if addr, ok := netip.AddrFromSlice(ua.IP); ok {
				addr = addr.Unmap()
				if addr.IsUnspecified() {
					locals = []Candidate{
						{Kind: KindHost, IP: "::", Port: ua.Port, Priority: CandidatePriority(KindHost, true, 0)},
						{Kind: KindHost, IP: "0.0.0.0", Port: ua.Port, Priority: CandidatePriority(KindHost, false, 0)},
					}
				} else {
					locals = []Candidate{
						{Kind: KindHost, IP: addr.String(), Port: ua.Port, Priority: CandidatePriority(KindHost, addr.Is6(), 0)},
					}
				}
			}
		}
	}

	type pairKey struct {
		lip   string
		lport int
		rip   string
		rport int
	}
	seen := make(map[pairKey]struct{})
	var pairs []*CandidatePair

	for _, lc := range locals {
		laddr, err := parseCandidateAddr(lc.IP, lc.Port)
		if err != nil {
			continue
		}
		lip, _ := netip.AddrFromSlice(laddr.IP)
		lip = lip.Unmap()

		for _, rc := range s.cfg.RemoteCandidates {
			raddr, err := parseCandidateAddr(rc.IP, rc.Port)
			if err != nil {
				continue
			}
			rip, _ := netip.AddrFromSlice(raddr.IP)
			rip = rip.Unmap()

			if lip.Is6() != rip.Is6() {
				continue
			}
			k := pairKey{lip: lip.String(), lport: laddr.Port, rip: rip.String(), rport: raddr.Port}
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}

			var gPrio, dPrio uint32
			if s.cfg.Role == RoleControlling {
				gPrio, dPrio = lc.Priority, rc.Priority
			} else {
				gPrio, dPrio = rc.Priority, lc.Priority
			}
			pairs = append(pairs, &CandidatePair{
				Local:      lc,
				Remote:     rc,
				Priority:   PairPriority(gPrio, dPrio),
				State:      PairWaiting,
				localAddr:  laddr,
				remoteAddr: raddr,
			})
		}
	}

	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].Priority > pairs[j].Priority
	})
	return pairs
}

func parseCandidateAddr(ipStr string, port int) (*net.UDPAddr, error) {
	if port <= 0 || port > 65535 {
		return nil, errors.New("ice: invalid port")
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return nil, err
	}
	addr = addr.Unmap()
	return &net.UDPAddr{IP: net.IP(addr.AsSlice()), Port: port}, nil
}

// Run executes ICE connectivity checks and nomination until a working pair is
// nominated, the session timeout expires (returning ErrNoViablePath), or ctx is canceled.
func (s *Session) Run(ctx context.Context) (*NominatedPair, error) {
	stunIn := make(chan STUNPacket, 256)
	unregister := s.conn.AddSTUNListener(func(data []byte, from *net.UDPAddr) {
		select {
		case stunIn <- STUNPacket{Data: data, Addr: from}:
		default:
		}
	})
	lingerResponder := false
	defer func() {
		if !lingerResponder {
			unregister()
			return
		}
		go s.lingerSTUNResponder(stunIn, unregister)
	}()

	timeoutTimer := time.NewTimer(s.cfg.Timeout)
	defer timeoutTimer.Stop()

	checkInterval := time.Second/time.Duration(s.cfg.CheckRatePerSec) + time.Millisecond
	checkTicker := time.NewTicker(checkInterval)
	defer checkTicker.Stop()

	pendingTx := make(map[[12]byte]pendingTxInfo)

	// Send initial check immediately rather than waiting one full pacing interval.
	s.sendNextCheck(pendingTx)

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeoutTimer.C:
			return nil, ErrNoViablePath
		case pkt := <-stunIn:
			if nominated := s.handleIncomingSTUN(pkt, pendingTx); nominated != nil {
				lingerResponder = true
				return nominated, nil
			}
		case <-checkTicker.C:
			s.sendNextCheck(pendingTx)
		}
	}
}

func (s *Session) lingerSTUNResponder(stunIn <-chan STUNPacket, unregister func()) {
	defer unregister()
	timer := time.NewTimer(responderLingerDelay)
	defer timer.Stop()
	for {
		select {
		case <-s.conn.closedCh:
			return
		case <-timer.C:
			return
		case pkt := <-stunIn:
			msg, err := DecodeSTUN(pkt.Data)
			if err != nil || msg.Type != MsgBindingRequest {
				continue
			}
			if err := msg.VerifyFingerprint(); err != nil {
				continue
			}
			expectedUser := s.cfg.LocalUfrag + ":" + s.cfg.RemoteUfrag
			if u, ok := msg.GetUsername(); !ok || u != expectedUser {
				continue
			}
			if err := msg.VerifyMessageIntegrity(s.cfg.LocalPwd); err != nil {
				continue
			}
			if resp, err := BuildBindingResponse(msg.TransactionID, pkt.Addr, s.cfg.LocalPwd); err == nil {
				_, _ = s.conn.WriteSTUN(resp, pkt.Addr)
			}
		}
	}
}

func (s *Session) sendNextCheck(pendingTx map[[12]byte]pendingTxInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()

	// Priority 1: Controlling agent nominates highest-priority succeeded pair.
	if s.cfg.Role == RoleControlling {
		for idx, p := range s.pairs {
			if p.State == PairSucceeded && !p.Nominated && (!p.nominationSent || now.Sub(p.lastSent) >= retransmitInterval) {
				s.sendPairCheckLocked(idx, p, true, now, pendingTx)
				return
			}
		}
	}

	// Priority 2: Triggered checks (including prflx or peer-nominated pairs).
	for idx, p := range s.pairs {
		if p.triggered && p.State != PairFailed && (p.lastSent.IsZero() || now.Sub(p.lastSent) >= retransmitInterval) {
			p.triggered = false
			s.sendPairCheckLocked(idx, p, false, now, pendingTx)
			return
		}
	}

	// Priority 3: Unchecked waiting pairs in descending pair priority order.
	for idx, p := range s.pairs {
		if p.State == PairWaiting {
			s.sendPairCheckLocked(idx, p, false, now, pendingTx)
			return
		}
	}

	// Priority 4: Retransmit in-progress pairs after retransmitInterval.
	for idx, p := range s.pairs {
		if p.State == PairInProgress && now.Sub(p.lastSent) >= retransmitInterval {
			s.sendPairCheckLocked(idx, p, false, now, pendingTx)
			return
		}
	}
}

func (s *Session) sendPairCheckLocked(idx int, p *CandidatePair, nominate bool, now time.Time, pendingTx map[[12]byte]pendingTxInfo) {
	txID, err := NewTransactionID()
	if err != nil {
		return
	}
	username := s.cfg.RemoteUfrag + ":" + s.cfg.LocalUfrag
	isIPv6 := p.remoteAddr.IP.To4() == nil
	prflxPrio := CandidatePriority(KindPrflx, isIPv6, 0)
	pkt := BuildConnectivityCheckRequest(
		txID,
		username,
		s.cfg.RemotePwd,
		prflxPrio,
		s.cfg.Role == RoleControlling,
		s.cfg.Tiebreaker,
		nominate,
	)
	if _, err := s.conn.WriteSTUN(pkt, p.remoteAddr); err != nil {
		return
	}
	if p.State == PairWaiting {
		p.State = PairInProgress
	}
	if nominate {
		p.nominationSent = true
	}
	p.lastSent = now
	p.attempts++
	pendingTx[txID] = pendingTxInfo{pairIdx: idx, isNomination: nominate}
}

func (s *Session) handleIncomingSTUN(pkt STUNPacket, pendingTx map[[12]byte]pendingTxInfo) *NominatedPair {
	msg, err := DecodeSTUN(pkt.Data)
	if err != nil {
		return nil
	}
	if err := msg.VerifyFingerprint(); err != nil {
		return nil
	}

	switch msg.Type {
	case MsgBindingRequest:
		return s.handleBindingRequest(msg, pkt.Addr)
	case MsgBindingResponse:
		return s.handleBindingResponse(msg, pendingTx)
	default:
		return nil
	}
}

func (s *Session) handleBindingRequest(msg *STUNMessage, from *net.UDPAddr) *NominatedPair {
	expectedUser := s.cfg.LocalUfrag + ":" + s.cfg.RemoteUfrag
	if u, ok := msg.GetUsername(); !ok || u != expectedUser {
		return nil
	}
	if err := msg.VerifyMessageIntegrity(s.cfg.LocalPwd); err != nil {
		return nil
	}

	// Send authenticated Binding Response back to the observed source address.
	if resp, err := BuildBindingResponse(msg.TransactionID, from, s.cfg.LocalPwd); err == nil {
		_, _ = s.conn.WriteSTUN(resp, from)
	}

	fromAddr, ok := netip.AddrFromSlice(from.IP)
	if !ok {
		return nil
	}
	fromAddr = fromAddr.Unmap()
	fromNorm := &net.UDPAddr{IP: net.IP(fromAddr.AsSlice()), Port: from.Port}

	s.mu.Lock()
	defer s.mu.Unlock()

	pair := s.findOrAddPrflxPairLocked(fromAddr, fromNorm, msg)
	if pair == nil {
		return nil
	}

	if s.cfg.Role == RoleControlled && msg.HasUseCandidate() {
		pair.nominatedByPeer = true
		if pair.State == PairSucceeded {
			pair.Nominated = true
			return &NominatedPair{
				Local:      pair.Local,
				Remote:     pair.Remote,
				LocalAddr:  pair.localAddr,
				RemoteAddr: pair.remoteAddr,
			}
		}
		pair.triggered = true
	} else if pair.State == PairWaiting {
		pair.triggered = true
	}

	return nil
}

func (s *Session) findOrAddPrflxPairLocked(fromIP netip.Addr, fromAddr *net.UDPAddr, msg *STUNMessage) *CandidatePair {
	for _, p := range s.pairs {
		rip, ok := netip.AddrFromSlice(p.remoteAddr.IP)
		if !ok {
			continue
		}
		rip = rip.Unmap()
		if rip == fromIP && p.remoteAddr.Port == fromAddr.Port {
			return p
		}
	}

	// Peer-reflexive (prflx) candidate discovery!
	prio, hasPrio := msg.GetPriority()
	if !hasPrio {
		prio = CandidatePriority(KindPrflx, fromIP.Is6(), 0)
	}
	prflxRemote := Candidate{
		Kind:       KindPrflx,
		IP:         fromIP.String(),
		Port:       fromAddr.Port,
		Priority:   prio,
		Foundation: makeFoundation(KindPrflx, fromIP.String(), fromIP.Is6()),
	}

	localCand, localAddr := s.pickLocalForFamilyLocked(fromIP.Is6())
	if localAddr == nil {
		return nil
	}

	var gPrio, dPrio uint32
	if s.cfg.Role == RoleControlling {
		gPrio, dPrio = localCand.Priority, prflxRemote.Priority
	} else {
		gPrio, dPrio = prflxRemote.Priority, localCand.Priority
	}

	pair := &CandidatePair{
		Local:      localCand,
		Remote:     prflxRemote,
		Priority:   PairPriority(gPrio, dPrio),
		State:      PairWaiting,
		localAddr:  localAddr,
		remoteAddr: fromAddr,
		triggered:  true,
	}
	s.pairs = append(s.pairs, pair)
	return pair
}

func (s *Session) pickLocalForFamilyLocked(wantV6 bool) (Candidate, *net.UDPAddr) {
	for _, lc := range s.cfg.LocalCandidates {
		addr, err := parseCandidateAddr(lc.IP, lc.Port)
		if err != nil {
			continue
		}
		if (addr.IP.To4() == nil) == wantV6 {
			return lc, addr
		}
	}
	if ua, ok := s.conn.LocalAddr().(*net.UDPAddr); ok {
		ipStr := "0.0.0.0"
		if wantV6 {
			ipStr = "::"
		}
		if ua.IP != nil {
			if a, ok := netip.AddrFromSlice(ua.IP); ok {
				a = a.Unmap()
				if !a.IsUnspecified() && a.Is6() == wantV6 {
					ipStr = a.String()
				}
			}
		}
		cand := Candidate{
			Kind:       KindHost,
			IP:         ipStr,
			Port:       ua.Port,
			Priority:   CandidatePriority(KindHost, wantV6, 0),
			Foundation: makeFoundation(KindHost, ipStr, wantV6),
		}
		addr, _ := parseCandidateAddr(ipStr, ua.Port)
		return cand, addr
	}
	return Candidate{}, nil
}

func (s *Session) handleBindingResponse(msg *STUNMessage, pendingTx map[[12]byte]pendingTxInfo) *NominatedPair {
	info, ok := pendingTx[msg.TransactionID]
	if !ok {
		return nil
	}
	if err := msg.VerifyMessageIntegrity(s.cfg.RemotePwd); err != nil {
		return nil
	}
	delete(pendingTx, msg.TransactionID)

	s.mu.Lock()
	defer s.mu.Unlock()

	if info.pairIdx < 0 || info.pairIdx >= len(s.pairs) {
		return nil
	}
	pair := s.pairs[info.pairIdx]
	pair.State = PairSucceeded

	if s.cfg.Role == RoleControlling && info.isNomination {
		pair.Nominated = true
		return &NominatedPair{
			Local:      pair.Local,
			Remote:     pair.Remote,
			LocalAddr:  pair.localAddr,
			RemoteAddr: pair.remoteAddr,
		}
	}
	if s.cfg.Role == RoleControlled && pair.nominatedByPeer {
		pair.Nominated = true
		return &NominatedPair{
			Local:      pair.Local,
			Remote:     pair.Remote,
			LocalAddr:  pair.localAddr,
			RemoteAddr: pair.remoteAddr,
		}
	}
	return nil
}
