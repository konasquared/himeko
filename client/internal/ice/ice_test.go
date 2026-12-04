package ice

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestCandidateJSONAndPriority(t *testing.T) {
	c := Candidate{
		Kind:       KindHost,
		IP:         "2001:db8::42",
		Port:       51234,
		Priority:   CandidatePriority(KindHost, true, 0),
		Foundation: "1",
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	for _, key := range []string{"kind", "ip", "port", "priority", "foundation"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing JSON key %q in %s", key, string(data))
		}
	}

	// IPv6 must have strictly higher priority than IPv4 for the same kind.
	p6 := CandidatePriority(KindHost, true, 0)
	p4 := CandidatePriority(KindHost, false, 0)
	if p6 <= p4 {
		t.Fatalf("expected IPv6 priority (%d) > IPv4 priority (%d)", p6, p4)
	}
	// Host > Mapped > Prflx > Srflx
	if CandidatePriority(KindHost, false, 0) <= CandidatePriority(KindMapped, true, 0) {
		t.Fatalf("expected host > mapped")
	}
	if CandidatePriority(KindMapped, false, 0) <= CandidatePriority(KindPrflx, true, 0) {
		t.Fatalf("expected mapped > prflx")
	}
	if CandidatePriority(KindPrflx, false, 0) <= CandidatePriority(KindSrflx, true, 0) {
		t.Fatalf("expected prflx > srflx")
	}
}

func TestSTUNCodecIPv4IPv6IntegrityFingerprint(t *testing.T) {
	txID, err := NewTransactionID()
	if err != nil {
		t.Fatalf("NewTransactionID: %v", err)
	}

	pwd := "secret-ice-password-24ch"
	reqBytes := BuildConnectivityCheckRequest(txID, "bob:alice", pwd, 123456, true, 0xdeadbeefcafebabe, true)
	req, err := DecodeSTUN(reqBytes)
	if err != nil {
		t.Fatalf("DecodeSTUN req: %v", err)
	}
	if req.Type != MsgBindingRequest || req.TransactionID != txID {
		t.Fatalf("unexpected header: type=0x%04x", req.Type)
	}
	if err := req.VerifyFingerprint(); err != nil {
		t.Fatalf("VerifyFingerprint req: %v", err)
	}
	if err := req.VerifyMessageIntegrity(pwd); err != nil {
		t.Fatalf("VerifyMessageIntegrity req: %v", err)
	}
	if err := req.VerifyMessageIntegrity("wrong-password-1234567890"); err == nil {
		t.Fatalf("expected integrity failure on wrong password")
	}
	if u, ok := req.GetUsername(); !ok || u != "bob:alice" {
		t.Fatalf("GetUsername = %q, %v", u, ok)
	}
	if p, ok := req.GetPriority(); !ok || p != 123456 {
		t.Fatalf("GetPriority = %d, %v", p, ok)
	}
	if !req.HasUseCandidate() {
		t.Fatalf("expected USE-CANDIDATE")
	}
	if tb, ok := req.GetIceControlling(); !ok || tb != 0xdeadbeefcafebabe {
		t.Fatalf("GetIceControlling = %x, %v", tb, ok)
	}

	// Corrupt a byte in USERNAME and verify both FINGERPRINT and MESSAGE-INTEGRITY fail.
	tampered := append([]byte(nil), reqBytes...)
	tampered[25] ^= 0x01
	tMsg, err := DecodeSTUN(tampered)
	if err != nil {
		t.Fatalf("DecodeSTUN tampered: %v", err)
	}
	if err := tMsg.VerifyFingerprint(); err == nil {
		t.Fatalf("expected fingerprint failure on tampered packet")
	}
	if err := tMsg.VerifyMessageIntegrity(pwd); err == nil {
		t.Fatalf("expected integrity failure on tampered packet")
	}

	// Controlled tiebreaker check.
	ctrlBytes := BuildConnectivityCheckRequest(txID, "alice:bob", pwd, 999, false, 42, false)
	ctrlMsg, err := DecodeSTUN(ctrlBytes)
	if err != nil {
		t.Fatalf("DecodeSTUN controlled: %v", err)
	}
	if tb, ok := ctrlMsg.GetIceControlled(); !ok || tb != 42 {
		t.Fatalf("GetIceControlled = %d, %v", tb, ok)
	}
	if ctrlMsg.HasUseCandidate() {
		t.Fatalf("did not expect USE-CANDIDATE")
	}

	// XOR-MAPPED-ADDRESS IPv4 & IPv6 round-trip.
	for _, mapped := range []*net.UDPAddr{
		{IP: net.ParseIP("203.0.113.10").To4(), Port: 54321},
		{IP: net.ParseIP("2001:db8::42"), Port: 61234},
	} {
		respBytes, err := BuildBindingResponse(txID, mapped, pwd)
		if err != nil {
			t.Fatalf("BuildBindingResponse(%v): %v", mapped, err)
		}
		resp, err := DecodeSTUN(respBytes)
		if err != nil {
			t.Fatalf("DecodeSTUN resp: %v", err)
		}
		if err := resp.VerifyFingerprint(); err != nil {
			t.Fatalf("VerifyFingerprint resp: %v", err)
		}
		if err := resp.VerifyMessageIntegrity(pwd); err != nil {
			t.Fatalf("VerifyMessageIntegrity resp: %v", err)
		}
		got, ok := resp.GetXorMappedAddress()
		if !ok || !got.IP.Equal(mapped.IP) || got.Port != mapped.Port {
			t.Fatalf("GetXorMappedAddress got=%v (ok=%v), want=%v", got, ok, mapped)
		}
	}
}

func TestDemuxConnRoutingAndDeadlines(t *testing.T) {
	rxUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP rx: %v", err)
	}
	demux := NewDemuxConn(rxUDP)
	defer demux.Close()

	txUDP, err := net.DialUDP("udp4", nil, rxUDP.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP tx: %v", err)
	}
	defer txUDP.Close()

	// Send unknown/garbage byte (0x15), QUIC packet (0x41), STUN packet (0x00), QUIC short header (0x40), STUN (0x01).
	garbage := []byte{0x15, 0x01, 0x02, 0x03}
	garbage2 := []byte{0x3F, 0xaa, 0xbb}
	quic1 := []byte{0x41, 0xde, 0xad, 0xbe, 0xef}
	quic2 := []byte{0xC0, 0x00, 0x00, 0x00, 0x01}
	stun1 := BuildBindingRequest([12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	stun2 := []byte{0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

	for _, pkt := range [][]byte{garbage, quic1, stun1, garbage2, stun2, quic2} {
		if _, err := txUDP.Write(pkt); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}

	// ReadFrom must receive ONLY quic1 and quic2.
	buf := make([]byte, 2048)
	if err := demux.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	n, _, err := demux.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], quic1) {
		t.Fatalf("ReadFrom #1 got=%x err=%v, want=%x", buf[:n], err, quic1)
	}
	n, _, err = demux.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], quic2) {
		t.Fatalf("ReadFrom #2 got=%x err=%v, want=%x", buf[:n], err, quic2)
	}

	// ReadFrom must time out cleanly (no garbage delivered).
	_ = demux.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	_, _, err = demux.ReadFrom(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}

	// ReadSTUN must receive ONLY stun1 and stun2.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	gotStun1, _, err := demux.ReadSTUN(ctx)
	if err != nil || !bytes.Equal(gotStun1, stun1) {
		t.Fatalf("ReadSTUN #1 got=%x err=%v", gotStun1, err)
	}
	gotStun2, _, err := demux.ReadSTUN(ctx)
	if err != nil || !bytes.Equal(gotStun2, stun2) {
		t.Fatalf("ReadSTUN #2 got=%x err=%v", gotStun2, err)
	}
}

func TestGatherCandidatesHostSrflxOmitAndMapped(t *testing.T) {
	// Mock STUN server on loopback.
	stunSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP stunSrv: %v", err)
	}
	defer stunSrv.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := stunSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg, err := DecodeSTUN(buf[:n])
			if err != nil || msg.Type != MsgBindingRequest {
				continue
			}
			resp, err := BuildBindingResponse(msg.TransactionID, &net.UDPAddr{
				IP:   net.ParseIP("198.51.100.77"),
				Port: 45678,
			}, "")
			if err == nil {
				_, _ = stunSrv.WriteToUDP(resp, from)
			}
		}
	}()

	// Mock NAT-PMP gateway on loopback.
	pmpSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP pmpSrv: %v", err)
	}
	defer pmpSrv.Close()

	var pmpRenewCount atomic.Int32
	var pmpReleased atomic.Bool
	go func() {
		buf := make([]byte, 256)
		for {
			n, from, err := pmpSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 2 && buf[0] == 0 && buf[1] == 0 {
				// External address response.
				var resp [12]byte
				resp[0] = 0
				resp[1] = 0x80
				copy(resp[8:12], net.ParseIP("203.0.113.55").To4())
				_, _ = pmpSrv.WriteToUDP(resp[:], from)
			} else if n >= 12 && buf[0] == 0 && buf[1] == 1 {
				extPort := binary.BigEndian.Uint16(buf[6:8])
				lease := binary.BigEndian.Uint32(buf[8:12])
				if lease == 0 {
					pmpReleased.Store(true)
				} else {
					pmpRenewCount.Add(1)
				}
				var resp [16]byte
				resp[0] = 0
				resp[1] = 0x81
				copy(resp[8:10], buf[4:6])
				binary.BigEndian.PutUint16(resp[10:12], extPort)
				binary.BigEndian.PutUint32(resp[12:16], lease)
				_, _ = pmpSrv.WriteToUDP(resp[:], from)
			}
		}
	}()

	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP sock: %v", err)
	}
	demux := NewDemuxConn(sock)
	defer demux.Close()

	// 1. Gather with host + srflx + mapped + unreachable STUN server (non-fatal).
	cands, closer, err := GatherCandidates(context.Background(), demux, GatherConfig{
		STUNServers:       []string{"127.0.0.1:1", stunSrv.LocalAddr().String()},
		STUNTimeout:       250 * time.Millisecond,
		EnablePortMapping: true,
		PortMap: PortMapConfig{
			GatewayAddr:  pmpSrv.LocalAddr().String(),
			LeaseSeconds: 300,
			RenewEvery:   25 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("GatherCandidates: %v", err)
	}

	var hasHost, hasSrflx, hasMapped bool
	for _, c := range cands {
		switch c.Kind {
		case KindHost:
			hasHost = true
		case KindSrflx:
			if c.IP == "198.51.100.77" && c.Port == 45678 {
				hasSrflx = true
			}
		case KindMapped:
			if c.IP == "203.0.113.55" {
				hasMapped = true
			}
		}
	}
	if !hasHost || !hasSrflx || !hasMapped {
		t.Fatalf("missing candidate kinds: host=%v srflx=%v mapped=%v cands=%+v", hasHost, hasSrflx, hasMapped, cands)
	}

	// Verify half-life renewal fires and Close() sends release (lifetime=0).
	deadline := time.Now().Add(500 * time.Millisecond)
	for pmpRenewCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if pmpRenewCount.Load() < 2 {
		t.Fatalf("expected NAT-PMP renewal, count=%d", pmpRenewCount.Load())
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("closer.Close: %v", err)
	}
	if !pmpReleased.Load() {
		t.Fatalf("expected NAT-PMP lease release on Close()")
	}

	// 2. OmitHostCandidates privacy flag must suppress all host candidates.
	privCands, privCloser, err := GatherCandidates(context.Background(), demux, GatherConfig{
		OmitHostCandidates: true,
		STUNServers:        []string{stunSrv.LocalAddr().String()},
		STUNTimeout:        250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("GatherCandidates OmitHost: %v", err)
	}
	_ = privCloser.Close()
	for _, c := range privCands {
		if c.Kind == KindHost {
			t.Fatalf("OmitHostCandidates=true must not include host candidate: %+v", privCands)
		}
	}
	if len(privCands) != 1 || privCands[0].Kind != KindSrflx {
		t.Fatalf("expected only srflx candidate, got %+v", privCands)
	}
}

func TestICEHandshakeLoopbackAndPrflxAndRateLimit(t *testing.T) {
	uA, pA, err := GenerateCredentials()
	if err != nil {
		t.Fatalf("GenerateCredentials A: %v", err)
	}
	uB, pB, err := GenerateCredentials()
	if err != nil {
		t.Fatalf("GenerateCredentials B: %v", err)
	}
	if len(pA) < 22 || len(pB) < 22 {
		t.Fatalf("expected ice_pwd >= 22 chars, got %d and %d", len(pA), len(pB))
	}

	sockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP A: %v", err)
	}
	demuxA := NewDemuxConn(sockA)
	defer demuxA.Close()

	sockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP B: %v", err)
	}
	demuxB := NewDemuxConn(sockB)
	defer demuxB.Close()

	candsA, clA, err := GatherCandidates(context.Background(), demuxA, GatherConfig{})
	if err != nil {
		t.Fatalf("Gather A: %v", err)
	}
	defer clA.Close()

	candsB, clB, err := GatherCandidates(context.Background(), demuxB, GatherConfig{})
	if err != nil {
		t.Fatalf("Gather B: %v", err)
	}
	defer clB.Close()

	// Omit Alice's candidates from Bob's initial RemoteCandidates to also exercise prflx discovery!
	sessA, err := NewSession(demuxA, SessionConfig{
		Role:             RoleControlling,
		LocalUfrag:       uA,
		LocalPwd:         pA,
		RemoteUfrag:      uB,
		RemotePwd:        pB,
		LocalCandidates:  candsA,
		RemoteCandidates: candsB,
		Timeout:          3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSession A: %v", err)
	}
	sessB, err := NewSession(demuxB, SessionConfig{
		Role:             RoleControlled,
		LocalUfrag:       uB,
		LocalPwd:         pB,
		RemoteUfrag:      uA,
		RemotePwd:        pA,
		LocalCandidates:  candsB,
		RemoteCandidates: nil, // Bob discovers Alice as prflx!
		Timeout:          3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSession B: %v", err)
	}

	type res struct {
		pair *NominatedPair
		err  error
	}
	chA := make(chan res, 1)
	chB := make(chan res, 1)
	go func() {
		p, err := sessA.Run(context.Background())
		chA <- res{p, err}
	}()
	go func() {
		p, err := sessB.Run(context.Background())
		chB <- res{p, err}
	}()

	rA := <-chA
	rB := <-chB
	if rA.err != nil {
		t.Fatalf("sessA.Run error: %v", rA.err)
	}
	if rB.err != nil {
		t.Fatalf("sessB.Run error: %v", rB.err)
	}
	if rA.pair.RemoteAddr.Port != sockB.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("A nominated wrong remote port: %v", rA.pair.RemoteAddr)
	}
	if rB.pair.Remote.Kind != KindPrflx || rB.pair.RemoteAddr.Port != sockA.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("expected B to discover prflx candidate from A, got %+v", rB.pair)
	}
}

func TestICENoViablePathTimeoutAndRateLimit(t *testing.T) {
	uA, pA, _ := GenerateCredentials()
	uB, pB, _ := GenerateCredentials()

	sockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP A: %v", err)
	}
	demuxA := NewDemuxConn(sockA)
	defer demuxA.Close()

	// Blackhole socket that counts incoming STUN packets without replying.
	blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP blackhole: %v", err)
	}
	defer blackhole.Close()

	var pktCount atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			_, _, err := blackhole.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pktCount.Add(1)
		}
	}()

	bhPort := blackhole.LocalAddr().(*net.UDPAddr).Port
	candsA, clA, _ := GatherCandidates(context.Background(), demuxA, GatherConfig{})
	defer clA.Close()

	sess, err := NewSession(demuxA, SessionConfig{
		Role:        RoleControlling,
		LocalUfrag:  uA,
		LocalPwd:    pA,
		RemoteUfrag: uB,
		RemotePwd:   pB,
		LocalCandidates: candsA,
		RemoteCandidates: []Candidate{
			{Kind: KindHost, IP: "127.0.0.1", Port: bhPort, Priority: CandidatePriority(KindHost, false, 0), Foundation: "bh1"},
			{Kind: KindSrflx, IP: "127.0.0.1", Port: bhPort + 1, Priority: CandidatePriority(KindSrflx, false, 0), Foundation: "bh2"},
		},
		Timeout:         1050 * time.Millisecond,
		CheckRatePerSec: 20,
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	_, err = sess.Run(context.Background())
	if !errors.Is(err, ErrNoViablePath) {
		t.Fatalf("expected ErrNoViablePath, got %v", err)
	}
	// Over ~1.05s at <= 20 checks/sec, total sent checks must be <= 21 (20 checks/sec).
	if got := pktCount.Load(); got == 0 || got > 21 {
		t.Fatalf("rate-limited check count out of bounds: %d", got)
	}
}

func TestPCPPortMappingFallbackAndRelease(t *testing.T) {
	pcpSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP pcpSrv: %v", err)
	}
	defer pcpSrv.Close()

	var released atomic.Bool
	go func() {
		buf := make([]byte, 256)
		for {
			n, from, err := pcpSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// Ignore NAT-PMP v0 requests so client falls back to PCP v2.
			if n == 60 && buf[0] == 0x02 && buf[1] == 0x01 {
				var resp [60]byte
				resp[0] = 0x02
				resp[1] = 0x81
				resp[3] = 0 // success
				lease := binary.BigEndian.Uint32(buf[4:8])
				if lease == 0 {
					released.Store(true)
				}
				binary.BigEndian.PutUint32(resp[4:8], lease)
				copy(resp[24:36], buf[24:36]) // nonce
				resp[36] = 17
				copy(resp[40:42], buf[40:42])
				copy(resp[42:44], buf[42:44])
				copy(resp[44:60], net.ParseIP("203.0.113.88").To16())
				_, _ = pcpSrv.WriteToUDP(resp[:], from)
			}
		}
	}()

	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP sock: %v", err)
	}
	demux := NewDemuxConn(sock)
	defer demux.Close()

	cands, closer, err := GatherCandidates(context.Background(), demux, GatherConfig{
		OmitHostCandidates: true,
		EnablePortMapping:  true,
		PortMap: PortMapConfig{
			GatewayAddr:  pcpSrv.LocalAddr().String(),
			LeaseSeconds: 300,
			Timeout:      100 * time.Millisecond,
			RenewEvery:   time.Hour,
		},
	})
	if err != nil {
		t.Fatalf("GatherCandidates PCP: %v", err)
	}
	if len(cands) != 1 || cands[0].Kind != KindMapped || cands[0].IP != "203.0.113.88" {
		t.Fatalf("expected mapped PCP candidate, got %+v", cands)
	}
	_ = closer.Close()
	if !released.Load() {
		t.Fatalf("expected PCP lease release on Close()")
	}
}
