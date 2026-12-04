package ice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"time"
)

// Candidate kind constants (§2.6).
const (
	KindHost   = "host"
	KindSrflx  = "srflx"
	KindPrflx  = "prflx"
	KindMapped = "mapped"
)

// Candidate represents an ICE transport address candidate (§2.6).
type Candidate struct {
	Kind       string `json:"kind"`
	IP         string `json:"ip"`
	Port       int    `json:"port"`
	Priority   uint32 `json:"priority"`
	Foundation string `json:"foundation"`
}

// GatherConfig configures ICE candidate gathering.
type GatherConfig struct {
	OmitHostCandidates bool          // Privacy setting: omit "host" candidates.
	STUNServers        []string      // Optional STUN server "host:port" addresses for "srflx".
	STUNTimeout        time.Duration // Per-STUN-server timeout (default 1.5s).
	EnablePortMapping  bool          // Attempt best-effort NAT-PMP / PCP "mapped" candidate.
	PortMap            PortMapConfig // Optional NAT-PMP / PCP configuration.
}

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

// TypePreference returns the RFC 8445 type preference for a candidate kind.
func TypePreference(kind string) uint8 {
	switch kind {
	case KindHost:
		return 126
	case KindMapped:
		return 115
	case KindPrflx:
		return 110
	case KindSrflx:
		return 100
	default:
		return 0
	}
}

// ComputePriority computes RFC 8445 §5.1.2.1 candidate priority:
// priority = (2^24)*(type_pref) + (2^8)*(local_pref) + (256 - component_id).
// Component ID is 1 for Himeko UDP sockets.
func ComputePriority(kind string, localPref uint16) uint32 {
	typePref := uint32(TypePreference(kind))
	return (typePref << 24) | (uint32(localPref) << 8) | 255
}

// CandidatePriority computes candidate priority while prioritizing IPv6 over IPv4
// within the same candidate kind (§2.6, RFC 8421).
func CandidatePriority(kind string, isIPv6 bool, offset uint16) uint32 {
	var base uint16 = 32767
	if isIPv6 {
		base = 65535
	}
	if offset > base {
		offset = base
	}
	return ComputePriority(kind, base-offset)
}

// PairPriority computes RFC 8445 §6.1.2.3 candidate pair priority.
func PairPriority(controlling, controlled uint32) uint64 {
	g := uint64(controlling)
	d := uint64(controlled)
	minP, maxP := g, d
	var tie uint64 = 1
	if g < d {
		minP, maxP = d, g
		tie = 0
	} else if g == d {
		tie = 0
	}
	return (minP << 32) | (2 * maxP) | tie
}

func makeFoundation(kind, base string, isIPv6 bool) string {
	fam := "4"
	if isIPv6 {
		fam = "6"
	}
	h := sha256.Sum256([]byte(kind + "|" + base + "|" + fam))
	return hex.EncodeToString(h[:4])
}

// GatherCandidates gathers host, mapped (NAT-PMP/PCP), and srflx (STUN) candidates
// on conn's bound UDP socket, ordered by descending priority (IPv6 prioritized).
// The returned io.Closer releases any active NAT-PMP/PCP lease on Close().
func GatherCandidates(ctx context.Context, conn *DemuxConn, cfg GatherConfig) ([]Candidate, io.Closer, error) {
	localUDP, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, noopCloser{}, fmt.Errorf("ice: expected *net.UDPAddr local addr, got %T", conn.LocalAddr())
	}
	port := localUDP.Port

	var candidates []Candidate
	seen := make(map[string]struct{})
	addCandidate := func(c Candidate) {
		key := fmt.Sprintf("%s|%s|%d", c.Kind, c.IP, c.Port)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		candidates = append(candidates, c)
	}

	if !cfg.OmitHostCandidates {
		for _, c := range gatherHostCandidates(localUDP) {
			addCandidate(c)
		}
	}

	var closer io.Closer = noopCloser{}
	if cfg.EnablePortMapping {
		pm, err := AcquirePortMapping(ctx, uint16(port), cfg.PortMap)
		if err == nil && pm != nil && pm.ExternalIP != nil && pm.ExternalPort > 0 {
			closer = pm
			addr, ok := netip.AddrFromSlice(pm.ExternalIP)
			if ok {
				addr = addr.Unmap()
				addCandidate(Candidate{
					Kind:       KindMapped,
					IP:         addr.String(),
					Port:       int(pm.ExternalPort),
					Priority:   CandidatePriority(KindMapped, addr.Is6(), 0),
					Foundation: makeFoundation(KindMapped, addr.String(), addr.Is6()),
				})
			}
		}
	}

	if len(cfg.STUNServers) > 0 {
		timeout := cfg.STUNTimeout
		if timeout <= 0 {
			timeout = 1500 * time.Millisecond
		}
		srflxCands := gatherSrflxCandidates(ctx, conn, cfg.STUNServers, timeout)
		for _, c := range srflxCands {
			addCandidate(c)
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Priority > candidates[j].Priority
	})

	return candidates, closer, nil
}

func gatherHostCandidates(localUDP *net.UDPAddr) []Candidate {
	port := localUDP.Port
	var out []Candidate

	if localUDP.IP != nil {
		if addr, ok := netip.AddrFromSlice(localUDP.IP); ok {
			addr = addr.Unmap()
			if !addr.IsUnspecified() {
				out = append(out, Candidate{
					Kind:       KindHost,
					IP:         addr.String(),
					Port:       port,
					Priority:   CandidatePriority(KindHost, addr.Is6(), 0),
					Foundation: makeFoundation(KindHost, addr.String(), addr.Is6()),
				})
				return out
			}
		}
	}

	// Bound to wildcard (0.0.0.0 or ::): enumerate up interfaces.
	boundIsV4Only := localUDP.IP != nil && localUDP.IP.To4() != nil

	var v6Idx, v4Idx uint16
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(ipNet.IP)
				if !ok {
					continue
				}
				addr = addr.Unmap()
				if addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
					continue
				}
				if boundIsV4Only && addr.Is6() {
					continue
				}
				var offset uint16
				if addr.Is6() {
					offset = v6Idx
					v6Idx++
				} else {
					offset = v4Idx
					v4Idx++
				}
				out = append(out, Candidate{
					Kind:       KindHost,
					IP:         addr.String(),
					Port:       port,
					Priority:   CandidatePriority(KindHost, addr.Is6(), offset),
					Foundation: makeFoundation(KindHost, addr.String(), addr.Is6()),
				})
			}
		}
	}

	// Loopback fallback when no non-loopback host candidates are available.
	if len(out) == 0 {
		if !boundIsV4Only {
			out = append(out, Candidate{
				Kind:       KindHost,
				IP:         "::1",
				Port:       port,
				Priority:   CandidatePriority(KindHost, true, 0),
				Foundation: makeFoundation(KindHost, "::1", true),
			})
		}
		out = append(out, Candidate{
			Kind:       KindHost,
			IP:         "127.0.0.1",
			Port:       port,
			Priority:   CandidatePriority(KindHost, false, 0),
			Foundation: makeFoundation(KindHost, "127.0.0.1", false),
		})
	}
	return out
}

func gatherSrflxCandidates(ctx context.Context, conn *DemuxConn, servers []string, timeout time.Duration) []Candidate {
	type result struct {
		cand Candidate
		ok   bool
	}
	resCh := make(chan result, len(servers))

	for i, srv := range servers {
		go func(idx uint16, server string) {
			reqCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			raddr, err := net.ResolveUDPAddr("udp", server)
			if err != nil {
				resCh <- result{}
				return
			}
			txID, err := NewTransactionID()
			if err != nil {
				resCh <- result{}
				return
			}

			ch, unregister := conn.RegisterSTUNTx(txID)
			defer unregister()

			pkt := BuildBindingRequest(txID)
			if _, err := conn.WriteSTUN(pkt, raddr); err != nil {
				resCh <- result{}
				return
			}

			select {
			case resp := <-ch:
				msg, err := DecodeSTUN(resp.Data)
				if err != nil || msg.Type != MsgBindingResponse || msg.TransactionID != txID {
					resCh <- result{}
					return
				}
				if err := msg.VerifyFingerprint(); err != nil {
					resCh <- result{}
					return
				}
				mapped, ok := msg.GetXorMappedAddress()
				if !ok || mapped.Port <= 0 {
					resCh <- result{}
					return
				}
				addr, ok := netip.AddrFromSlice(mapped.IP)
				if !ok {
					resCh <- result{}
					return
				}
				addr = addr.Unmap()
				resCh <- result{
					ok: true,
					cand: Candidate{
						Kind:       KindSrflx,
						IP:         addr.String(),
						Port:       mapped.Port,
						Priority:   CandidatePriority(KindSrflx, addr.Is6(), idx),
						Foundation: makeFoundation(KindSrflx, server, addr.Is6()),
					},
				}
			case <-reqCtx.Done():
				resCh <- result{}
			}
		}(uint16(i), srv)
	}

	var out []Candidate
	for range servers {
		r := <-resCh
		if r.ok {
			out = append(out, r.cand)
		}
	}
	return out
}
