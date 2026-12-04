package ice

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	natPMPPort          = 5351
	defaultLeaseSeconds = 600
	minLeaseSeconds     = 300
	maxLeaseSeconds     = 3600
)

// PortMapConfig configures best-effort NAT-PMP / PCP port mapping.
type PortMapConfig struct {
	GatewayAddr  string        // Optional explicit gateway "ip" or "ip:port"; auto-detected if empty.
	LeaseSeconds uint32        // Requested lease in seconds (clamped to [300, 3600], default 600).
	Timeout      time.Duration // Request timeout (default 400ms).
	RenewEvery   time.Duration // Optional explicit renewal interval override (defaults to grantedLease/2).
}

// PortMapping holds an active NAT-PMP or PCP gateway port mapping, renews it
// at half-life, and releases it on Close.
type PortMapping struct {
	Protocol     string // "natpmp" or "pcp"
	Gateway      *net.UDPAddr
	InternalIP   net.IP
	InternalPort uint16
	ExternalIP   net.IP
	ExternalPort uint16
	LeaseSeconds uint32

	pcpNonce [12]byte
	stopCh   chan struct{}
	doneCh   chan struct{}
	closeMu  sync.Once
}

// AcquirePortMapping attempts best-effort NAT-PMP (RFC 6886) then PCP (RFC 6887)
// UDP port mapping for internalPort.
func AcquirePortMapping(ctx context.Context, internalPort uint16, cfg PortMapConfig) (*PortMapping, error) {
	if internalPort == 0 {
		return nil, errors.New("portmap: invalid internal port 0")
	}
	lease := cfg.LeaseSeconds
	if lease == 0 {
		lease = defaultLeaseSeconds
	}
	if lease < minLeaseSeconds {
		lease = minLeaseSeconds
	}
	if lease > maxLeaseSeconds {
		lease = maxLeaseSeconds
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}

	gwAddr, err := resolveGatewayAddr(cfg.GatewayAddr)
	if err != nil {
		return nil, err
	}

	perAttempt := timeout / 2
	if perAttempt < 50*time.Millisecond {
		perAttempt = timeout
	}

	// Try NAT-PMP first.
	natCtx, natCancel := context.WithTimeout(ctx, perAttempt)
	pm, err := tryNATPMP(natCtx, gwAddr, internalPort, lease)
	natCancel()
	if err != nil {
		// Fall back to PCP.
		pcpCtx, pcpCancel := context.WithTimeout(ctx, perAttempt)
		pm, err = tryPCP(pcpCtx, gwAddr, internalPort, lease)
		pcpCancel()
		if err != nil {
			return nil, err
		}
	}

	renewInterval := cfg.RenewEvery
	if renewInterval <= 0 {
		renewInterval = time.Duration(pm.LeaseSeconds) * time.Second / 2
		if renewInterval < time.Second {
			renewInterval = time.Second
		}
	}

	pm.stopCh = make(chan struct{})
	pm.doneCh = make(chan struct{})
	go pm.renewLoop(renewInterval)
	return pm, nil
}

// Close stops half-life renewal and sends a lease-release (lifetime=0) packet.
func (pm *PortMapping) Close() error {
	if pm == nil {
		return nil
	}
	pm.closeMu.Do(func() {
		close(pm.stopCh)
		<-pm.doneCh
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_ = pm.release(ctx)
	})
	return nil
}

func (pm *PortMapping) renewLoop(interval time.Duration) {
	defer close(pm.doneCh)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-pm.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			_ = pm.renew(ctx)
			cancel()
		}
	}
}

func (pm *PortMapping) renew(ctx context.Context) error {
	switch pm.Protocol {
	case "natpmp":
		_, _, granted, err := natpmpMap(ctx, pm.Gateway, pm.InternalPort, pm.ExternalPort, pm.LeaseSeconds)
		if err == nil && granted > 0 {
			pm.LeaseSeconds = granted
		}
		return err
	case "pcp":
		_, _, granted, err := pcpMap(ctx, pm.Gateway, pm.InternalIP, pm.InternalPort, pm.ExternalPort, pm.LeaseSeconds, pm.pcpNonce)
		if err == nil && granted > 0 {
			pm.LeaseSeconds = granted
		}
		return err
	default:
		return nil
	}
}

func (pm *PortMapping) release(ctx context.Context) error {
	switch pm.Protocol {
	case "natpmp":
		_, _, _, err := natpmpMap(ctx, pm.Gateway, pm.InternalPort, pm.ExternalPort, 0)
		return err
	case "pcp":
		_, _, _, err := pcpMap(ctx, pm.Gateway, pm.InternalIP, pm.InternalPort, pm.ExternalPort, 0, pm.pcpNonce)
		return err
	default:
		return nil
	}
}

func tryNATPMP(ctx context.Context, gw *net.UDPAddr, internalPort uint16, lease uint32) (*PortMapping, error) {
	extIP, err := natpmpExternalAddr(ctx, gw)
	if err != nil {
		return nil, err
	}
	_, extPort, granted, err := natpmpMap(ctx, gw, internalPort, internalPort, lease)
	if err != nil {
		return nil, err
	}
	if granted == 0 {
		return nil, errors.New("natpmp: gateway returned 0 lease")
	}
	return &PortMapping{
		Protocol:     "natpmp",
		Gateway:      gw,
		InternalPort: internalPort,
		ExternalIP:   extIP,
		ExternalPort: extPort,
		LeaseSeconds: granted,
	}, nil
}

func natpmpExternalAddr(ctx context.Context, gw *net.UDPAddr) (net.IP, error) {
	req := []byte{0x00, 0x00}
	resp, err := udpExchange(ctx, gw, req, 12)
	if err != nil {
		return nil, err
	}
	if len(resp) < 12 || resp[0] != 0x00 || resp[1] != 0x80 {
		return nil, errors.New("natpmp: unexpected external address response")
	}
	if code := binary.BigEndian.Uint16(resp[2:4]); code != 0 {
		return nil, fmt.Errorf("natpmp: external address error code %d", code)
	}
	ip := make(net.IP, 4)
	copy(ip, resp[8:12])
	return ip, nil
}

func natpmpMap(ctx context.Context, gw *net.UDPAddr, internalPort, suggestedExtPort uint16, lease uint32) (uint16, uint16, uint32, error) {
	var req [12]byte
	req[0] = 0x00
	req[1] = 0x01 // UDP mapping
	binary.BigEndian.PutUint16(req[4:6], internalPort)
	binary.BigEndian.PutUint16(req[6:8], suggestedExtPort)
	binary.BigEndian.PutUint32(req[8:12], lease)

	resp, err := udpExchange(ctx, gw, req[:], 16)
	if err != nil {
		return 0, 0, 0, err
	}
	if len(resp) < 16 || resp[0] != 0x00 || resp[1] != 0x81 {
		return 0, 0, 0, errors.New("natpmp: unexpected mapping response")
	}
	if code := binary.BigEndian.Uint16(resp[2:4]); code != 0 {
		return 0, 0, 0, fmt.Errorf("natpmp: mapping error code %d", code)
	}
	inPort := binary.BigEndian.Uint16(resp[8:10])
	extPort := binary.BigEndian.Uint16(resp[10:12])
	granted := binary.BigEndian.Uint32(resp[12:16])
	return inPort, extPort, granted, nil
}

func tryPCP(ctx context.Context, gw *net.UDPAddr, internalPort uint16, lease uint32) (*PortMapping, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	localIP := discoverLocalIPForGateway(gw)
	extIP, extPort, granted, err := pcpMap(ctx, gw, localIP, internalPort, internalPort, lease, nonce)
	if err != nil {
		return nil, err
	}
	if granted == 0 {
		return nil, errors.New("pcp: gateway returned 0 lease")
	}
	return &PortMapping{
		Protocol:     "pcp",
		Gateway:      gw,
		InternalIP:   localIP,
		InternalPort: internalPort,
		ExternalIP:   extIP,
		ExternalPort: extPort,
		LeaseSeconds: granted,
		pcpNonce:     nonce,
	}, nil
}

func pcpMap(ctx context.Context, gw *net.UDPAddr, clientIP net.IP, internalPort, suggestedExtPort uint16, lease uint32, nonce [12]byte) (net.IP, uint16, uint32, error) {
	var req [60]byte
	req[0] = 0x02 // PCP version 2
	req[1] = 0x01 // MAP opcode
	binary.BigEndian.PutUint32(req[4:8], lease)
	ip16 := clientIP.To16()
	if ip16 == nil {
		ip16 = net.IPv4(127, 0, 0, 1).To16()
	}
	copy(req[8:24], ip16)
	copy(req[24:36], nonce[:])
	req[36] = 17 // UDP
	binary.BigEndian.PutUint16(req[40:42], internalPort)
	binary.BigEndian.PutUint16(req[42:44], suggestedExtPort)

	resp, err := udpExchange(ctx, gw, req[:], 60)
	if err != nil {
		return nil, 0, 0, err
	}
	if len(resp) < 60 || resp[0] != 0x02 || resp[1] != 0x81 {
		return nil, 0, 0, errors.New("pcp: unexpected MAP response")
	}
	if resp[3] != 0 {
		return nil, 0, 0, fmt.Errorf("pcp: MAP error code %d", resp[3])
	}
	granted := binary.BigEndian.Uint32(resp[4:8])
	extPort := binary.BigEndian.Uint16(resp[42:44])
	addr, ok := netip.AddrFromSlice(resp[44:60])
	if !ok {
		return nil, 0, 0, errors.New("pcp: invalid external IP")
	}
	addr = addr.Unmap()
	return net.IP(addr.AsSlice()), extPort, granted, nil
}

func udpExchange(ctx context.Context, addr *net.UDPAddr, req []byte, minResp int) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 128)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < minResp {
		return nil, errors.New("portmap: short gateway response")
	}
	return buf[:n], nil
}

func discoverLocalIPForGateway(gw *net.UDPAddr) net.IP {
	c, err := net.DialUDP("udp", nil, gw)
	if err != nil {
		return net.IPv4(127, 0, 0, 1)
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP
	}
	return net.IPv4(127, 0, 0, 1)
}

func resolveGatewayAddr(explicit string) (*net.UDPAddr, error) {
	if explicit != "" {
		if _, _, err := net.SplitHostPort(explicit); err == nil {
			return net.ResolveUDPAddr("udp", explicit)
		}
		return net.ResolveUDPAddr("udp", net.JoinHostPort(explicit, strconv.Itoa(natPMPPort)))
	}
	ip, err := defaultGatewayLinux()
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: natPMPPort}, nil
}

func defaultGatewayLinux() (net.IP, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Skip header line.
	if !scanner.Scan() {
		return nil, errors.New("portmap: empty /proc/net/route")
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		if fields[1] == "00000000" {
			gwHex, err := strconv.ParseUint(fields[2], 16, 32)
			if err != nil {
				continue
			}
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], uint32(gwHex))
			return net.IPv4(b[0], b[1], b[2], b[3]), nil
		}
	}
	return nil, errors.New("portmap: no default gateway found")
}
