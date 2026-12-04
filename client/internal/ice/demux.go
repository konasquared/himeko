package ice

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// STUNPacket represents an incoming STUN/ICE datagram and its sender address.
type STUNPacket struct {
	Data []byte
	Addr *net.UDPAddr
}

type quicPacket struct {
	data []byte
	addr *net.UDPAddr
}

// STUNHandler handles incoming STUN/ICE datagrams not claimed by a registered transaction ID.
type STUNHandler func(data []byte, from *net.UDPAddr)

// DemuxConn wraps a single bound *net.UDPConn, implementing net.PacketConn for quic.Transport
// while demultiplexing STUN/ICE (0x00..0x03) and QUIC ((b0 & 0x40) != 0) packets per RFC 7983 / RFC 9000.
type DemuxConn struct {
	udpConn *net.UDPConn

	quicCh chan quicPacket
	stunCh chan STUNPacket

	closed     atomic.Bool
	closedCh   chan struct{}
	closeOnce  sync.Once
	readLoopWg sync.WaitGroup

	deadlineMu   sync.Mutex
	readDeadline time.Time
	notifyCh     chan struct{}

	stunMu       sync.Mutex
	txWaiters    map[[12]byte]chan STUNPacket
	listeners    map[uint64]STUNHandler
	nextListener uint64
}

// NewDemuxConn wraps udpConn and starts the packet demultiplexing loop.
func NewDemuxConn(udpConn *net.UDPConn) *DemuxConn {
	d := &DemuxConn{
		udpConn:   udpConn,
		quicCh:    make(chan quicPacket, 512),
		stunCh:    make(chan STUNPacket, 256),
		closedCh:  make(chan struct{}),
		notifyCh:  make(chan struct{}),
		txWaiters: make(map[[12]byte]chan STUNPacket),
		listeners: make(map[uint64]STUNHandler),
	}
	d.readLoopWg.Add(1)
	go d.readLoop()
	return d
}

func (d *DemuxConn) readLoop() {
	defer d.readLoopWg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := d.udpConn.ReadFromUDP(buf)
		if err != nil {
			if d.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			d.Close()
			return
		}
		if n == 0 {
			continue
		}
		b0 := buf[0]
		switch {
		case b0 <= 0x03:
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			d.dispatchSTUN(pkt, addr)
		case (b0 & 0x40) != 0:
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			select {
			case d.quicCh <- quicPacket{data: pkt, addr: addr}:
			default:
				// Drop silently if QUIC consumer queue is full to avoid stalling STUN.
			}
		default:
			// Drop any other first-byte value silently per RFC 7983 / §2.6.
		}
	}
}

func (d *DemuxConn) dispatchSTUN(pkt []byte, from *net.UDPAddr) {
	if len(pkt) >= STUNHeaderSize {
		var txID [12]byte
		copy(txID[:], pkt[8:20])
		d.stunMu.Lock()
		ch, ok := d.txWaiters[txID]
		d.stunMu.Unlock()
		if ok {
			select {
			case ch <- STUNPacket{Data: pkt, Addr: from}:
			default:
			}
			return
		}
	}

	d.stunMu.Lock()
	var handlers []STUNHandler
	if len(d.listeners) > 0 {
		handlers = make([]STUNHandler, 0, len(d.listeners))
		for _, fn := range d.listeners {
			handlers = append(handlers, fn)
		}
	}
	d.stunMu.Unlock()

	if len(handlers) > 0 {
		for _, fn := range handlers {
			fn(pkt, from)
		}
		return
	}

	select {
	case d.stunCh <- STUNPacket{Data: pkt, Addr: from}:
	default:
	}
}

// RegisterSTUNTx subscribes for STUN packets matching txID and returns a channel
// and an unregister callback.
func (d *DemuxConn) RegisterSTUNTx(txID [12]byte) (<-chan STUNPacket, func()) {
	ch := make(chan STUNPacket, 2)
	d.stunMu.Lock()
	d.txWaiters[txID] = ch
	d.stunMu.Unlock()

	return ch, func() {
		d.stunMu.Lock()
		delete(d.txWaiters, txID)
		d.stunMu.Unlock()
	}
}

// AddSTUNListener registers a handler for incoming STUN/ICE packets and returns
// an unregister callback.
func (d *DemuxConn) AddSTUNListener(fn STUNHandler) func() {
	d.stunMu.Lock()
	d.nextListener++
	id := d.nextListener
	d.listeners[id] = fn
	d.stunMu.Unlock()

	return func() {
		d.stunMu.Lock()
		delete(d.listeners, id)
		d.stunMu.Unlock()
	}
}

// ReadSTUN reads the next STUN packet from the default STUN queue (when no STUNListener is active).
func (d *DemuxConn) ReadSTUN(ctx context.Context) ([]byte, *net.UDPAddr, error) {
	select {
	case pkt := <-d.stunCh:
		return pkt.Data, pkt.Addr, nil
	case <-d.closedCh:
		return nil, nil, net.ErrClosed
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// WriteSTUN sends a STUN/ICE datagram via the underlying bound UDP socket.
func (d *DemuxConn) WriteSTUN(b []byte, addr net.Addr) (int, error) {
	if d.closed.Load() {
		return 0, net.ErrClosed
	}
	return d.udpConn.WriteTo(b, addr)
}

// ReadFrom implements net.PacketConn for QUIC packets ((b0 & 0x40) != 0).
func (d *DemuxConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if d.closed.Load() {
			return 0, nil, net.ErrClosed
		}

		d.deadlineMu.Lock()
		dl := d.readDeadline
		notify := d.notifyCh
		d.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		// Fast path: check already-queued QUIC packet before blocking.
		select {
		case pkt := <-d.quicCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		default:
		}

		select {
		case pkt := <-d.quicCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		case <-d.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
			// Deadline changed; loop to re-evaluate.
		}
	}
}

// WriteTo implements net.PacketConn.
func (d *DemuxConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if d.closed.Load() {
		return 0, net.ErrClosed
	}
	return d.udpConn.WriteTo(p, addr)
}

// Close closes the underlying UDP socket and unblocks all readers.
func (d *DemuxConn) Close() error {
	var err error
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		close(d.closedCh)
		err = d.udpConn.Close()
		d.readLoopWg.Wait()
	})
	return err
}

// LocalAddr implements net.PacketConn.
func (d *DemuxConn) LocalAddr() net.Addr {
	return d.udpConn.LocalAddr()
}

// SetDeadline implements net.PacketConn.
func (d *DemuxConn) SetDeadline(t time.Time) error {
	if err := d.SetReadDeadline(t); err != nil {
		return err
	}
	return d.SetWriteDeadline(t)
}

// SetReadDeadline implements net.PacketConn.
func (d *DemuxConn) SetReadDeadline(t time.Time) error {
	if d.closed.Load() {
		return net.ErrClosed
	}
	d.deadlineMu.Lock()
	d.readDeadline = t
	close(d.notifyCh)
	d.notifyCh = make(chan struct{})
	d.deadlineMu.Unlock()
	return nil
}

// SetWriteDeadline implements net.PacketConn.
func (d *DemuxConn) SetWriteDeadline(t time.Time) error {
	if d.closed.Load() {
		return net.ErrClosed
	}
	return d.udpConn.SetWriteDeadline(t)
}
