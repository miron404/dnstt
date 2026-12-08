package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	client "www.bamsoftware.com/git/dnstt.git/dnstt-client/lib"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// impairedUDP adds deterministic loss and scheduled delay independently in
// each direction. Delays overlap, rather than serializing all packets behind
// a sleep in WriteTo. This models a noisy DNS channel, not a real resolver.
type impairedUDP struct {
	net.PacketConn
	dropEvery uint64
	delay     time.Duration
	jitter    time.Duration
	writes    atomic.Uint64
	drops     atomic.Uint64

	mu      sync.Mutex
	closed  bool
	pending sync.WaitGroup
}

func (c *impairedUDP) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	n := c.writes.Add(1)
	if c.dropEvery != 0 && n%c.dropEvery == 0 {
		c.drops.Add(1)
		return len(p), nil
	}
	delay := c.delay + time.Duration(n%4)*c.jitter
	if delay == 0 {
		return c.PacketConn.WriteTo(p, addr)
	}
	buf := bytes.Clone(p)
	c.pending.Add(1)
	time.AfterFunc(delay, func() {
		defer c.pending.Done()
		_, _ = c.PacketConn.WriteTo(buf, addr)
	})
	return len(p), nil
}

func (c *impairedUDP) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	err := c.PacketConn.Close()
	c.mu.Unlock()
	c.pending.Wait()
	return err
}

func openTestUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func awaitTestWorker(t *testing.T, done <-chan error, name string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Errorf("%s did not exit", name)
	}
}

func testEchoSession(ln *kcp.Listener, privkey []byte, mtu, size int, deadline time.Time) error {
	conn, err := ln.AcceptKCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if !turbotunnel.ConfigureKCP(conn, mtu) {
		return fmt.Errorf("invalid server KCP MTU")
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	rw, err := noise.NewServer(conn, privkey)
	if err != nil {
		return err
	}
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveTimeout = idleTimeout
	cfg.MaxStreamBuffer = 1024 * 1024
	sess, err := smux.Server(rw, cfg)
	if err != nil {
		return err
	}
	defer sess.Close()
	stream, err := sess.AcceptStream()
	if err != nil {
		return err
	}
	defer stream.Close()
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(stream, buf); err != nil {
		return err
	}
	if n, err := stream.Write(buf); err != nil || n != len(buf) {
		return fmt.Errorf("echo write: %d/%d: %v", n, len(buf), err)
	}
	// Wait for the client to confirm receiving the entire echo before
	// closing KCP; otherwise the last downstream packets may be lost.
	var ack [1]byte
	if _, err := io.ReadFull(stream, ack[:]); err != nil {
		return err
	}
	if ack[0] != 1 {
		return fmt.Errorf("invalid echo acknowledgement")
	}
	return nil
}

func TestUDPTransportRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name      string
		queryDrop uint64
		replyDrop uint64
		delay     time.Duration
		jitter    time.Duration
	}{
		{name: "clean"},
		{name: "loss-and-jitter", queryDrop: 11, replyDrop: 13, delay: 15 * time.Millisecond, jitter: 10 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const size = 8 * 1024
			deadline := time.Now().Add(45 * time.Second)
			domain, err := dns.ParseName("t.example.com")
			if err != nil {
				t.Fatal(err)
			}
			privkey, err := noise.GeneratePrivkey()
			if err != nil {
				t.Fatal(err)
			}
			serverWire := &impairedUDP{
				PacketConn: openTestUDP(t),
				dropEvery:  tc.replyDrop,
				delay:      tc.delay,
				jitter:     tc.jitter,
			}
			defer serverWire.Close()
			serverTunnel := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0)
			defer serverTunnel.Close()
			ln, err := kcp.ServeConn(nil, 0, 0, serverTunnel)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			records := make(chan *record, 100)
			recvDone, sendDone := make(chan error, 1), make(chan error, 1)
			maxPayload := computeMaxEncodedPayload(maxUDPPayload)
			go func() {
				defer close(records)
				recvDone <- recvLoop(domain, serverWire, serverTunnel, records)
			}()
			go func() {
				sendDone <- sendLoop(serverWire, serverTunnel, records, maxPayload)
			}()
			defer func() {
				_ = serverWire.Close()
				awaitTestWorker(t, recvDone, "DNS server receiver")
				awaitTestWorker(t, sendDone, "DNS server sender")
			}()

			echoDone := make(chan error, 1)
			go func() {
				echoDone <- testEchoSession(ln, privkey, maxPayload-2, size, deadline)
			}()

			clientWire := &impairedUDP{
				PacketConn: openTestUDP(t),
				dropEvery:  tc.queryDrop,
				delay:      tc.delay,
				jitter:     tc.jitter,
			}
			defer clientWire.Close()
			remote := serverWire.LocalAddr()
			dnsConn := client.NewDNSPacketConn(clientWire, remote, domain)
			defer dnsConn.Close()
			conn, err := kcp.NewConn2(remote, nil, 0, 0, dnsConn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// Client MTU for t.example.com: DNS name capacity 147 bytes
			// minus the 8-byte ID, 2 length prefixes and 3 padding bytes.
			if !turbotunnel.ConfigureKCP(conn, 134) {
				t.Fatal("invalid client KCP MTU")
			}
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			handshakeStart := time.Now()
			rw, err := noise.NewClient(conn, noise.PubkeyFromPrivkey(privkey))
			if err != nil {
				t.Fatal(err)
			}
			handshake := time.Since(handshakeStart)
			cfg := smux.DefaultConfig()
			cfg.Version = 2
			cfg.KeepAliveTimeout = idleTimeout
			cfg.MaxStreamBuffer = 1024 * 1024
			sess, err := smux.Client(rw, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			stream, err := sess.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if err := stream.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}

			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i*31 + i/251)
			}
			start := time.Now()
			if n, err := stream.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("client write: %d/%d: %v", n, len(payload), err)
			}
			echo := make([]byte, size)
			if _, err := io.ReadFull(stream, echo); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, echo) {
				t.Fatal("echo data corruption")
			}
			elapsed := time.Since(start)
			queries, replies := clientWire.writes.Load(), serverWire.writes.Load()
			queryDrops, replyDrops := clientWire.drops.Load(), serverWire.drops.Load()
			if tc.queryDrop != 0 && (queryDrops == 0 || replyDrops == 0) {
				t.Fatal("loss scenario did not exercise both directions")
			}
			t.Logf("handshake=%s transfer=%s useful_bytes=%d queries=%d responses=%d query_drops=%d response_drops=%d goodput_KiB_s=%.2f",
				handshake, elapsed, 2*size, queries, replies, queryDrops, replyDrops, float64(2*size)/1024/elapsed.Seconds())
			if _, err := stream.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-echoDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("server did not receive echo acknowledgement")
			}
		})
	}
}
