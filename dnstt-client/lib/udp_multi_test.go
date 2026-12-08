package dnstt_client

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

func TestParseUDPResolvers(t *testing.T) {
	got, err := parseUDPResolvers("192.0.2.53:53, [::ffff:192.0.2.53]:53, [2001:db8::53]:53")
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.53:53"),
		netip.MustParseAddrPort("[2001:db8::53]:53"),
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, spec := range []string{"", "192.0.2.53:53,", ":53", "0.0.0.0:53", "192.0.2.53:0", "[::]:53"} {
		if _, err := parseUDPResolvers(spec); err == nil {
			t.Errorf("accepted invalid resolver list %q", spec)
		}
	}
}

func listenUDPTest(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMultiUDPConnRoundRobin(t *testing.T) {
	a, b := listenUDPTest(t), listenUDPTest(t)
	c, err := newMultiUDPConn(a.LocalAddr().String() + "," + b.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	for i, resolver := range []*net.UDPConn{a, b, a, b} {
		p := []byte{byte(i)}
		if n, err := c.WriteTo(p, turbotunnel.DummyAddr{}); err != nil || n != 1 {
			t.Fatalf("write: %d, %v", n, err)
		}
		n, sender, err := resolver.ReadFromUDP(buf[:])
		if err != nil || n != 1 || buf[0] != p[0] {
			t.Fatalf("resolver %d: %d, %v", i, n, err)
		}
		if _, err := resolver.WriteToUDP(p, sender); err != nil {
			t.Fatal(err)
		}
		n, peer, err := c.ReadFrom(buf[:])
		if err != nil || n != 1 || buf[0] != p[0] || peer != (turbotunnel.DummyAddr{}) {
			t.Fatalf("response %d: %d, %v, %v", i, n, peer, err)
		}
	}
}

func TestMultiUDPConnRejectsUnknownSource(t *testing.T) {
	a, b, unknown := listenUDPTest(t), listenUDPTest(t), listenUDPTest(t)
	c, err := newMultiUDPConn(a.LocalAddr().String() + "," + b.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.LocalAddr().(*net.UDPAddr).Port}
	if _, err := unknown.WriteToUDP([]byte{9}, target); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	if _, _, err := c.ReadFrom(buf[:]); !errors.Is(err, net.ErrClosed) {
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("expected read timeout, got %v", err)
		}
	} else {
		t.Fatal("socket unexpectedly closed")
	}
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.WriteToUDP([]byte{7}, target); err != nil {
		t.Fatal(err)
	}
	n, peer, err := c.ReadFrom(buf[:])
	if err != nil || n != 1 || buf[0] != 7 || peer != (turbotunnel.DummyAddr{}) {
		t.Fatalf("valid response: %d, %v, %v", n, peer, err)
	}
}
