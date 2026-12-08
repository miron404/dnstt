package dnstt_client

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

func TestResolverRates(t *testing.T) {
	for _, spec := range []string{"0", "-1", "10001", "1,2,3", "", "x"} {
		if _, err := parseResolverRates(spec, 2); err == nil {
			t.Errorf("accepted invalid rate %q", spec)
		}
	}
	for _, spec := range []string{"25", "25, 160"} {
		rates, err := parseResolverRates(spec, 2)
		if err != nil || len(rates) != 2 || rates[0] != 25 {
			t.Fatalf("rates %q: %v %v", spec, rates, err)
		}
	}
}

func TestResolverPacingUsesAvailablePaths(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	s.configurePacing([]int{2, 4}, now)
	counts := [2]int{}
	for j := 0; j < 6; j++ {
		q := resolverQueryKey{uint16(j), fmt.Sprint(j)}
		i, tracked, wait := s.tryStart(now, q, true, false)
		if i < 0 || !tracked || wait != 0 {
			t.Fatalf("burst %d: %d %v %v", j, i, tracked, wait)
		}
		counts[i]++
		s.finish(now, i, q, true)
	}
	if counts != [2]int{2, 4} {
		t.Fatalf("burst count %v", counts)
	}
	q := resolverQueryKey{10, "next"}
	i, tracked, wait := s.tryStart(now, q, true, false)
	if i != -1 || tracked || wait != 250*time.Millisecond || len(s.pending) != 0 {
		t.Fatalf("wait reserved a query: %d %v %v %d", i, tracked, wait, len(s.pending))
	}
	i, tracked, wait = s.tryStart(now.Add(wait), q, true, false)
	if i != 1 || !tracked || wait != 0 {
		t.Fatalf("next eligible path %d %v %v", i, tracked, wait)
	}
}

func TestResolverPacingDoesNotPreferCoolingPath(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	s.configurePacing([]int{1, 1}, now)
	s.paths[0].cooldownUntil = now.Add(time.Second)
	s.pacing[1].tokens = 0
	i, _, wait := s.tryStart(now, resolverQueryKey{1, "q"}, true, false)
	if i != -1 || wait != time.Second {
		t.Fatalf("pacing selected cooling path: %d %v", i, wait)
	}
}

func TestResolverPacingCloseInterruptsWait(t *testing.T) {
	a := listenUDPTest(t)
	c, err := newPacedUDPConn(a.LocalAddr().String(), "1")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.WriteTo([]byte{1}, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.WriteTo([]byte{2}, nil)
		done <- err
	}()
	_ = c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("paced write after close: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("paced write did not stop on close")
	}
}

func TestPacedEmptyPollYieldsToData(t *testing.T) {
	resolver := listenUDPTest(t)
	c, err := newPacedUDPConn(resolver.LocalAddr().String(), "1")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Exhaust the initial token and drain the datagram.
	if _, err := c.WriteTo([]byte{1}, nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	if _, _, err := resolver.ReadFromUDP(buf); err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	peer := turbotunnel.DummyAddr{}
	conn := newDNSPacketConn(c, peer, domain, PollInFlight, true)
	defer conn.Close()
	conn.pollChan <- struct{}{}
	deadline := time.Now().Add(400 * time.Millisecond)
	for conn.stats.pacedPollDeferrals.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if conn.stats.pacedPollDeferrals.Load() == 0 {
		t.Fatal("empty poll did not yield while pacing budget was exhausted")
	}
	if conn.pollWindow.deferFor(time.Now()) != 0 {
		t.Fatal("unsent poll was registered as in flight")
	}
	// A data packet arriving while the poll waits gets the next token.
	if _, err := conn.WriteTo(make([]byte, 64), peer); err != nil {
		t.Fatal(err)
	}
	n, _, err := resolver.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := dns.MessageFromWireFormat(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Question) != 1 || len(msg.Question[0].Name[0]) != 63 {
		t.Fatalf("empty poll took the next pacing token: %v", msg.Question)
	}
}
