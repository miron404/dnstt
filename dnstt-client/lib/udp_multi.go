package dnstt_client

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// multiUDPConn presents multiple UDP resolver endpoints as one logical peer.
// A query is sent to exactly one resolver, without altering the DNS message.
// KCP and DNSPacketConn therefore retain their original session semantics.
type multiUDPConn struct {
	*net.UDPConn
	resolvers []netip.AddrPort
	allowed   map[netip.AddrPort]int
	next      atomic.Uint64
	adaptive  *resolverScheduler
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
	pacedWaits atomic.Uint64
	pacedWaitNanos atomic.Uint64
	pacedMaxWaitNanos atomic.Uint64
}

func normalizeResolver(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

func parseUDPResolvers(spec string) ([]netip.AddrPort, error) {
	var resolvers []netip.AddrPort
	seen := make(map[netip.AddrPort]struct{})
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		addr, err := net.ResolveUDPAddr("udp", entry)
		if err != nil {
			return nil, fmt.Errorf("invalid UDP resolver %q: %w", entry, err)
		}
		endpoint := normalizeResolver(addr.AddrPort())
		if !endpoint.IsValid() || endpoint.Addr().IsUnspecified() || endpoint.Port() == 0 {
			return nil, fmt.Errorf("invalid UDP resolver endpoint %q", entry)
		}
		if _, ok := seen[endpoint]; ok {
			continue
		}
		seen[endpoint] = struct{}{}
		resolvers = append(resolvers, endpoint)
	}
	return resolvers, nil
}

func newMultiUDPConn(spec string) (*multiUDPConn, error) {
	resolvers, err := parseUDPResolvers(spec)
	if err != nil {
		return nil, err
	}
	// Match the socket family to the configured resolvers where possible.
	network := "udp"
	all4, all6 := true, true
	for _, addr := range resolvers {
		all4 = all4 && addr.Addr().Is4()
		all6 = all6 && addr.Addr().Is6()
	}
	if all4 {
		network = "udp4"
	} else if all6 {
		network = "udp6"
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	c := &multiUDPConn{
		UDPConn:   conn,
		resolvers: resolvers,
		allowed:   make(map[netip.AddrPort]int, len(resolvers)),
		closed:    make(chan struct{}),
	}
	for i, addr := range resolvers {
		c.allowed[addr] = i
	}
	return c, nil
}

func newAdaptiveUDPConn(spec string) (*multiUDPConn, error) {
	c, err := newMultiUDPConn(spec)
	if err != nil {
		return nil, err
	}
	c.adaptive = newResolverScheduler(len(c.resolvers))
	return c, nil
}

func newPacedUDPConn(spec, rateSpec string) (*multiUDPConn, error) {
	c, err := newAdaptiveUDPConn(spec)
	if err != nil {
		return nil, err
	}
	if rateSpec == "auto-probe" {
		c.adaptive.configureProbePacing(time.Now())
		return c, nil
	}
	if rateSpec == "auto-continuous" {
		c.adaptive.configureContinuousPacing(time.Now())
		return c, nil
	}
	if rateSpec == "auto-recovery" {
		c.adaptive.configureRecoveryPacing(time.Now())
		return c, nil
	}
	if rateSpec == "auto-startup" {
		c.adaptive.configureStartupPacing(time.Now())
		return c, nil
	}
	if rateSpec == "auto-model-robust" {
		c.adaptive.configureRobustGrowthPacing(time.Now())
		return c, nil
	}
	if rateSpec == "auto-model-no-growth-gate" {
		c.adaptive.configureModelGrowthAblation(time.Now())
		return c, nil
	}
	if rateSpec == "auto-model" {
		c.adaptive.configureModelPacing(time.Now())
		return c, nil
	}
	if rateSpec == "auto" || rateSpec == "auto-delivery" {
		c.adaptive.configureAutoPacing(time.Now(), rateSpec == "auto-delivery")
		return c, nil
	}
	rates, err := parseResolverRates(rateSpec, len(c.resolvers))
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	c.adaptive.configurePacing(rates, time.Now())
	return c, nil
}

func (c *multiUDPConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.closeErr = c.UDPConn.Close()
	})
	return c.closeErr
}

func (c *multiUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.adaptive == nil {
		i := (c.next.Add(1) - 1) % uint64(len(c.resolvers))
		return c.WriteToUDPAddrPort(p, c.resolvers[i])
	}
	key, valid := resolverDNSKey(p, false)
	n, err, _ := c.writeTracked(p, key, valid, false, nil, false)
	return n, err
}

// writeDNSQuery receives metadata already available at the DNS encoding
// layer, avoiding an extra wire parse on the managed PT send path.
func (c *multiUDPConn) isPaced() bool {
	return c.adaptive != nil && len(c.adaptive.pacing) != 0
}

// An empty DNS poll may be deferred without blocking the DNS send loop.
// The caller retries it when the budget is available or replaces it with
// a KCP packet. beforeWrite records the actual send, not time spent pacing.
func (c *multiUDPConn) writeDNSQuery(p []byte, query *dns.Message, poll bool, beforeWrite func()) (int, error, time.Duration) {
	if c.adaptive == nil {
		if beforeWrite != nil {
			beforeWrite()
		}
		n, err := c.WriteTo(p, nil)
		return n, err, 0
	}
	key, valid := messageQueryKey(query)
	return c.writeTracked(p, key, valid, poll, beforeWrite, poll && c.isPaced())
}

func (c *multiUDPConn) writeTracked(p []byte, key resolverQueryKey, valid, poll bool, beforeWrite func(), canDefer bool) (int, error, time.Duration) {
	var waitStarted time.Time
	for {
		select {
		case <-c.closed:
			return 0, net.ErrClosed, 0
		default:
		}
		i, tracked, wait := c.adaptive.tryStart(time.Now(), key, valid, poll)
		if wait > 0 {
			if canDefer {
				return 0, nil, wait
			}
			if waitStarted.IsZero() {
				waitStarted = time.Now()
			}
			timer := time.NewTimer(wait)
			select {
			case <-c.closed:
				timer.Stop()
				return 0, net.ErrClosed, 0
			case <-timer.C:
			case <-c.adaptive.modelWake:
				timer.Stop()
			}
			continue
		}
		if !waitStarted.IsZero() {
			elapsed := uint64(time.Since(waitStarted))
			c.pacedWaits.Add(1)
			c.pacedWaitNanos.Add(elapsed)
			for old := c.pacedMaxWaitNanos.Load(); elapsed > old; old = c.pacedMaxWaitNanos.Load() {
				if c.pacedMaxWaitNanos.CompareAndSwap(old, elapsed) {
					break
				}
			}
		}
		if beforeWrite != nil {
			beforeWrite()
		}
		n, err := c.WriteToUDPAddrPort(p, c.resolvers[i])
		if err != nil && tracked {
			c.adaptive.finishOutcome(time.Now(), i, key, replyLocalWrite)
		}
		return n, err, 0
	}
}

func (c *multiUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.ReadFromUDPAddrPort(p)
		if err != nil {
			return n, nil, err
		}
		if i, ok := c.allowed[normalizeResolver(addr)]; ok {
			if c.adaptive != nil {
				if key, valid, outcome := classifyResolverReply(p[:n]); valid {
					c.adaptive.finishOutcome(time.Now(), i, key, outcome)
				}
			}
			return n, turbotunnel.DummyAddr{}, nil
		}
	}
}

var _ net.PacketConn = (*multiUDPConn)(nil)
