package dnstt_client

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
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

func (c *multiUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.adaptive == nil {
		i := (c.next.Add(1) - 1) % uint64(len(c.resolvers))
		return c.WriteToUDPAddrPort(p, c.resolvers[i])
	}
	key, valid := resolverDNSKey(p, false)
	return c.writeTracked(p, key, valid, false)
}

// writeDNSQuery receives metadata already available at the DNS encoding
// layer, avoiding an extra wire parse on the managed PT send path.
func (c *multiUDPConn) writeDNSQuery(p []byte, query *dns.Message, poll bool) (int, error) {
	if c.adaptive == nil {
		return c.WriteTo(p, nil)
	}
	key, valid := messageQueryKey(query)
	return c.writeTracked(p, key, valid, poll)
}

func (c *multiUDPConn) writeTracked(p []byte, key resolverQueryKey, valid, poll bool) (int, error) {
	i, tracked := c.adaptive.start(time.Now(), key, valid, poll)
	n, err := c.WriteToUDPAddrPort(p, c.resolvers[i])
	if err != nil && tracked {
		c.adaptive.finish(time.Now(), i, key, false)
	}
	return n, err
}

func (c *multiUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.ReadFromUDPAddrPort(p)
		if err != nil {
			return n, nil, err
		}
		if i, ok := c.allowed[normalizeResolver(addr)]; ok {
			if c.adaptive != nil {
				if key, valid, usable := resolverDNSReply(p[:n]); valid {
					c.adaptive.finish(time.Now(), i, key, usable)
				}
			}
			return n, turbotunnel.DummyAddr{}, nil
		}
	}
}

var _ net.PacketConn = (*multiUDPConn)(nil)
