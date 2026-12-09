package dnstt_client

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const (
	// numPadding How many bytes of random padding to insert into queries.
	numPadding = 3
	// In an otherwise empty polling query, insert even more random padding,
	// to reduce the chance of a cache hit. Cannot be greater than 31,
	// because the prefix codes indicating padding start at 224.
	numPaddingForPoll = 8

	// sendLoop has a poll timer that automatically sends an empty polling
	// query when a certain amount of time has elapsed without a send. The
	// poll timer is initially set to initPollDelay. It increases by a
	// factor of pollDelayMultiplier every time the poll timer expires, up
	// to a maximum of maxPollDelay. The poll timer is reset to
	// initPollDelay whenever an a send occurs that is not the result of the
	// poll timer expiring.
	initPollDelay       = 500 * time.Millisecond
	maxPollDelay        = 10 * time.Second
	pollDelayMultiplier = 2.0

	// A limit on the number of empty poll requests we may send in a burst
	// as a result of receiving data.
	pollLimit = 16
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// DNSPacketConn provides a packet-sending and -receiving interface over various
// forms of DNS. It handles the details of how packets and padding are encoded
// as a DNS name in the Question section of an upstream query, and as a TXT RR
// in downstream responses.
//
// DNSPacketConn does not handle the mechanics of actually sending and receiving
// encoded DNS messages. That is rather the responsibility of some other
// net.PacketConn such as net.UDPConn, HTTPPacketConn, or TLSPacketConn, one of
// which must be provided to NewDNSPacketConn.
//
// We don't have a need to match up a query and a response by ID. Queries and
// responses are vehicles for carrying data and for our purposes don't need to
// be correlated. When sending a query, we generate a random ID, and when
// receiving a response, we ignore the ID.
type DNSPacketConn struct {
	clientID  turbotunnel.ClientID
	domain    dns.Name
	transport net.PacketConn
	closeOnce sync.Once
	closeErr  error
	workers   sync.WaitGroup
	// Sending on pollChan permits sendLoop to send an empty polling query.
	// sendLoop also does its own polling according to a time schedule.
	pollChan   chan struct{}
	pollMode   PollMode
	pollWindow *pollWindow
	peer       net.Addr
	stats      *udpSessionStats
	queueAge   *outgoingAge
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*turbotunnel.QueuePacketConn
}

// NewDNSPacketConn creates a new DNSPacketConn. transport, through its WriteTo
// and ReadFrom methods, handles the actual sending and receiving the DNS
// messages encoded by DNSPacketConn. addr is the address to be passed to
// transport.WriteTo whenever a message needs to be sent.
func NewDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name) *DNSPacketConn {
	return NewDNSPacketConnWithPolling(transport, addr, domain, PollLegacy)
}

// NewDNSPacketConnWithPolling selects a client-side polling schedule without
// changing the DNS wire format or requiring an updated server.
func NewDNSPacketConnWithPolling(transport net.PacketConn, addr net.Addr, domain dns.Name, mode PollMode) *DNSPacketConn {
	return newDNSPacketConn(transport, addr, domain, mode, false)
}

func newDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name, mode PollMode, stats bool) *DNSPacketConn {
	return newDNSPacketConnWithQueueAge(transport, addr, domain, mode, stats, false)
}

func newDNSPacketConnWithQueueAge(transport net.PacketConn, addr net.Addr, domain dns.Name, mode PollMode, stats, trackAge bool) *DNSPacketConn {
	// Generate a new random ClientID.
	clientID := turbotunnel.NewClientID()
	c := &DNSPacketConn{
		clientID:        clientID,
		transport:       transport,
		domain:          domain,
		pollChan:        make(chan struct{}, pollLimit),
		pollMode:        mode,
		peer:            addr,
		QueuePacketConn: turbotunnel.NewQueuePacketConn(clientID, 0),
	}
	if trackAge {
		c.queueAge = new(outgoingAge)
	}
	if stats {
		c.stats = &udpSessionStats{started: time.Now()}
		if multi, ok := transport.(*multiUDPConn); ok && multi.adaptive != nil {
			multi.adaptive.enableShadow()
		}
	}
	if mode == PollInFlight || mode == PollACKAware {
		c.pollWindow = newPollWindow()
	}
	c.workers.Add(2)
	go func() {
		defer c.workers.Done()
		defer c.Close()
		err := c.recvLoop(transport)
		if err != nil {
			select {
			case <-c.Done():
			default:
				log.Printf("recvLoop: %v", err)
			}
		}
	}()
	go func() {
		defer c.workers.Done()
		defer c.Close()
		err := c.sendLoop(transport, addr)
		if err != nil {
			log.Printf("sendLoop: %v", err)
		}
	}()
	return c
}

// WriteTo is the KCP-to-DNSTT boundary. With diagnostics enabled, record
// queue admission under the same lock used by the dequeue observer, so a
// fast consumer cannot race ahead of the accepted-packet record.
func (c *DNSPacketConn) WriteTo(p []byte, addr net.Addr) (int,error) {
	age:=c.queueAge
	// Only the managed client's single peer FIFO is age-tracked.
	if age!=nil && addr==c.peer && len(p)>0 {
		age.mu.Lock()
		defer age.mu.Unlock()
	} else {
		age=nil
	}
	if c.stats==nil && age==nil {
		return c.QueuePacketConn.WriteTo(p,addr)
	}
	var s *queueTimingStats
	if c.stats!=nil {
		s=&c.stats.queueTiming
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	now:=time.Now()
	if s!=nil {
		s.output(now,p)
	}
	n,err,accepted:=c.QueuePacketConn.WriteToWithResult(p,addr)
	if accepted {
		if s!=nil {
			s.enqueue(now,p)
		}
		if age!=nil {
			age.enqueue(now)
		}
	}
	return n,err
}

// Close stops polling, unblocks packet readers, and closes the owned transport.
// Either worker can call Close, so it must not wait for workers here.
func (c *DNSPacketConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.QueuePacketConn.Close()
		c.closeErr = c.transport.Close()
	})
	return c.closeErr
}

// dnsResponsePayload extracts the downstream payload of a DNS response, encoded
// into the RDATA of a TXT RR. It returns nil if the message doesn't pass format
// checks, or if the name in its Question entry is not a subdomain of domain.
func dnsResponsePayload(resp *dns.Message, domain dns.Name) []byte {
	if resp.Flags&0x8000 != 0x8000 {
		// QR != 1, this is not a response.
		return nil
	}
	if resp.Flags&0x000f != dns.RcodeNoError {
		return nil
	}

	if len(resp.Answer) != 1 {
		return nil
	}
	answer := resp.Answer[0]

	_, ok := answer.Name.TrimSuffix(domain)
	if !ok {
		// Not the name we are expecting.
		return nil
	}

	if answer.Type != dns.RRTypeTXT {
		// We only support TYPE == TXT.
		return nil
	}
	payload, err := dns.DecodeRDataTXT(answer.Data)
	if err != nil {
		return nil
	}

	return payload
}

// nextPacket reads the next length-prefixed packet from r. It returns a nil
// error only when a complete packet was read. It returns io.EOF only when there
// were 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when
// EOF occurs in the middle of an encoded packet.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	for {
		var n uint16
		err := binary.Read(r, binary.BigEndian, &n)
		if err != nil {
			// We may return a real io.EOF only here.
			return nil, err
		}
		p := make([]byte, n)
		_, err = io.ReadFull(r, p)
		// Here we must change io.EOF to io.ErrUnexpectedEOF.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return p, err
	}
}

// recvLoop repeatedly calls transport.ReadFrom to receive a DNS message,
// extracts its payload and breaks it into packets, and stores the packets in a
// queue to be returned from a future call to c.ReadFrom.
//
// Whenever we receive a DNS response containing at least one data packet, we
// send on c.pollChan to permit sendLoop to send an immediate polling queries.
// KCP itself will also send an ACK packet for incoming data, which is
// effectively a second poll. Therefore, each time we receive data, we send up
// to 2 polling queries (or 1 + f polling queries, if KCP only ACKs an f
// fraction of incoming data). We say "up to" because sendLoop will discard an
// empty polling query if it has an organic non-empty packet to send (this goes
// also for KCP's organic ACK packets).
//
// The intuition behind polling immediately after receiving is that if server
// has just had something to send, it may have more to send, and in order for
// the server to send anything, we must give it a query to respond to. The
// intuition behind polling *2 times* (or 1 + f times) is similar to TCP slow
// start: we want to maintain some number of queries "in flight", and the faster
// the server is sending, the higher that number should be. If we polled only
// once for each received packet, we would tend to have only one query in flight
// at a time, ping-pong style. The first polling query replaces the in-flight
// query that has just finished its duty in returning data to us; the second
// grows the effective in-flight window proportional to the rate at which
// data-carrying responses are being received. Compare to Eq. (2) of
// https://tools.ietf.org/html/rfc5681#section-3.1. The differences are that we
// count messages, not bytes, and we don't maintain an explicit window. If a
// response comes back without data, or if a query or response is dropped by the
// network, then we don't poll again, which decreases the effective in-flight
// window.
func (c *DNSPacketConn) recvLoop(transport net.PacketConn) error {
	for {
		var buf [4096]byte
		n, addr, err := transport.ReadFrom(buf[:])
		if err != nil {
			return err
		}

		if c.stats != nil {
			c.stats.replies.Add(1)
			c.stats.replyWireBytes.Add(uint64(n))
		}

		// Got a response. Try to parse it as a DNS message.
		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			if c.stats != nil {
				c.stats.parseErrors.Add(1)
			}
			log.Printf("MessageFromWireFormat: %v", err)
			continue
		}

		// Transaction matching is only a scheduling hint. DNSTT/KCP still
		// receives the original payload, even for an unmatched response.
		if c.pollWindow != nil && addr != nil && c.peer != nil &&
			addr.Network() == c.peer.Network() && addr.String() == c.peer.String() &&
			resp.Flags&0x8000 != 0 {
			if key, ok := messageQueryKey(&resp); ok {
				c.pollWindow.finish(key)
			}
		}

		payload := dnsResponsePayload(&resp, c.domain)

		// Pull out the packets contained in the payload.
		r := bytes.NewReader(payload)
		anyPacket := false
		var replyClass kcpPacketClass
		for {
			p, err := nextPacket(r)
			if err != nil {
				if err != io.EOF {
					replyClass |= kcpClassInvalid
				}
				break
			}
			anyPacket = true
			if c.stats != nil {
				c.stats.kcpReceivedBytes.Add(uint64(len(p)))
				replyClass |= c.stats.kcpReceiveWire.observe(p)
				c.stats.ackTiming.received(time.Now(), p)
			} else if c.pollMode==PollACKAware {
				replyClass |= classifyKCPPacket(p)
			}
			c.QueuePacketConn.QueueIncoming(p, addr)
		}

		// If the payload contained one or more packets, permit sendLoop
		// to poll immediately. ACKs on received data will effectively
		// serve as another stream of polls whose rate is proportional
		// to the rate of incoming packets.
		if c.stats != nil {
			c.stats.recordReplyComposition(replyClass, len(payload))
			if !anyPacket {
				c.stats.noPacketReplies.Add(1)
			}
		}
		if anyPacket {
			if c.pollMode==PollACKAware && c.pollWindow.suppressACKPoll(time.Now(),replyClass) {
				if c.stats!=nil { c.stats.ackPollSuppressed.Add(1) }
				continue
			}
			select {
			case c.pollChan <- struct{}{}:
			default:
			}
		}
	}
}

// chunks breaks p into non-empty subslices of at most n bytes, greedily so that
// only final subslice has length < n.
func chunks(p []byte, n int) [][]byte {
	var result [][]byte
	for len(p) > 0 {
		sz := len(p)
		if sz > n {
			sz = n
		}
		result = append(result, p[:sz])
		p = p[sz:]
	}
	return result
}

// send sends p as a single packet encoded into a DNS query, using
// transport.WriteTo(query, addr). The length of p must be less than 224 bytes.
//
// Here is an example of how a packet is encoded into a DNS name, using
//
//	p = "supercalifragilisticexpialidocious"
//	c.clientID = "CLIENTID"
//	domain = "t.example.com"
//
// as the input.
//
//  0. Start with the raw packet contents.
//
//     supercalifragilisticexpialidocious
//
//  1. Length-prefix the packet and add random padding. A length prefix L < 0xe0
//     means a data packet of L bytes. A length prefix L ≥ 0xe0 means padding
//     of L − 0xe0 bytes (not counting the length of the length prefix itself).
//
//     \xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  2. Prefix the ClientID.
//
//     CLIENTID\xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  3. Base32-encode, without padding and in lower case.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3djmrxwg2lpovzq
//
//  4. Break into labels of at most 63 octets.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq
//
//  5. Append the domain.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq.t.example.com
func (c *DNSPacketConn) send(transport net.PacketConn, p []byte, addr net.Addr) (time.Duration, error) {
	var decoded []byte
	{
		if len(p) >= 224 {
			return 0, fmt.Errorf("too long")
		}
		var buf bytes.Buffer
		// ClientID
		buf.Write(c.clientID[:])
		n := numPadding
		if len(p) == 0 {
			n = numPaddingForPoll
		}
		// Padding / cache inhibition
		buf.WriteByte(byte(224 + n))
		_, _ = io.CopyN(&buf, rand.Reader, int64(n))
		// Packet contents
		if len(p) > 0 {
			buf.WriteByte(byte(len(p)))
			buf.Write(p)
		}
		decoded = buf.Bytes()
	}

	encoded := make([]byte, base32Encoding.EncodedLen(len(decoded)))
	base32Encoding.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	labels := chunks(encoded, 63)
	labels = append(labels, c.domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return 0, err
	}

	var id uint16
	_ = binary.Read(rand.Reader, binary.BigEndian, &id)
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{
				Name:  name,
				Type:  dns.RRTypeTXT,
				Class: dns.ClassIN,
			},
		},
		// EDNS(0)
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: 4096, // requester's UDP payload size
				TTL:   0,    // extended RCODE and flags
				Data:  []byte{},
			},
		},
	}
	buf, err := query.WireFormat()
	if err != nil {
		return 0, err
	}

	var key resolverQueryKey
	tracked := false
	var beforeWrite func()
	if c.pollWindow != nil {
		if k, ok := messageQueryKey(query); ok {
			key = k
			beforeWrite = func() { tracked = c.pollWindow.start(time.Now(), key) }
		}
	}
	var written int
	var retry time.Duration
	if multi, ok := transport.(*multiUDPConn); ok {
		written, err, retry = multi.writeDNSQuery(buf, query, len(p) == 0, beforeWrite)
	} else {
		if beforeWrite != nil {
			beforeWrite()
		}
		written, err = transport.WriteTo(buf, addr)
	}
	if retry > 0 {
		return retry, nil
	}
	if c.stats != nil {
		c.stats.recordSend(len(p), written, err)
		if err == nil && len(p) > 0 {
			c.stats.kcpWire.observe(p)
			now:=time.Now()
			c.stats.ackTiming.sent(now,p)
			c.stats.queueTiming.sent(now,p)
		}
	}
	if err != nil && tracked {
		c.pollWindow.finish(key)
	}
	return 0, err
}

// sendLoop takes packets that have been written using c.WriteTo, and sends them
// on the network using send. It also does polling with empty packets when
// requested by pollChan or after a timeout.
func (c *DNSPacketConn) sendLoop(transport net.PacketConn, addr net.Addr) error {
	schedule := newPollSchedule(c.pollMode, time.Now())
	pollTimer := time.NewTimer(schedule.delay)
	defer pollTimer.Stop()
	outgoing := c.QueuePacketConn.OutgoingQueue(addr)
	multi, isMulti := transport.(*multiUDPConn)
	paced := isMulti && multi.isPaced()
	var retryPending, retryWasTimer bool
	for {
		select {
		case <-c.Done():
			return nil
		default:
		}
		var p []byte
		timerFired := false
		// Prioritize sending an actual data packet from outgoing. Only
		// consider a poll when outgoing is empty.
		select {
		case p = <-outgoing:
		default:
			select {
			case <-c.Done():
				return nil
			case p = <-outgoing:
			case <-c.pollChan:
			case <-pollTimer.C:
				timerFired = true
			}
		}

		// A deferred reactive poll is not a timer-driven idle poll.
		pollTimerExpired := timerFired && (!retryPending || retryWasTimer)
		retryPending = false
		if len(p) > 0 {
			if c.queueAge!=nil {
				c.queueAge.dequeue()
			}
			if c.stats!=nil {
				c.stats.queueTiming.dequeue(time.Now(),p)
			}
			// A data-carrying packet displaces one pending poll
			// opportunity, if any.
			select {
			case <-c.pollChan:
			default:
			}
		}

		if pollTimerExpired && c.pollMode == PollInFlight && c.pollWindow != nil {
			if delay := c.pollWindow.deferFor(time.Now()); delay > 0 {
				// Don't back off or create a new empty query yet: a fresh
				// outstanding request may already carry the downstream data.
				if c.stats != nil {
					c.stats.deferredPolls.Add(1)
				}
				pollTimer.Reset(delay)
				continue
			}
		}
		if !timerFired && !pollTimer.Stop() {
			// A legacy asynchronous timer may have a buffered tick.
			select {
			case <-pollTimer.C:
			default:
			}
		}
		if !paced {
			pollTimer.Reset(schedule.next(time.Now(), pollTimerExpired))
		}

		// Unlike in the server, in the client we assume that because
		// the data capacity of queries is so limited, it's not worth
		// trying to send more than one packet per query.
		select {
		case <-c.Done():
			return nil
		default:
		}
		retry, err := c.send(transport, p, addr)
		if len(p)>0 && c.queueAge!=nil {
			c.queueAge.finish()
		}
		if retry > 0 {
			// Don't hold the send loop waiting for an empty poll.
			// KCP packets may use the next query opportunity instead.
			retryPending, retryWasTimer = true, pollTimerExpired
			if c.stats != nil {
				c.stats.pacedPollDeferrals.Add(1)
			}
			pollTimer.Reset(retry)
			continue
		}
		if paced {
			// The idle clock starts at the actual send, not before a
			// potentially long wait for a pacing token.
			pollTimer.Reset(schedule.next(time.Now(), pollTimerExpired))
		}
		if err != nil {
			select {
			case <-c.Done():
				return nil
			default:
				log.Printf("send: %v", err)
			}
			continue
		}
	}
}
