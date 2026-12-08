package dnstt_client

import (
	"log"
	"sync/atomic"
	"time"
)

// Counters describe DNS and KCP wire traffic, NOT application goodput.
// They contain no query names, payloads, keys or resolver addresses.
type udpSessionStats struct {
	started          time.Time
	dataQueries      atomic.Uint64
	emptyQueries     atomic.Uint64
	writeErrors      atomic.Uint64
	queryWireBytes   atomic.Uint64
	replies          atomic.Uint64
	replyWireBytes   atomic.Uint64
	parseErrors      atomic.Uint64
	noPacketReplies  atomic.Uint64
	kcpSentBytes     atomic.Uint64
	kcpReceivedBytes atomic.Uint64
	deferredPolls    atomic.Uint64
	pacedPollDeferrals atomic.Uint64
}

func (s *udpSessionStats) recordSend(packetLen, written int, err error) {
	if packetLen == 0 {
		s.emptyQueries.Add(1)
	} else {
		s.dataQueries.Add(1)
	}
	s.queryWireBytes.Add(uint64(written))
	if err != nil {
		s.writeErrors.Add(1)
	} else {
		s.kcpSentBytes.Add(uint64(packetLen))
	}
}

// Called by the owning SOCKS handler, never by a DNS worker. Stop both
// workers before reporting, so the session totals cannot change afterward.
func (c *DNSPacketConn) logUDPStats() {
	if c.stats == nil {
		return
	}
	_ = c.Close()
	c.workers.Wait()
	s := c.stats
	log.Printf("udp-stats duration=%s data_queries=%d empty_queries=%d write_errors=%d query_wire_bytes=%d replies=%d reply_wire_bytes=%d parse_errors=%d no_packet_replies=%d kcp_sent_bytes=%d kcp_received_bytes=%d deferred_poll_checks=%d paced_poll_deferrals=%d",
		time.Since(s.started).Round(time.Millisecond), s.dataQueries.Load(), s.emptyQueries.Load(), s.writeErrors.Load(),
		s.queryWireBytes.Load(), s.replies.Load(), s.replyWireBytes.Load(), s.parseErrors.Load(), s.noPacketReplies.Load(),
		s.kcpSentBytes.Load(), s.kcpReceivedBytes.Load(), s.deferredPolls.Load(), s.pacedPollDeferrals.Load())
	if multi, ok := c.transport.(*multiUDPConn); ok && multi.adaptive != nil {
		for i, p := range multi.adaptive.snapshot(time.Now()) {
			log.Printf("udp-stats resolver_index=%d attempts=%d usable_replies=%d unsuccessful=%d feedback_timeouts=%d pending=%d data_reply_ewma=%s poll_reply_ewma=%s pacing_qps=%.1f rate_increases=%d rate_decreases=%d",
				i+1, p.attempts, p.matchedOK, p.matchedError, p.timeouts, p.inflight,
				p.latency.Round(time.Millisecond), p.pollLatency.Round(time.Millisecond), p.pacingRate, p.rateIncreases, p.rateDecreases)
		}
	}
}
