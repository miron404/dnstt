package dnstt_client

import (
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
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
	ackPollSuppressed atomic.Uint64
	kcpWire kcpWireStats
	kcpReceiveWire kcpWireStats
	ackTiming ackTimingStats
	queueTiming queueTimingStats
	decodedTXTBytes atomic.Uint64
	replyClasses [6]atomic.Uint64
	kcpWindow atomic.Int32
	kcpWindowIncreases atomic.Uint64
	kcpWindowDecreases atomic.Uint64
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
	log.Printf("udp-stats duration=%s data_queries=%d empty_queries=%d write_errors=%d query_wire_bytes=%d replies=%d reply_wire_bytes=%d parse_errors=%d no_packet_replies=%d kcp_sent_bytes=%d kcp_received_bytes=%d deferred_poll_checks=%d paced_poll_deferrals=%d ack_poll_suppressed=%d",
		time.Since(s.started).Round(time.Millisecond), s.dataQueries.Load(), s.emptyQueries.Load(), s.writeErrors.Load(),
		s.queryWireBytes.Load(), s.replies.Load(), s.replyWireBytes.Load(), s.parseErrors.Load(), s.noPacketReplies.Load(),
		s.kcpSentBytes.Load(), s.kcpReceivedBytes.Load(), s.deferredPolls.Load(), s.pacedPollDeferrals.Load(), s.ackPollSuppressed.Load())
	in, out := c.QueuePacketConn.QueueDrops()
	_, peak := c.OutgoingQueueDepth(c.peer)
	log.Printf("udp-stats local_incoming_queue_drops=%d local_outgoing_queue_drops=%d queue_peak=%d", in, out, peak)
	log.Printf("udp-stats kcp_push_segments=%d kcp_repeated_push=%d kcp_ack_segments=%d kcp_ack_only_queries=%d kcp_wire_parse_errors=%d",
		s.kcpWire.push.Load(), s.kcpWire.repeated.Load(), s.kcpWire.ack.Load(), s.kcpWire.ackOnly.Load(), s.kcpWire.invalid.Load())
	s.logReplyComposition("")
	s.logACKTiming("")
	s.logQueueTiming("")
	c.logQueueAge("")
	log.Printf("udp-stats kcp_send_window=%d kcp_window_increases=%d kcp_window_decreases=%d", s.kcpWindow.Load(), s.kcpWindowIncreases.Load(), s.kcpWindowDecreases.Load())
	if multi, ok := c.transport.(*multiUDPConn); ok && multi.adaptive != nil {
		if multi.isPaced() {
			log.Printf("udp-stats paced_waits=%d paced_wait_total=%s paced_wait_max=%s", multi.pacedWaits.Load(), time.Duration(multi.pacedWaitNanos.Load()).Round(time.Millisecond), time.Duration(multi.pacedMaxWaitNanos.Load()).Round(time.Millisecond))
		}
		for i, p := range multi.adaptive.snapshot(time.Now()) {
			log.Printf("udp-stats resolver_index=%d attempts=%d usable_replies=%d unsuccessful=%d feedback_timeouts=%d pending=%d data_reply_ewma=%s poll_reply_ewma=%s pacing_qps=%.1f rate_increases=%d rate_decreases=%d delivery_qps=%.2f dns_window=%d dns_window_waits=%d startup=%t dns_window_inflight=%d dns_window_released=%d",
				i+1, p.attempts, p.matchedOK, p.matchedError, p.timeouts, p.inflight,
				p.latency.Round(time.Millisecond), p.pollLatency.Round(time.Millisecond), p.pacingRate, p.rateIncreases, p.rateDecreases, p.deliveryQPS, p.dnsWindow, p.windowWaits, p.startup, p.windowInflight, p.windowReleased)
			logBoundedWindow(i+1,p,"")
			logResolverOutcomes(i+1,p,"")
			logShadow(i+1, p.shadow, "")
			logContinuous(i+1, p.continuous, "")
		}
	}
}

// startUDPSampling reports cumulative counters plus a short-interval delta.
// The returned stop function waits for the sampler, so it cannot outlive
// the SOCKS handler. No addresses, domain names or query contents are logged.
func (c *DNSPacketConn) startUDPSampling(conn *kcp.UDPSession, interval time.Duration) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		last := time.Now()
		var previousQueries, previousReplies uint64
		s := c.stats
		previousQueries = s.dataQueries.Load() + s.emptyQueries.Load()
		previousReplies = s.replies.Load()
		for {
			select {
			case <-stop:
				return
			case <-c.Done():
				return
			case <-ticker.C:
				now := time.Now()
				queries := s.dataQueries.Load() + s.emptyQueries.Load()
				replies := s.replies.Load()
				elapsed := now.Sub(last).Seconds()
				in, out := c.QueueDrops()
				depth, peak := c.OutgoingQueueDepth(c.peer)
				log.Printf("udp-stats sample=1 session=%08x elapsed=%s interval=%.3f query_qps=%.2f reply_qps=%.2f data_queries=%d empty_queries=%d replies=%d kcp_sent_bytes=%d kcp_received_bytes=%d local_incoming_queue_drops=%d local_outgoing_queue_drops=%d queue_depth=%d queue_peak=%d kcp_send_window=%d kcp_srtt_ms=%d kcp_rto_ms=%d kcp_push_segments=%d kcp_repeated_push=%d kcp_ack_segments=%d kcp_ack_only_queries=%d ack_poll_suppressed=%d",
					conn.GetConv(), now.Sub(s.started).Round(time.Millisecond), elapsed, float64(queries-previousQueries)/elapsed, float64(replies-previousReplies)/elapsed,
					s.dataQueries.Load(), s.emptyQueries.Load(), replies, s.kcpSentBytes.Load(), s.kcpReceivedBytes.Load(),
					in, out, depth, peak, s.kcpWindow.Load(), conn.GetSRTT(), conn.GetRTO(), s.kcpWire.push.Load(), s.kcpWire.repeated.Load(), s.kcpWire.ack.Load(), s.kcpWire.ackOnly.Load(), s.ackPollSuppressed.Load())
				if multi, ok := c.transport.(*multiUDPConn); ok && multi.adaptive != nil {
					for i, p := range multi.adaptive.peekPaths() {
						log.Printf("udp-stats sample=1 session=%08x elapsed=%s resolver_index=%d attempts=%d usable_replies=%d unsuccessful=%d feedback_timeouts=%d pending=%d pacing_qps=%.1f data_reply_ewma=%s poll_reply_ewma=%s delivery_qps=%.2f dns_window=%d dns_window_waits=%d startup=%t dns_window_inflight=%d dns_window_released=%d",
							conn.GetConv(), now.Sub(s.started).Round(time.Millisecond), i+1, p.attempts, p.matchedOK, p.matchedError, p.timeouts, p.inflight, p.pacingRate,
							p.latency.Round(time.Millisecond), p.pollLatency.Round(time.Millisecond), p.deliveryQPS, p.dnsWindow, p.windowWaits, p.startup, p.windowInflight, p.windowReleased)
						prefix := fmt.Sprintf("sample=1 session=%08x elapsed=%s ", conn.GetConv(), now.Sub(s.started).Round(time.Millisecond))
						logBoundedWindow(i+1,p,prefix)
						logResolverOutcomes(i+1,p,prefix)
						logShadow(i+1, p.shadow, prefix)
						logContinuous(i+1, p.continuous, prefix)
					}
				}
				prefix := fmt.Sprintf("sample=1 session=%08x elapsed=%s ",conn.GetConv(),now.Sub(s.started).Round(time.Millisecond))
				s.logReplyComposition(prefix)
				s.logACKTiming(prefix)
				s.logQueueTiming(prefix)
				c.logQueueAge(prefix)
				last, previousQueries, previousReplies = now, queries, replies
			}
		}
	}()
	return func() { close(stop); <-done }
}

func logShadow(index int, s shadowSummary, prefix string) {
	if s.sent == 0 {
		return
	}
	log.Printf("udp-stats %sshadow_resolver_index=%d shadow_sent=%d shadow_legacy_epoch_zero=%d shadow_completed=%d shadow_failed=%d shadow_cohorts=%d shadow_delivery_qps=%.2f shadow_sample_rate=%.1f shadow_overflow=%d",
		prefix, index, s.sent, s.legacyGap, s.completed, s.failed, s.cohorts, s.delivery, s.sampleRate, s.overflow)
}

func (s *udpSessionStats) recordReplyComposition(class kcpPacketClass, txtLen int) {
	s.decodedTXTBytes.Add(uint64(txtLen))
	var index int
	switch {
	case class & kcpClassInvalid != 0:
		index = 5
	case class == 0:
		index = 0
	case class == kcpClassPush:
		index = 1
	case class & kcpClassPush != 0:
		index = 2
	case class == kcpClassAck:
		index = 3
	default:
		index = 4
	}
	s.replyClasses[index].Add(1)
}

func (s *udpSessionStats) logReplyComposition(prefix string) {
	log.Printf("udp-stats %sreply_no_kcp=%d reply_push_only=%d reply_mixed_push=%d reply_ack_only=%d reply_control=%d reply_invalid_kcp=%d decoded_txt_bytes=%d unique_uplink_push_bytes=%d unique_downlink_push_bytes=%d downlink_repeated_push=%d",
		prefix,s.replyClasses[0].Load(),s.replyClasses[1].Load(),s.replyClasses[2].Load(),s.replyClasses[3].Load(),s.replyClasses[4].Load(),s.replyClasses[5].Load(),s.decodedTXTBytes.Load(),s.kcpWire.uniquePushBytes.Load(),s.kcpReceiveWire.uniquePushBytes.Load(),s.kcpReceiveWire.repeated.Load())
}

func logContinuous(index int, s continuousSummary, prefix string) {
	if s.sent == 0 {
		return
	}
	log.Printf("udp-stats %scontinuous_resolver_index=%d continuous_sent=%d continuous_completed=%d continuous_failed=%d continuous_cohorts=%d continuous_stale=%d continuous_overflow=%d continuous_delivery_qps=%.2f probe_sent=%d probe_accepted=%d probe_rejected=%d",
		prefix,index,s.sent,s.completed,s.failed,s.cohorts,s.stale,s.overflow,s.delivery,s.probeSent,s.probeAccepted,s.probeRejected)
}

func (s *udpSessionStats) logACKTiming(prefix string) {
	a:=s.ackTiming.snapshot()
	log.Printf("udp-stats %sack_timing_samples=%d ack_timing_unmatched=%d ack_timing_repeat=%d ack_timing_total_us=%d ack_timing_max_us=%d ack_timing_over_50ms=%d ack_timing_over_200ms=%d",
		prefix,a.samples,a.unmatched,a.repeat,a.total.Microseconds(),a.max.Microseconds(),a.over50,a.over200)
}

func (s *udpSessionStats) logQueueTiming(prefix string) {
	a:=s.queueTiming.snapshot()
	log.Printf("udp-stats %squeue_timing_samples=%d queue_timing_unmatched=%d queue_timing_overflow=%d queue_timing_total_us=%d queue_timing_max_us=%d queue_ack_samples=%d queue_ack_total_us=%d queue_ack_max_us=%d queue_push_samples=%d queue_push_total_us=%d queue_push_max_us=%d dns_send_samples=%d dns_send_total_us=%d dns_send_max_us=%d kcp_output_push=%d kcp_output_repeat_before_udp=%d kcp_output_repeat_after_udp=%d kcp_output_history_evictions=%d",
		prefix,a.all.count,a.unmatched,a.overflow,a.all.total.Microseconds(),a.all.max.Microseconds(),a.ack.count,a.ack.total.Microseconds(),a.ack.max.Microseconds(),a.push.count,a.push.total.Microseconds(),a.push.max.Microseconds(),a.send.count,a.send.total.Microseconds(),a.send.max.Microseconds(),a.outputPush,a.repeatBefore,a.repeatAfter,a.evictions)
}

func (c *DNSPacketConn) logQueueAge(prefix string) {
	if c.queueAge==nil { return }
	age,count,valid:=c.queueAge.sample(time.Now())
	log.Printf("udp-stats %squeue_age_valid=%t queue_age_us=%d queue_age_count=%d",prefix,valid,age.Microseconds(),count)
}

func logResolverOutcomes(index int,p resolverPath,prefix string) {
	o:=p.outcomes
	log.Printf("udp-stats %sdns_outcome_resolver_index=%d dns_servfail=%d dns_refused=%d dns_nxdomain=%d dns_truncated=%d dns_other_rcode=%d dns_invalid_answer=%d dns_local_write=%d dns_other_failure=%d dns_unmatched_replies=%d",
		prefix,index,o[replyServfail],o[replyRefused],o[replyNXDomain],o[replyTruncated],o[replyOtherRcode],o[replyInvalidAnswer],o[replyLocalWrite],o[replyOther],p.unmatchedReplies)
}

func logBoundedWindow(index int,p resolverPath,prefix string) {
	if !p.dnsBoundedWindow { return }
	log.Printf("udp-stats %sdns_bounded_resolver_index=%d dns_base_reply_ms=%.3f dns_bounded_window=%d",prefix,index,float64(p.dnsBaseRTT)/float64(time.Millisecond),p.dnsWindow)
}
