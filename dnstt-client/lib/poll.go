package dnstt_client

import (
	"fmt"
	"sync"
	"time"
)

// PollMode controls timer-driven idle polling. The response-triggered
// polling mechanism and preference for outgoing KCP data are unchanged.
type PollMode string

const (
	PollLegacy     PollMode = "legacy"
	PollWarm       PollMode = "warm"
	PollResponsive PollMode = "responsive"
	PollInFlight   PollMode = "inflight"
	PollACKAware PollMode = "ack-aware"

	warmPollDelay = time.Second
	warmPeriod    = 10 * time.Second
)

func ParsePollMode(value string) (PollMode, error) {
	switch mode := PollMode(value); mode {
	case PollLegacy, PollWarm, PollResponsive, PollInFlight, PollACKAware:
		return mode, nil
	default:
		return PollLegacy, fmt.Errorf("unknown polling profile %q (use legacy, warm, responsive, inflight or ack-aware)", value)
	}
}

// pollSchedule belongs exclusively to sendLoop. A timer-driven empty poll
// must not extend the warm period: otherwise idle sessions never cool down.
type pollSchedule struct {
	mode         PollMode
	delay        time.Duration
	lastActivity time.Time
}

func newPollSchedule(mode PollMode, now time.Time) pollSchedule {
	return pollSchedule{mode: mode, delay: initPollDelay, lastActivity: now}
}

func (s *pollSchedule) next(now time.Time, timerExpired bool) time.Duration {
	if !timerExpired {
		s.lastActivity = now
		s.delay = initPollDelay
		return s.delay
	}
	limit := maxPollDelay
	if s.mode == PollResponsive || ((s.mode == PollWarm || s.mode == PollInFlight || s.mode == PollACKAware) && now.Sub(s.lastActivity) < warmPeriod) {
		limit = warmPollDelay
	}
	s.delay = min(time.Duration(float64(s.delay)*pollDelayMultiplier), limit)
	return s.delay
}

const (
	// A conventional DNSTT server can hold an otherwise empty response for
	// one second. This is a conservative freshness bound, not a measured RTT.
	pollFreshness  = time.Second
	pollRecheck    = 250 * time.Millisecond
	pollMaxPending = 1024
)

// pollWindow observes unanswered DNS transactions. It is not a congestion
// window and does not limit organic KCP or response-triggered sends.
type pollWindow struct {
	mu      sync.Mutex
	pending map[resolverQueryKey]time.Time
}

func newPollWindow() *pollWindow {
	return &pollWindow{pending: make(map[resolverQueryKey]time.Time)}
}

func (w *pollWindow) prune(now time.Time) {
	for key, sent := range w.pending {
		if now.Sub(sent) >= pollFreshness {
			delete(w.pending, key)
		}
	}
}

func (w *pollWindow) start(now time.Time, key resolverQueryKey) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) >= pollMaxPending {
		w.prune(now)
		if len(w.pending) >= pollMaxPending {
			return false
		}
	}
	if _, ok := w.pending[key]; ok {
		return false
	}
	w.pending[key] = now
	return true
}

func (w *pollWindow) finish(key resolverQueryKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.pending, key)
}

// deferFor returns a short bounded postponement when there is a fresh
// outstanding query. A lost query stops suppressing timer-driven polls after
// at most pollFreshness. A completed query stops suppressing them immediately.
func (w *pollWindow) deferFor(now time.Time) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune(now)
	var remaining time.Duration
	for _, sent := range w.pending {
		remaining = max(remaining, pollFreshness-now.Sub(sent))
	}
	return min(remaining, pollRecheck)
}

// Pure ACK replies can already be followed by KCP data sends, and a
// fresh outstanding DNS query is another opportunity to receive data.
// Retain reactive polling for PUSH, mixed, control and unknown packets.
// This is a conservative suppression experiment, not a receive window.
func (w *pollWindow) suppressACKPoll(now time.Time, class kcpPacketClass) bool {
	return class==kcpClassAck && w.deferFor(now)>0
}

func classifyKCPPacket(p []byte) kcpPacketClass {
	var class kcpPacketClass
	if !walkKCPSegments(p,func(cmd byte,conv,seq,length uint32) {
		switch cmd {
		case kcpCmdPush: class|=kcpClassPush
		case kcpCmdAck: class|=kcpClassAck
		default: class|=kcpClassControl
		}
	}) {
		return kcpClassInvalid
	}
	return class
}
