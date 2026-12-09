package dnstt_client

import (
	"strings"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

const (
	resolverFeedbackTimeout = 3 * time.Second
	resolverSweepInterval   = 100 * time.Millisecond
	resolverCooldown        = 5 * time.Second
	resolverProbeInterval   = 2 * time.Second
	resolverMaxPending      = 4096
	resolverInitialLatency  = 500 * time.Millisecond
)

type resolverQueryKey struct {
	id   uint16
	name string
}

type resolverPendingKey struct {
	path int
	resolverQueryKey
}

func messageQueryKey(msg *dns.Message) (resolverQueryKey, bool) {
	if len(msg.Question) != 1 {
		return resolverQueryKey{}, false
	}
	q := msg.Question[0]
	if q.Type != dns.RRTypeTXT || q.Class != dns.ClassIN {
		return resolverQueryKey{}, false
	}
	return resolverQueryKey{msg.ID, strings.ToLower(q.Name.String())}, true
}

func resolverDNSKey(p []byte, response bool) (resolverQueryKey, bool) {
	msg, err := dns.MessageFromWireFormat(p)
	if err != nil || (msg.Flags&0x8000 != 0) != response {
		return resolverQueryKey{}, false
	}
	return messageQueryKey(&msg)
}

// A DNS error or malformed answer is not evidence that a resolver can
// carry this tunnel. Empty, correctly encoded TXT answers are successes.
// Keep the old boolean interface for existing callers and tests.
func resolverDNSReply(p []byte) (key resolverQueryKey, valid, usable bool) {
	key,valid,outcome:=classifyResolverReply(p)
	return key,valid,outcome==replyUsable
}

type resolverOutcome uint8

const (
	replyOther resolverOutcome = iota
	replyUsable
	replyServfail
	replyRefused
	replyNXDomain
	replyTruncated
	replyOtherRcode
	replyInvalidAnswer
	replyLocalWrite
	replyOutcomeCount
)

func classifyResolverReply(p []byte) (key resolverQueryKey, valid bool, outcome resolverOutcome) {
	msg, err := dns.MessageFromWireFormat(p)
	if err != nil || msg.Flags&0x8000 == 0 {
		return
	}
	key, valid = messageQueryKey(&msg)
	if !valid {
		return
	}
	// Prioritize truncation when TC and a nonzero RCODE coexist.
	if msg.Flags&0x0200 != 0 {
		return key,true,replyTruncated
	}
	switch msg.Rcode() {
	case 2: return key,true,replyServfail
	case 3: return key,true,replyNXDomain
	case 5: return key,true,replyRefused
	case dns.RcodeNoError:
	default: return key,true,replyOtherRcode
	}
	if len(msg.Answer)!=1 {
		return key,true,replyInvalidAnswer
	}
	a:=msg.Answer[0]
	if a.Type!=dns.RRTypeTXT || a.Class!=dns.ClassIN || strings.ToLower(a.Name.String())!=key.name {
		return key,true,replyInvalidAnswer
	}
	_,err=dns.DecodeRDataTXT(a.Data)
	if err!=nil {
		return key,true,replyInvalidAnswer
	}
	return key,true,replyUsable
}

type resolverObservation struct {
	sent time.Time
	poll bool
	rateEpoch uint64
	rateDeadline time.Time
	windowDeadline time.Time
	shadowEpoch uint64
	shadowDeadline time.Time
	continuousEpoch uint64
	continuousDeadline time.Time
	probeID uint64
}

type resolverPath struct {
	latency       time.Duration // reply latency for queries carrying KCP packets
	pollLatency   time.Duration // includes any server hold on empty polls
	success       float64
	inflight      int
	failures      int
	lastAttempt   time.Time
	lastSuccess   time.Time
	lastDataSuccess time.Time
	cooldownUntil time.Time
	attempts      uint64
	matchedOK     uint64
	matchedError  uint64
	outcomes [replyOutcomeCount]uint64
	unmatchedReplies uint64
	timeouts      uint64
	pacingRate    float64
	rateIncreases uint64
	rateDecreases uint64
	deliveryQPS float64
	startup bool
	dnsWindow int
	dnsBaseRTT time.Duration
	dnsBoundedWindow bool
	windowWaits uint64
	windowInflight int
	windowReleased uint64
	shadow shadowSummary
	continuous continuousSummary
}

// resolverScheduler is feedback for path selection, not KCP retransmission
// or a DNS congestion window. A timeout only affects future scheduling.
// It never drops a DNS payload or changes the wire format.
type resolverScheduler struct {
	mu        sync.Mutex
	paths     []resolverPath
	pending   map[resolverPendingKey]resolverObservation
	lastSweep time.Time
	next      int
	pacing    []resolverBucket
	autoRate  []autoRateController
	model []dnsPathModel
	modelWake chan struct{} // coalesced reply notifications to the sender
	shadow []shadowObserver // optional diagnostics only
	continuous []continuousRate
}

func newResolverScheduler(n int) *resolverScheduler {
	s := &resolverScheduler{
		paths:   make([]resolverPath, n),
		pending: make(map[resolverPendingKey]resolverObservation),
	}
	for i := range s.paths {
		s.paths[i].success = 1
	}
	return s
}

func (s *resolverScheduler) update(now time.Time, i int, q resolverObservation, usable bool) {
	p := &s.paths[i]
	if q.continuousEpoch != 0 || q.probeID != 0 {
		s.continuous[i].feedback(now,q,usable && now.Before(q.continuousDeadline))
	}
	if q.shadowEpoch != 0 {
		s.shadow[i].observe(now, q.shadowEpoch, usable && now.Before(q.shadowDeadline))
	}
	p.inflight--
	if !q.windowDeadline.IsZero() {
		p.windowInflight--
	}
	if len(s.autoRate) != 0 {
		ok := usable && (q.rateDeadline.IsZero() || now.Before(q.rateDeadline))
		if len(s.model) != 0 && ok && q.rateEpoch != 0 && q.rateEpoch == s.autoRate[i].epoch {
			s.autoRate[i].recordReplyTime(now)
		}
		s.autoRate[i].observe(q.rateEpoch, ok)
	}
	if usable {
		p.matchedOK++
		elapsed := now.Sub(q.sent)
		if len(s.model) != 0 {
			s.model[i].observeRTT(now, elapsed, q.poll)
		}
		p.lastSuccess = now
		p.success = 0.8*p.success + 0.2
		p.failures = 0
		p.cooldownUntil = time.Time{}
		latency := &p.latency
		if q.poll {
			latency = &p.pollLatency
		} else {
			p.lastDataSuccess = now
		}
		if *latency == 0 {
			*latency = max(elapsed, time.Millisecond)
		} else {
			*latency = (7 * *latency + max(elapsed, time.Millisecond)) / 8
		}
		return
	}
	p.success *= 0.8
	// Old requests may time out after the resolver has returned fresh
	// usable replies. Count the loss in the EWMA, but do not mistake it
	// for a consecutive outage of a demonstrably working path.
	if !p.lastSuccess.IsZero() && q.sent.Before(p.lastSuccess) {
		return
	}
	p.failures++
	if p.failures >= 3 {
		p.cooldownUntil = now.Add(resolverCooldown)
	}
}

func (s *resolverScheduler) expire(now time.Time) {
	if now.Sub(s.lastSweep) < resolverSweepInterval {
		return
	}
	s.lastSweep = now
	for key, q := range s.pending {
		if now.Sub(q.sent) >= resolverFeedbackTimeout {
			delete(s.pending, key)
			s.paths[key.path].timeouts++
			s.update(now, key.path, q, false)
		} else {
			changed := false
			if (q.continuousEpoch != 0 || q.probeID != 0) && !now.Before(q.continuousDeadline) {
				s.continuous[key.path].feedback(now,q,false)
				q.continuousEpoch = 0
				q.probeID = 0
				changed = true
			}
			if q.shadowEpoch != 0 && !now.Before(q.shadowDeadline) {
				s.shadow[key.path].observe(now, q.shadowEpoch, false)
				q.shadowEpoch = 0
				changed = true
			}
			if q.rateEpoch != 0 && !q.rateDeadline.IsZero() && !now.Before(q.rateDeadline) {
				// Early pacing observation only: preserve the DNS record.
				s.autoRate[key.path].observe(q.rateEpoch, false)
				q.rateEpoch = 0
				changed = true
			}
			if !q.windowDeadline.IsZero() && !now.Before(q.windowDeadline) {
				// Release admission credit, not the transaction itself.
				// A later reply still reaches KCP and path feedback.
				s.paths[key.path].windowInflight--
				s.paths[key.path].windowReleased++
				q.windowDeadline = time.Time{}
				changed = true
			}
			if changed {
				s.pending[key] = q
			}
		}
	}
}

// choose prefers the earliest predicted useful answer while maintaining
// exploration of idle paths. No path is permanently blacklisted.
func (s *resolverScheduler) choose(now time.Time, poll bool) int {
	return s.chooseAvailable(now, poll, nil)
}

func (s *resolverScheduler) chooseAvailable(now time.Time, poll bool, available func(int) bool) int {
	n := len(s.paths)
	// Once a working path exists, keep at most one outstanding probe on
	// an unverified or recovering path. If nothing is verified, allow all
	// paths to make progress so bootstrap cannot get stuck.
	verified := false
	for i := range s.paths {
		p := &s.paths[i]
		if !p.lastSuccess.IsZero() && p.failures < 3 && !now.Before(p.cooldownUntil) {
			verified = true
			break
		}
	}
	best := -1
	var bestScore float64
	hasUsable := false
	for offset := 0; offset < n; offset++ {
		i := (s.next + offset) % n
		p := &s.paths[i]
		if now.Before(p.cooldownUntil) {
			continue
		}
		hasUsable = true
		if verified && (p.lastSuccess.IsZero() || p.failures >= 3) && p.inflight > 0 {
			continue
		}
		if available != nil && !available(i) {
			continue
		}
		if p.inflight == 0 && (p.lastAttempt.IsZero() || now.Sub(p.lastAttempt) >= resolverProbeInterval) {
			return i
		}
		latency := p.latency
		if poll && p.pollLatency != 0 {
			latency = p.pollLatency
		}
		if latency == 0 {
			latency = resolverInitialLatency
		}
		score := float64(latency) * (1 + float64(p.inflight)/8) / max(p.success, 0.2)
		if best < 0 || score < bestScore {
			best, bestScore = i, score
		}
	}
	if best < 0 && !hasUsable {
		// All paths are cooling down. Continue to send via an available
		// path whose cooldown ends first, rotating ties.
		for offset := 0; offset < n; offset++ {
			i := (s.next + offset) % n
			if available != nil && !available(i) {
				continue
			}
			if best < 0 || s.paths[i].cooldownUntil.Before(s.paths[best].cooldownUntil) {
				best = i
			}
		}
	}
	return best
}

func (s *resolverScheduler) start(now time.Time, query resolverQueryKey, valid, poll bool) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(now)
	return s.recordStart(now, s.choose(now, poll), query, valid, poll)
}

// recordStart is called under the scheduler lock after a path is selected.
func (s *resolverScheduler) recordStart(now time.Time, i int, query resolverQueryKey, valid, poll bool) (int, bool) {
	s.next = (i + 1) % len(s.paths)
	s.paths[i].lastAttempt = now
	s.paths[i].attempts++
	if !valid || len(s.pending) >= resolverMaxPending {
		return i, false
	}
	key := resolverPendingKey{i, query}
	if _, ok := s.pending[key]; ok {
		return i, false
	}
	q := resolverObservation{sent: now, poll: poll}
	if len(s.autoRate) != 0 {
		q.rateEpoch = s.autoRate[i].record(now)
		if q.rateEpoch != 0 && s.autoRate[i].delivery {
			q.rateDeadline = autoFeedbackDeadline(now, &s.paths[i], poll)
		}
	}
	if len(s.continuous) != 0 {
		q.continuousEpoch = s.continuous[i].record(now, s.pacing[i].rate)
		q.continuousDeadline = autoFeedbackDeadline(now, &s.paths[i], poll)
	}
	if len(s.shadow) != 0 {
		q.shadowEpoch = s.shadow[i].record(now, s.pacing[i].rate, q.rateEpoch == 0)
		q.shadowDeadline = now.Add(resolverFeedbackTimeout)
		if s.autoRate[i].delivery {
			q.shadowDeadline = autoFeedbackDeadline(now, &s.paths[i], poll)
		}
	}
	if len(s.model) != 0 && s.model[i].earlyRelease {
		q.windowDeadline = autoFeedbackDeadline(now, &s.paths[i], poll)
		s.paths[i].windowInflight++
	}
	s.pending[key] = q
	s.paths[i].inflight++
	return i, true
}

func (s *resolverScheduler) finish(now time.Time, i int, query resolverQueryKey, usable bool) {
	outcome:=replyOther
	if usable { outcome=replyUsable }
	s.finishOutcome(now,i,query,outcome)
}

func (s *resolverScheduler) finishOutcome(now time.Time,i int,query resolverQueryKey,outcome resolverOutcome) {
	usable:=outcome==replyUsable
	s.mu.Lock()
	defer s.mu.Unlock()
	key := resolverPendingKey{i, query}
	if q, ok := s.pending[key]; ok {
		delete(s.pending, key)
		s.paths[i].outcomes[outcome]++
		if !usable {
			s.paths[i].matchedError++
		}
		s.update(now, i, q, usable)
		if s.modelWake != nil {
			select {
			case s.modelWake <- struct{}{}:
			default:
			}
		}
	} else if outcome!=replyLocalWrite {
		s.paths[i].unmatchedReplies++
	}
}

func (s *resolverScheduler) snapshot(now time.Time) []resolverPath {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(now)
	return s.copyPathsLocked()
}

// peekPaths is read-only: periodic diagnostics must not change the
// timing of resolver expiry or the automatic rate controller.
func (s *resolverScheduler) peekPaths() []resolverPath {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.copyPathsLocked()
}

func (s *resolverScheduler) copyPathsLocked() []resolverPath {
	paths := append([]resolverPath(nil), s.paths...)
	for i := range s.pacing {
		paths[i].pacingRate = s.pacing[i].rate
		if len(s.autoRate) != 0 {
			paths[i].rateIncreases = s.autoRate[i].increases
			paths[i].rateDecreases = s.autoRate[i].decreases
			paths[i].deliveryQPS = s.autoRate[i].deliveryQPS
			paths[i].startup = s.autoRate[i].startup
		}
		if len(s.model) != 0 {
			paths[i].dnsWindow = s.model[i].window(s.pacing[i].rate)
			paths[i].dnsBoundedWindow=s.model[i].boundedWindow
			paths[i].dnsBaseRTT=s.model[i].baseRTT.minimum()
			paths[i].windowWaits = s.model[i].waits
			if !s.model[i].earlyRelease {
				paths[i].windowInflight = paths[i].inflight
			}
		}
	}
	for i := range s.continuous {
		c := &s.continuous[i]
		paths[i].continuous = c.summary
		paths[i].rateIncreases = c.summary.increases
		paths[i].rateDecreases = c.summary.decreases
		paths[i].deliveryQPS = c.summary.delivery
	}
	for i := range s.shadow {
		paths[i].shadow = s.shadow[i].summary
	}
	return paths
}
