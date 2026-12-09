package dnstt_client

import "time"

const shadowSlots = 8

type shadowSummary struct {
	sent, legacyGap, completed, failed, cohorts, overflow uint64
	delivery, sampleRate float64
	lastEpoch uint64
}

type shadowCohort struct {
	epoch uint64
	started time.Time
	rate float64
	sent, completed, successes int
	firstReply, lastReply time.Time
}

// shadowObserver runs under the scheduler lock. It does not participate
// in admission or rate decisions. One-second send cohorts may overlap
// in their feedback lifetimes. No query names or payloads are retained.
type shadowObserver struct {
	epoch uint64
	slots [shadowSlots]shadowCohort
	summary shadowSummary
}

func (s *shadowObserver) collect(now time.Time) {
	for i := range s.slots {
		c := &s.slots[i]
		if c.epoch == 0 || c.completed != c.sent || now.Sub(c.started) < time.Second {
			continue
		}
		s.summary.cohorts++
		if c.successes >= 2 && c.epoch > s.summary.lastEpoch {
			s.summary.lastEpoch = c.epoch
			s.summary.sampleRate = c.rate
			s.summary.delivery = cohortDeliveryRate(c.successes, c.firstReply, c.lastReply, c.rate)
		}
		*c = shadowCohort{}
	}
}

func (s *shadowObserver) record(now time.Time, rate float64, legacyGap bool) uint64 {
	s.collect(now)
	c := &s.slots[s.epoch%shadowSlots]
	if c.epoch == 0 || now.Sub(c.started) >= time.Second {
		next := s.epoch+1
		c = &s.slots[next%shadowSlots]
		if c.epoch != 0 {
			s.summary.overflow++
			return 0
		}
		s.epoch = next
		*c = shadowCohort{epoch: next, started: now, rate: rate}
	}
	c.sent++
	s.summary.sent++
	if legacyGap {
		s.summary.legacyGap++
	}
	return c.epoch
}

func (s *shadowObserver) observe(now time.Time, epoch uint64, usable bool) {
	c := &s.slots[epoch%shadowSlots]
	if epoch == 0 || c.epoch != epoch || c.completed >= c.sent {
		return
	}
	c.completed++
	s.summary.completed++
	if usable {
		c.successes++
		if c.firstReply.IsZero() {
			c.firstReply = now
		}
		c.lastReply = now
	} else {
		s.summary.failed++
	}
	s.collect(now)
}

func (s *resolverScheduler) enableShadow() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.autoRate) != 0 && len(s.shadow) == 0 {
		s.shadow = make([]shadowObserver, len(s.paths))
	}
}
