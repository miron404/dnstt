package dnstt_client

import (
	"math"
	"time"
)

const continuousSlots = 8

type continuousSummary struct {
	sent, completed, failed, cohorts, stale, overflow uint64
	increases, decreases uint64
	delivery float64
	probeSent, probeAccepted, probeRejected uint64
}

type continuousCohort struct {
	epoch, generation uint64
	started time.Time
	rate float64
	sent, completed, successes int
	firstReply, lastReply time.Time
}

// Unlike the legacy controller, every tracked attempt is sampled even
// while an earlier cohort is waiting for its feedback deadline. Cohorts
// are consumed in send order; after a rate change, older generations
// remain observable but cannot apply a second change to the new rate.
type continuousRate struct {
	epoch, next, generation uint64
	slots [continuousSlots]continuousCohort
	summary continuousSummary
	probe rateProbe
}

func (c *continuousRate) record(now time.Time, rate float64) uint64 {
	current := &c.slots[c.epoch%continuousSlots]
	if current.epoch == 0 || current.generation != c.generation || now.Sub(current.started) >= time.Second {
		next := c.epoch+1
		current = &c.slots[next%continuousSlots]
		if current.epoch != 0 {
			c.summary.overflow++
			return 0
		}
		c.epoch = next
		if c.next == 0 {
			c.next = next
		}
		*current = continuousCohort{epoch:next,generation:c.generation,started:now,rate:rate}
	}
	current.sent++
	c.summary.sent++
	return current.epoch
}

func (c *continuousRate) observe(now time.Time, epoch uint64, usable bool) {
	s := &c.slots[epoch%continuousSlots]
	if epoch == 0 || s.epoch != epoch || s.completed >= s.sent {
		return
	}
	s.completed++
	c.summary.completed++
	if usable {
		s.successes++
		if s.firstReply.IsZero() {
			s.firstReply = now
		}
		s.lastReply = now
	} else {
		c.summary.failed++
	}
}

func (c *continuousRate) setRate(b *resolverBucket, rate float64) {
	if rate == b.rate {
		return
	}
	if rate > b.rate {
		c.summary.increases++
	} else {
		c.summary.decreases++
	}
	c.generation++
	c.probe.rateChanged()
	b.rate = rate
	b.burst = min(rate,8)
	b.tokens = min(b.tokens,b.burst)
}

func (c *continuousRate) adjust(now time.Time, b *resolverBucket) {
	for c.next != 0 && c.next <= c.epoch {
		s := &c.slots[c.next%continuousSlots]
		if s.epoch != c.next || s.completed != s.sent || now.Sub(s.started) < time.Second {
			return
		}
		c.summary.cohorts++
		delivery := cohortDeliveryRate(s.successes,s.firstReply,s.lastReply,s.rate)
		c.summary.delivery = delivery
		// Generation changes invalidate delayed control decisions, not
		// their statistics. Also avoid rate growth on old idle evidence.
		if s.generation != c.generation || s.rate != b.rate || now.Sub(s.started)>5*time.Second {
			c.summary.stale++
		} else if s.sent >= min(autoMinSamples,int(math.Ceil(0.75*s.rate))) {
			loss := float64(s.sent-s.successes)/float64(s.sent)
			saturated := float64(s.sent)>=0.75*s.rate
			rate := b.rate
			switch {
			case loss>=0.15:
				rate = math.Floor(rate*0.7)
				if saturated && loss>=0.25 {
					rate = min(rate,math.Ceil(delivery*1.1))
				}
				rate = max(autoMinQPS,rate)
			case loss<=0.05 && saturated && delivery>=0.70*rate:
				rate = min(autoMaxQPS,max(rate+4,math.Ceil(rate*1.25)))
			case loss<=0.10 && saturated && delivery>=0.65*rate:
				rate = min(autoMaxQPS,max(rate+2,math.Ceil(rate*1.10)))
			}
			if !c.probe.active || rate < b.rate {
				c.setRate(b,rate)
			}
		}
		*s = continuousCohort{}
		c.next++
	}
}

func (s *resolverScheduler) configureContinuousPacing(now time.Time) {
	s.configureModelPacing(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.autoRate = nil
	s.continuous = make([]continuousRate,len(s.paths))
}

func (s *resolverScheduler) configureProbePacing(now time.Time) {
	s.configureContinuousPacing(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i:=range s.continuous {
		s.continuous[i].probe.enabled = true
	}
}

func (c *continuousRate) feedback(now time.Time, q resolverObservation, usable bool) {
	slot:=&c.slots[q.continuousEpoch%continuousSlots]
	if c.probe.enabled {
		current:=q.continuousEpoch!=0 && slot.epoch==q.continuousEpoch && slot.generation==c.generation
		c.probe.observe(now,q.sent,q.probeID,current,usable)
	}
	c.observe(now,q.continuousEpoch,usable)
}

func (c *continuousRate) adjustProbe(now time.Time,b *resolverBucket) {
	p:=&c.probe
	if !p.active {
		return
	}
	if now.Sub(p.started)>=2*time.Second {
		p.cancelled=true
	}
	if p.completed!=p.sent {
		return
	}
	if p.cancelled {
		p.active=false
		p.cooldown=now.Add(time.Second)
		c.summary.probeRejected++
		return
	}
	if p.sent!=probeCredit || p.normalDuring<8 {
		return
	}
	p.active=false
	p.cooldown=now.Add(200*time.Millisecond)
	c.summary.probeAccepted++
	target:=math.Ceil(b.rate*1.25)
	if b.rate<128 {
		target=min(128,math.Ceil(b.rate*1.5))
	}
	c.setRate(b,min(autoMaxQPS,target))
}
