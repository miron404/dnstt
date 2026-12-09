package dnstt_client

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// An optional, explicitly configured per-path DNS query budget. This is
// not an inferred resolver rate limit, and it is separate from KCP.
type resolverBucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func parseResolverRates(spec string, n int) ([]int, error) {
	parts := strings.Split(spec, ",")
	if len(parts) != 1 && len(parts) != n {
		return nil, fmt.Errorf("udp-qps expects one rate or %d rates", n)
	}
	rates := make([]int, n)
	for i := range rates {
		index := i
		if len(parts) == 1 {
			index = 0
		}
		rate, err := strconv.Atoi(strings.TrimSpace(parts[index]))
		if err != nil || rate < 1 || rate > 10000 {
			return nil, fmt.Errorf("udp-qps rates must be integers between 1 and 10000")
		}
		rates[i] = rate
	}
	return rates, nil
}

func newResolverBucket(rate int, now time.Time) resolverBucket {
	// Allow a small burst, rather than a whole second's worth of queries.
	burst := float64(min(rate, 8))
	return resolverBucket{rate: float64(rate), burst: burst, tokens: burst, last: now}
}

func (b *resolverBucket) refill(now time.Time) {
	if now.After(b.last) {
		b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
		b.last = now
	}
}

func (b *resolverBucket) wait() time.Duration {
	if b.tokens >= 1 {
		return 0
	}
	return max(time.Microsecond, time.Duration(math.Ceil((1-b.tokens)/b.rate*float64(time.Second))))
}

func (s *resolverScheduler) configurePacing(rates []int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pacing = make([]resolverBucket, len(rates))
	for i, rate := range rates {
		s.pacing[i] = newResolverBucket(rate, now)
	}
}

// tryStart does not reserve a transaction or consume a token while waiting.
// The caller sleeps outside the mutex and retries with the current time.
func (s *resolverScheduler) tryStart(now time.Time, query resolverQueryKey, valid, poll bool) (int, bool, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(now)
	if len(s.pacing) == 0 {
		i, tracked := s.recordStart(now, s.choose(now, poll), query, valid, poll)
		return i, tracked, 0
	}
	var delay time.Duration
	for i := range s.pacing {
		b := &s.pacing[i]
		b.refill(now)
		if len(s.model)!=0 && s.model[i].boundedWindow {
			s.model[i].baseRTT.advance(now)
		}
		if len(s.autoRate) != 0 {
			s.autoRate[i].adjust(now, b)
		}
		if len(s.continuous) != 0 {
			s.continuous[i].adjust(now, b)
			s.continuous[i].adjustProbe(now,b)
		}
		if wait := b.wait(); wait > 0 && (delay == 0 || wait < delay) {
			delay = wait
		}
	}
	windowBlocked := false
	i := s.chooseAvailable(now, poll, func(i int) bool {
		if s.pacing[i].tokens < 1 {
			// Extra probe credit is only for trackable transactions and
			// still must pass the same DNS window admission below.
			if len(s.continuous)==0 || !valid || len(s.pending)>=resolverMaxPending || !s.continuous[i].probe.canExtra(now,s.pacing[i].rate) {
				return false
			}
			if _,exists:=s.pending[resolverPendingKey{i,query}]; exists {
				return false
			}
		}
		if len(s.model) != 0 {
			inflight := s.paths[i].inflight
			if s.model[i].earlyRelease {
				inflight = s.paths[i].windowInflight
			}
			if !s.model[i].allows(s.pacing[i].rate, inflight, poll) {
				s.model[i].waits++
				windowBlocked = true
				return false
			}
		}
		return true
	})
	if i < 0 {
		// At least one eligible path lacks a token. The floor is also a
		// safety net if eligibility changes independently of the buckets.
		if windowBlocked || len(s.model) != 0 && delay == 0 {
			// A reply or timeout may release a slot. Bound retry frequency
			// rather than spinning when the token bucket already has credit.
			if delay == 0 || delay > 10*time.Millisecond {
				delay = 10*time.Millisecond
			}
			return -1, false, max(delay, time.Millisecond)
		}
		return -1, false, max(delay, time.Microsecond)
	}
	extra:=s.pacing[i].tokens<1
	if !extra {
		s.pacing[i].tokens--
	}
	i, tracked := s.recordStart(now, i, query, valid, poll)
	if extra && tracked {
		c:=&s.continuous[i]
		key:=resolverPendingKey{i,query}
		q:=s.pending[key]
		q.probeID=c.probe.startExtra(now,s.pacing[i].rate)
		c.summary.probeSent++
		s.pending[key]=q
	}
	return i, tracked, 0
}
