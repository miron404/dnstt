package dnstt_client

import (
	"math"
	"time"
)

const (
	autoInitialQPS = 32
	autoMinQPS = 8
	autoMaxQPS = 256
	autoSamplePeriod = time.Second
	autoMinSamples = 8
)

// autoRateController samples one cohort at a time. A cohort contains
// queries sent within its first second, and is only evaluated after all
// its tracked transactions complete or expire. This avoids treating
// fast successes as a complete sample while losses are still pending.
// It does not interpret DNS feedback as authenticated KCP ACKs.
type autoRateController struct {
	epoch uint64
	started time.Time
	sent, completed, lost int
	increases, decreases uint64
}

func (a *autoRateController) record(now time.Time) uint64 {
	if a.started.IsZero() {
		a.epoch++
		a.started = now
	}
	if now.Sub(a.started) >= autoSamplePeriod {
		return 0
	}
	a.sent++
	return a.epoch
}

func (a *autoRateController) observe(epoch uint64, usable bool) {
	if epoch == 0 || epoch != a.epoch || a.started.IsZero() || a.completed >= a.sent {
		return
	}
	a.completed++
	if !usable {
		a.lost++
	}
}

func (a *autoRateController) adjust(now time.Time, b *resolverBucket) {
	if a.started.IsZero() || now.Sub(a.started) < autoSamplePeriod || a.completed != a.sent {
		return
	}
	rate := b.rate
	if a.sent >= autoMinSamples {
		loss := float64(a.lost) / float64(a.sent)
		switch {
		case loss >= 0.15:
			rate = max(autoMinQPS, math.Floor(rate*0.7))
		case loss <= 0.05 && float64(a.sent) >= 0.75*rate:
			rate = min(autoMaxQPS, max(rate+4, math.Ceil(rate*1.25)))
		}
	}
	if rate > b.rate {
		a.increases++
	} else if rate < b.rate {
		a.decreases++
	}
	// Refill at the old rate first, as the caller does. Do not create
	// extra burst credit when changing the rate.
	b.rate = rate
	b.burst = min(rate, 8)
	b.tokens = min(b.tokens, b.burst)
	a.started = time.Time{}
	a.sent, a.completed, a.lost = 0, 0, 0
}

func (s *resolverScheduler) configureAutoPacing(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pacing = make([]resolverBucket, len(s.paths))
	s.autoRate = make([]autoRateController, len(s.paths))
	for i := range s.pacing {
		s.pacing[i] = newResolverBucket(autoInitialQPS, now)
	}
}
