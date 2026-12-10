package dnstt_client

import (
	"math"
	"sort"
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
	delivery bool
	model bool
	// Experiment only: bypass the arrival-span growth gate, not loss feedback.
	ignoreGrowthGate bool
	// Opt-in fallback for complete, lossless cohorts only.
	robustGrowth bool
	replyTimes []time.Time
	startup bool
	firstReply, lastReply time.Time
	deliveryQPS float64
	epoch uint64
	started time.Time
	sent, completed, lost int
	increases, decreases uint64
}

// Shorter cohorts during a bounded, clean startup probe. A loss exits
// startup permanently for this session; subsequent adaptation is unchanged.
func (a *autoRateController) period() time.Duration {
	if a.startup {
		return 500*time.Millisecond
	}
	return autoSamplePeriod
}

func (a *autoRateController) record(now time.Time) uint64 {
	if a.started.IsZero() {
		a.epoch++
		a.started = now
	}
	if now.Sub(a.started) >= a.period() {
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

func (a *autoRateController) recordReplyTime(now time.Time) {
	if a.firstReply.IsZero() {
		a.firstReply = now
	}
	a.lastReply = now
	if a.robustGrowth && len(a.replyTimes) < autoMaxQPS+8 {
		a.replyTimes = append(a.replyTimes, now)
	}
}

// Count only the earliest seven eighths of successful arrivals, not
// the entire cohort. Cap the estimate using the send period to avoid
// rewarding compressed responses. An incomplete sample cannot enable
// fallback growth. Used only after a complete lossless cohort.
func (a *autoRateController) prefixDeliveryRate(rate, period float64) float64 {
	n := len(a.replyTimes)
	if n < 16 || n != a.sent || a.lost != 0 || a.completed != a.sent {
		return 0
	}
	sort.Slice(a.replyTimes, func(i, j int) bool {
		return a.replyTimes[i].Before(a.replyTimes[j])
	})
	keep := n - n/8
	return cohortDeliveryRateForPeriod(keep, a.replyTimes[0], a.replyTimes[keep-1], rate, period)
}

func (a *autoRateController) adjust(now time.Time, b *resolverBucket) {
	if a.started.IsZero() || now.Sub(a.started) < a.period() || a.completed != a.sent {
		return
	}
	rate := b.rate
	period := a.period().Seconds()
	wasStartup := a.startup
	if a.lost != 0 {
		a.startup = false
	}
	if a.sent >= autoMinSamples {
		loss := float64(a.lost) / float64(a.sent)
		saturated := float64(a.sent) >= 0.75*rate*period
		if a.model {
			a.deliveryQPS = cohortDeliveryRateForPeriod(a.sent-a.lost, a.firstReply, a.lastReply, rate, period)
		}
		// Do not accelerate after any failed transaction, even if the
		// ordinary controller would tolerate this small loss fraction.
		switch {
		case a.startup && saturated && a.deliveryQPS >= 0.85*rate:
			rate = min(128, math.Ceil(rate*1.5))
			if rate >= 128 {
				a.startup = false
			}
		case loss >= 0.15:
			target := math.Floor(rate*0.7)
			// A large drop in delivered queries may require more than
			// one multiplicative cut. Bound by observed delivery plus a
			// small margin, but only on a heavily loaded cohort.
			if a.delivery && saturated && loss >= 0.25 {
				observed := float64(a.sent-a.lost)/period
				if a.model {
					observed = a.deliveryQPS
				}
				target = min(target, math.Ceil(observed*1.1))
			}
			rate = max(autoMinQPS, target)
		case loss <= 0.05 && saturated:
			if !wasStartup && (!a.model || a.ignoreGrowthGate || a.deliveryQPS >= 0.70*rate) {
				rate = min(autoMaxQPS, max(rate+4, math.Ceil(rate*1.25)))
			} else if !wasStartup && a.robustGrowth && loss == 0 && a.prefixDeliveryRate(rate, period) >= 0.80*rate {
				// Evidence for limited exploration, not proof of capacity.
				// Retain the original gate for full growth and any losses.
				rate = min(autoMaxQPS, max(rate+2, math.Ceil(rate*1.10)))
			}
		case a.delivery && loss <= 0.10 && saturated:
			// Modest independent loss need not prevent all exploration.
			if !wasStartup && (!a.model || a.ignoreGrowthGate || a.deliveryQPS >= 0.65*rate) {
				rate = min(autoMaxQPS, max(rate+2, math.Ceil(rate*1.10)))
			}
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
	a.firstReply, a.lastReply = time.Time{}, time.Time{}
	a.replyTimes = a.replyTimes[:0]
}

func (s *resolverScheduler) configureAutoPacing(now time.Time, delivery bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pacing = make([]resolverBucket, len(s.paths))
	s.autoRate = make([]autoRateController, len(s.paths))
	for i := range s.pacing {
		s.pacing[i] = newResolverBucket(autoInitialQPS, now)
		s.autoRate[i].delivery = delivery
	}
}

// autoFeedbackDeadline is used only by the experimental delivery variant.
// Allow for the legacy bridge's one-second hold, plus a margin based on
// measured reply latency. The original resolver feedback timeout and KCP
// delivery behavior remain unchanged.
func autoFeedbackDeadline(now time.Time, p *resolverPath, poll bool) time.Time {
	latency := p.latency
	if poll && p.pollLatency != 0 {
		latency = p.pollLatency
	}
	if latency == 0 {
		latency = p.pollLatency
	}
	if latency == 0 {
		return now.Add(resolverFeedbackTimeout)
	}
	wait := min(resolverFeedbackTimeout, max(1500*time.Millisecond, time.Second+4*latency))
	return now.Add(wait)
}
