package dnstt_client

import (
	"math"
	"time"
)

const (
	dnsMinWindow = 8
	dnsMaxWindow = 256
	dnsDataReserve = 2
)

// cohortDeliveryRate is a conservative transaction-rate sample. The
// fixed send cohort spans one second; a longer response arrival span
// lowers the estimate, while compressed responses cannot inflate it.
func cohortDeliveryRate(delivered int, first, last time.Time, rate float64) float64 {
	return cohortDeliveryRateForPeriod(delivered, first, last, rate, 1)
}

func cohortDeliveryRateForPeriod(delivered int, first, last time.Time, rate, period float64) float64 {
	if delivered <= 0 || first.IsZero() || last.Before(first) || rate <= 0 {
		return 0
	}
	span := max(period, last.Sub(first).Seconds()+1/rate)
	return float64(delivered)/span
}

type dnsPathModel struct {
	replyRTT time.Duration
	minDataRTT time.Duration
	minDataStamp time.Time
	waits uint64
	earlyRelease bool
}

func (m *dnsPathModel) observeRTT(now time.Time, rtt time.Duration, poll bool) {
	rtt = max(rtt, time.Millisecond)
	if m.replyRTT == 0 {
		m.replyRTT = rtt
	} else {
		m.replyRTT = (7*m.replyRTT+rtt)/8
	}
	if !poll && (m.minDataRTT == 0 || now.Sub(m.minDataStamp) >= 10*time.Second || rtt < m.minDataRTT) {
		m.minDataRTT, m.minDataStamp = rtt, now
	}
}

func (m *dnsPathModel) window(rate float64) int {
	rtt := m.replyRTT
	if rtt == 0 {
		rtt = resolverInitialLatency
	}
	return max(dnsMinWindow, min(dnsMaxWindow, int(math.Ceil(1.5*rate*rtt.Seconds()))+4))
}

func (m *dnsPathModel) allows(rate float64, inflight int, poll bool) bool {
	limit := m.window(rate)
	if poll {
		limit -= dnsDataReserve
	}
	return inflight < limit
}

func (s *resolverScheduler) configureModelPacing(now time.Time) {
	s.configureAutoPacing(now, true)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.model = make([]dnsPathModel, len(s.paths))
	s.modelWake = make(chan struct{}, 1)
	for i := range s.autoRate {
		s.autoRate[i].model = true
	}
}

func (s *resolverScheduler) configureStartupPacing(now time.Time) {
	s.configureModelPacing(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.autoRate {
		s.autoRate[i].startup = true
	}
}

func (s *resolverScheduler) configureRecoveryPacing(now time.Time) {
	s.configureModelPacing(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.model {
		s.model[i].earlyRelease = true
	}
}
