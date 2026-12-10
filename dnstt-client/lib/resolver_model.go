package dnstt_client

import (
	"fmt"
	"math"
	"strconv"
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
	fixedWindow int
	boundedWindow bool
	baseRTT replyRTTMin
}

func (m *dnsPathModel) observeRTT(now time.Time, rtt time.Duration, poll bool) {
	rtt = max(rtt, time.Millisecond)
	if m.boundedWindow && !poll {
		m.baseRTT.observe(now,rtt)
	}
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
	if m.fixedWindow != 0 {
		return m.fixedWindow
	}
	if m.boundedWindow {
		// Use a recent lower envelope of data-query latency and a
		// bounded allowance for delayed responses. Neither is pure RTT.
		rtt:=m.baseRTT.minimum()
		if rtt==0 { rtt=resolverInitialLatency }
		extra:=min(16,int(math.Ceil(rate*0.125)))
		return max(dnsMinWindow,min(dnsMaxWindow,int(math.Ceil(1.5*rate*rtt.Seconds()))+4+extra))
	}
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

// configureModelGrowthAblation isolates the ordinary growth gate. The
// arrival-span sample remains in use for severe-loss cuts and telemetry.
func (s *resolverScheduler) configureModelGrowthAblation(now time.Time) {
	s.configureModelPacing(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.autoRate {
		s.autoRate[i].ignoreGrowthGate = true
	}
}

func (s *resolverScheduler) configureRobustGrowthPacing(now time.Time) {
	s.configureModelPacing(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.autoRate {
		s.autoRate[i].robustGrowth = true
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

// configureDNSWindow permits independent rate/window experiments.
// Called only before the DNS workers start. Existing model profiles
// retain their rate policy and recovery settings.
func (s *resolverScheduler) configureDNSWindow(spec string) error {
	fixed := 0
	if spec != "model" && spec != "bounded" {
		n, err := strconv.Atoi(spec)
		if err != nil || n < dnsMinWindow || n > dnsMaxWindow {
			return fmt.Errorf("udp-dns-window must be model, bounded or an integer between %d and %d", dnsMinWindow, dnsMaxWindow)
		}
		fixed = n
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pacing) == 0 {
		return fmt.Errorf("udp-dns-window requires pacing")
	}
	if len(s.model) == 0 {
		s.model = make([]dnsPathModel, len(s.paths))
		s.modelWake = make(chan struct{}, 1)
	}
	for i := range s.model {
		s.model[i].fixedWindow = fixed
		s.model[i].boundedWindow = spec=="bounded"
	}
	return nil
}

// Two adjacent five-second buckets approximate a sliding minimum over
// the last five to ten seconds. An old minimum is never reused after
// both buckets expire. Called only under the scheduler lock.
type replyRTTMin struct {
	start time.Time
	current,previous time.Duration
}

const replyRTTMinPeriod=5*time.Second

func (m *replyRTTMin) advance(now time.Time) {
	if m.start.IsZero() {
		m.start=now
		return
	}
	age:=now.Sub(m.start)
	if age<replyRTTMinPeriod { return }
	if age>=2*replyRTTMinPeriod {
		m.previous=0
	} else {
		m.previous=m.current
	}
	m.current=0
	m.start=m.start.Add(age/replyRTTMinPeriod*replyRTTMinPeriod)
}

func (m *replyRTTMin) observe(now time.Time,rtt time.Duration) {
	m.advance(now)
	if m.current==0 || rtt<m.current { m.current=rtt }
}

func (m *replyRTTMin) minimum() time.Duration {
	if m.current==0 { return m.previous }
	if m.previous==0 { return m.current }
	return min(m.current,m.previous)
}
