package dnstt_client

import (
	"fmt"
	"testing"
	"time"
)

func TestAutoRateWaitsForLossFeedback(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(32, now)
	var a autoRateController
	var epoch uint64
	for i := 0; i < 32; i++ {
		epoch = a.record(now)
		if i < 24 {
			a.observe(epoch, true)
		}
	}
	a.adjust(now.Add(time.Second), &b)
	if b.rate != 32 || a.sent != 32 {
		t.Fatal("increased rate while losses were still pending")
	}
	if got := a.record(now.Add(time.Second)); got != 0 {
		t.Fatal("cohort did not close to new samples")
	}
	for i := 0; i < 8; i++ {
		a.observe(epoch, false)
	}
	a.adjust(now.Add(3*time.Second), &b)
	if b.rate != 22 || a.decreases != 1 {
		t.Fatalf("rate after loss = %v, decreases = %d", b.rate, a.decreases)
	}
	newEpoch := a.record(now.Add(4*time.Second))
	a.observe(epoch, true)
	if newEpoch == epoch || a.completed != 0 {
		t.Fatal("stale feedback entered the next cohort")
	}
}

func TestAutoRateIncreaseRequiresDemand(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(32, now)
	var a autoRateController
	for i := 0; i < 8; i++ {
		a.observe(a.record(now), true)
	}
	a.adjust(now.Add(time.Second), &b)
	if b.rate != 32 {
		t.Fatalf("sparse traffic raised rate to %v", b.rate)
	}
	now = now.Add(2*time.Second)
	for i := 0; i < 32; i++ {
		a.observe(a.record(now), true)
	}
	b.tokens = 0.5
	a.adjust(now.Add(time.Second), &b)
	if b.rate != 40 || a.increases != 1 || b.tokens != 0.5 {
		t.Fatalf("rate increase created burst credit or wrong rate: %+v %+v", a, b)
	}
}

func TestAutoRateBounds(t *testing.T) {
	now := time.Unix(100, 0)
	for _, tc := range []struct {
		rate int
		usable bool
		want float64
	}{
		{autoMinQPS, false, autoMinQPS},
		{autoMaxQPS, true, autoMaxQPS},
	} {
		b := newResolverBucket(tc.rate, now)
		var a autoRateController
		for i := 0; i < tc.rate; i++ {
			a.observe(a.record(now), tc.usable)
		}
		a.adjust(now.Add(time.Second), &b)
		if b.rate != tc.want {
			t.Fatalf("rate %v exceeded bounds, want %v", b.rate, tc.want)
		}
	}
}

func TestAutoRateSchedulerUsesTimeoutFeedback(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	s.configureAutoPacing(now, false)
	for i := 0; i < 16; i++ {
		key := resolverQueryKey{uint16(i), fmt.Sprint(i)}
		path := i % 2
		s.recordStart(now, path, key, true, false)
		if path == 1 {
			s.finish(now.Add(10*time.Millisecond), path, key, true)
		}
	}
	s.tryStart(now.Add(resolverFeedbackTimeout+time.Millisecond), resolverQueryKey{20, "next"}, true, false)
	if s.pacing[0].rate != 22 || s.pacing[1].rate != 32 {
		t.Fatalf("per-path rates after expiry: %v %v", s.pacing[0].rate, s.pacing[1].rate)
	}
}

func TestDeliveryRateRespondsToSevereLoss(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(100, now)
	a := autoRateController{delivery: true}
	for i := 0; i < 100; i++ {
		a.observe(a.record(now), i < 20)
	}
	a.adjust(now.Add(time.Second), &b)
	if b.rate != 22 {
		t.Fatalf("delivery-aware backoff = %v, want 22", b.rate)
	}
}

func TestDeliveryRateExploresWithModerateLoss(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(32, now)
	a := autoRateController{delivery: true}
	for i := 0; i < 32; i++ {
		a.observe(a.record(now), i < 30)
	}
	a.adjust(now.Add(time.Second), &b)
	if b.rate != 36 {
		t.Fatalf("moderate-loss increase = %v, want 36", b.rate)
	}
}

func TestDeliveryEarlyFeedbackKeepsLateDNSReply(t *testing.T) {
	s := newResolverScheduler(1)
	now := time.Unix(100, 0)
	s.configureAutoPacing(now, true)
	s.paths[0].latency = 20 * time.Millisecond
	key := resolverQueryKey{7, "data"}
	s.recordStart(now, 0, key, true, false)
	s.expire(now.Add(1500 * time.Millisecond))
	if len(s.pending) != 1 || s.paths[0].inflight != 1 || s.paths[0].timeouts != 0 ||
		s.autoRate[0].lost != 1 || s.autoRate[0].completed != 1 {
		t.Fatalf("early pacing observation affected ordinary feedback: %+v %+v", s.paths[0], s.autoRate[0])
	}
	s.finish(now.Add(1600*time.Millisecond), 0, key, true)
	if s.paths[0].matchedOK != 1 || s.paths[0].inflight != 0 || s.autoRate[0].completed != 1 {
		t.Fatal("late valid reply not accepted or pacing observation counted twice")
	}
}

func TestDeliveryFeedbackTimeoutBounds(t *testing.T) {
	now := time.Unix(100, 0)
	for _, tc := range []struct {
		p resolverPath
		poll bool
		want time.Duration
	}{
		{resolverPath{}, false, 3*time.Second},
		{resolverPath{latency: 20*time.Millisecond}, false, 1500*time.Millisecond},
		{resolverPath{latency: 20*time.Millisecond, pollLatency: 800*time.Millisecond}, true, 3*time.Second},
		{resolverPath{latency: 300*time.Millisecond}, false, 2200*time.Millisecond},
	} {
		if got := autoFeedbackDeadline(now, &tc.p, tc.poll).Sub(now); got != tc.want {
			t.Fatalf("feedback timeout = %v, want %v", got, tc.want)
		}
	}
}
