package dnstt_client

import (
	"testing"
	"time"
)

func TestParseKCPSendWindow(t *testing.T) {
	for _, value := range []string{"8", "16", "32", "64"} {
		if _, err := parseKCPSendWindow(value); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"0", "7", "65", "-1", "x", ""} {
		if _, err := parseKCPSendWindow(value); err == nil {
			t.Errorf("accepted invalid window %q", value)
		}
	}
}

func TestAdaptiveWindowLowRateAndQueuePressure(t *testing.T) {
	w := adaptiveWindow{current: 64}
	for i := 0; i < 20; i++ {
		w.update(32, 80*time.Millisecond, 0, 0, true)
	}
	if w.current != 8 {
		t.Fatalf("low-rate window = %d", w.current)
	}
	w.current = 32
	w.update(128, 600*time.Millisecond, 40, 0, true)
	if w.current != 32 {
		t.Fatal("single burst should not shrink window")
	}
	w.update(128, 600*time.Millisecond, 40, 0, true)
	if w.current != 24 {
		t.Fatalf("persistent queue window = %d", w.current)
	}
	w.update(128, 600*time.Millisecond, 0, 1, true)
	if w.current != 18 {
		t.Fatalf("queue drop window = %d", w.current)
	}
}

func TestAdaptiveWindowHighRTTAndStaleFeedback(t *testing.T) {
	w := adaptiveWindow{current: initialAdaptiveWindow}
	for i := 0; i < 20; i++ {
		w.update(128, time.Second, 0, 0, false)
	}
	if w.current != initialAdaptiveWindow {
		t.Fatal("stale feedback changed window")
	}
	for i := 0; i < 20; i++ {
		w.update(128, 600*time.Millisecond, 0, 0, true)
	}
	if w.current != 64 {
		t.Fatalf("high RTT window = %d", w.current)
	}
}

func TestAdaptiveWindowFollowsChangingBudget(t *testing.T) {
	w := adaptiveWindow{current: 64}
	for i := 0; i < 20; i++ {
		w.update(32, 150*time.Millisecond, 0, 0, true)
	}
	if w.current != 10 {
		t.Fatalf("reduced budget window = %d, want 10", w.current)
	}
	for i := 0; i < 20; i++ {
		w.update(128, 150*time.Millisecond, 0, 0, true)
	}
	if w.current != 28 {
		t.Fatalf("recovered budget window = %d, want 28", w.current)
	}
}

func TestResolverPollDoesNotRefreshDataLatency(t *testing.T) {
	s := newResolverScheduler(1)
	now := time.Unix(100, 0)
	q := resolverQueryKey{1, "data"}
	s.recordStart(now, 0, q, true, false)
	s.finish(now.Add(80*time.Millisecond), 0, q, true)
	dataSuccess := s.peekPaths()[0].lastDataSuccess
	if dataSuccess != now.Add(80*time.Millisecond) {
		t.Fatal("data success not recorded")
	}
	q = resolverQueryKey{2, "poll"}
	s.recordStart(now.Add(6*time.Second), 0, q, true, true)
	s.finish(now.Add(7*time.Second), 0, q, true)
	if got := s.peekPaths()[0]; got.lastDataSuccess != dataSuccess || got.lastSuccess != now.Add(7*time.Second) {
		t.Fatal("poll incorrectly refreshed data sample")
	}
}
