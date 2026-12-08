package dnstt_client

import (
	"testing"
	"time"
)

func TestPollScheduleLegacy(t *testing.T) {
	now := time.Unix(0, 0)
	s := newPollSchedule(PollLegacy, now)
	for _, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second} {
		now = now.Add(s.delay)
		if got := s.next(now, true); got != want {
			t.Fatalf("legacy next = %v, want %v", got, want)
		}
	}
	if got := s.next(now, false); got != 500*time.Millisecond {
		t.Fatalf("activity did not reset delay: %v", got)
	}
}

func TestPollScheduleWarmCoolsDown(t *testing.T) {
	start := time.Unix(0, 0)
	s := newPollSchedule(PollWarm, start)
	now := start
	for now.Sub(start) < warmPeriod {
		now = now.Add(s.delay)
		got := s.next(now, true)
		if now.Sub(start) < warmPeriod && got != time.Second {
			t.Fatalf("warm delay = %v", got)
		}
	}
	if s.lastActivity != start || s.delay != 2*time.Second {
		t.Fatalf("warm profile did not cool down: %+v", s)
	}
	for i := 0; i < 10; i++ {
		now = now.Add(s.delay)
		s.next(now, true)
	}
	if s.delay != maxPollDelay {
		t.Fatalf("cooled delay = %v", s.delay)
	}
	if got := s.next(now, false); got != initPollDelay {
		t.Fatalf("activity did not reset delay: %v", got)
	}
	if got := s.next(now.Add(initPollDelay), true); got != warmPollDelay {
		t.Fatalf("activity did not rewarm schedule: %v", got)
	}
}

func TestPollScheduleResponsive(t *testing.T) {
	now := time.Unix(0, 0)
	s := newPollSchedule(PollResponsive, now)
	for i := 0; i < 100; i++ {
		now = now.Add(s.delay)
		if got := s.next(now, true); got != time.Second {
			t.Fatalf("responsive next = %v", got)
		}
	}
	if _, err := ParsePollMode("invalid"); err == nil {
		t.Fatal("invalid polling mode accepted")
	}
}
