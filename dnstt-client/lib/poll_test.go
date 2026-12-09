package dnstt_client

import (
	"fmt"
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

func TestPollWindowCorrelationAndExpiry(t *testing.T) {
	w := newPollWindow()
	now := time.Unix(100, 0)
	q := resolverQueryKey{7, "a.t.example.com"}
	if !w.start(now, q) || w.start(now, q) {
		t.Fatal("duplicate observation accepted")
	}
	w.finish(resolverQueryKey{7, "other.t.example.com"})
	if got := w.deferFor(now.Add(500 * time.Millisecond)); got != pollRecheck {
		t.Fatalf("fresh query postponement = %v", got)
	}
	if got := w.deferFor(now.Add(950 * time.Millisecond)); got != 50*time.Millisecond {
		t.Fatalf("postponement exceeds freshness bound: %v", got)
	}
	if got := w.deferFor(now.Add(pollFreshness)); got != 0 {
		t.Fatalf("lost query still suppresses polling: %v", got)
	}
	if !w.start(now.Add(pollFreshness), q) {
		t.Fatal("expired observation was not removed")
	}
	w.finish(q)
	if got := w.deferFor(now.Add(pollFreshness)); got != 0 {
		t.Fatalf("completed query still suppresses polling: %v", got)
	}
}

func TestPollWindowBounded(t *testing.T) {
	w := newPollWindow()
	now := time.Unix(100, 0)
	for i := 0; i < pollMaxPending; i++ {
		if !w.start(now, resolverQueryKey{uint16(i), fmt.Sprint(i)}) {
			t.Fatalf("failed to track query %d", i)
		}
	}
	if w.start(now, resolverQueryKey{65535, "overflow"}) {
		t.Fatal("pending observations exceeded cap")
	}
	if !w.start(now.Add(pollFreshness), resolverQueryKey{65535, "after-expiry"}) {
		t.Fatal("expired observations did not free capacity")
	}
	if len(w.pending) != 1 {
		t.Fatalf("pending observation count = %d", len(w.pending))
	}
}

func TestPollScheduleInFlightUsesWarmBackoff(t *testing.T) {
	now := time.Unix(100, 0)
	warm := newPollSchedule(PollWarm, now)
	inflight := newPollSchedule(PollInFlight, now)
	for i := 0; i < 20; i++ {
		now = now.Add(warm.delay)
		if a, b := warm.next(now, true), inflight.next(now, true); a != b {
			t.Fatalf("inflight changed warm backoff: %v vs %v", a, b)
		}
	}
}

func TestACKAwareOnlySuppressesPureACKWithFreshQuery(t *testing.T) {
	now:=time.Unix(100,0)
	w:=newPollWindow()
	q:=resolverQueryKey{1,"a"}
	if w.suppressACKPoll(now,kcpClassAck) { t.Fatal("suppressed last query") }
	w.start(now,q)
	for _,class:=range []kcpPacketClass{kcpClassPush,kcpClassAck|kcpClassPush,kcpClassControl,kcpClassInvalid,kcpClassAck|kcpClassInvalid,0} {
		if w.suppressACKPoll(now,class) { t.Fatalf("suppressed class %v",class) }
	}
	if !w.suppressACKPoll(now,kcpClassAck) { t.Fatal("fresh ACK suppression missing") }
	if w.suppressACKPoll(now.Add(pollFreshness),kcpClassAck) { t.Fatal("expired query suppressed ACK poll") }
	w.start(now.Add(time.Second),q)
	w.finish(q)
	if w.suppressACKPoll(now.Add(time.Second),kcpClassAck) { t.Fatal("completed query suppressed ACK poll") }
}

func TestACKAwareClassifiesWithoutStats(t *testing.T) {
	ack:=testKCPSegment(kcpCmdAck,1,nil)
	push:=testKCPSegment(kcpCmdPush,2,[]byte{1})
	if classifyKCPPacket(ack)!=kcpClassAck || classifyKCPPacket(append(append([]byte(nil),ack...),push...))!=kcpClassAck|kcpClassPush || classifyKCPPacket(append(ack,1))!=kcpClassInvalid {
		t.Fatal("incorrect KCP classification")
	}
	now:=time.Unix(100,0)
	a,b:=newPollSchedule(PollACKAware,now),newPollSchedule(PollWarm,now)
	for i:=0;i<20;i++ {
		now=now.Add(a.delay)
		if a.next(now,true)!=b.next(now,true) { t.Fatal("changed warm timer") }
	}
}
