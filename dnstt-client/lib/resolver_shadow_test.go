package dnstt_client

import (
	"testing"
	"time"
)

func TestShadowOverlappingCohorts(t *testing.T) {
	now := time.Unix(100,0)
	var s shadowObserver
	old := s.record(now,32,false)
	e := s.record(now.Add(time.Second),32,true)
	if old == e || e == 0 {
		t.Fatal("waiting old cohort prevented observation")
	}
	e2 := s.record(now.Add(1100*time.Millisecond),32,true)
	if e2 != e {
		t.Fatal("unexpected cohort boundary")
	}
	s.observe(now.Add(1200*time.Millisecond),e,true)
	s.observe(now.Add(1300*time.Millisecond),e,true)
	s.observe(now.Add(2*time.Second),old,false)
	if s.summary.sent != 3 || s.summary.legacyGap != 2 || s.summary.completed != 3 || s.summary.failed != 1 || s.summary.cohorts != 2 || s.summary.delivery != 2 {
		t.Fatalf("bad summary %+v",s.summary)
	}
}

func TestShadowSchedulerEarlyDeadline(t *testing.T) {
	now := time.Unix(100,0)
	s := newResolverScheduler(1)
	s.configureModelPacing(now)
	s.enableShadow()
	s.paths[0].latency = 80*time.Millisecond
	q := resolverQueryKey{1,"old"}
	s.recordStart(now,0,q,true,false)
	q2 := resolverQueryKey{2,"new"}
	s.recordStart(now.Add(1100*time.Millisecond),0,q2,true,false)
	if s.pending[resolverPendingKey{0,q2}].rateEpoch != 0 {
		t.Fatal("expected old controller gap")
	}
	s.expire(now.Add(1500*time.Millisecond))
	s.finish(now.Add(1600*time.Millisecond),0,q,true)
	s.finish(now.Add(1700*time.Millisecond),0,q2,true)
	got := s.shadow[0].summary
	if got.sent != 2 || got.legacyGap != 1 || got.completed != 2 || got.failed != 1 {
		t.Fatalf("late response double counted or gap lost: %+v",got)
	}
	if s.paths[0].matchedOK != 2 {
		t.Fatal("shadow changed resolver feedback")
	}
}
