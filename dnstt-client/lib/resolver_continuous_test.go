package dnstt_client

import (
	"testing"
	"time"
)

func TestContinuousCohortsAndStaleGeneration(t *testing.T) {
	now:=time.Unix(100,0)
	b:=newResolverBucket(32,now)
	var c continuousRate
	for j:=0;j<2;j++ {
		for i:=0;i<32;i++ {
			at:=now.Add(time.Duration(j)*time.Second+time.Duration(i)*30*time.Millisecond)
			e:=c.record(at,b.rate)
			if j==0 && i==0 {
				continue
			}
			c.observe(at.Add(time.Millisecond),e,true)
		}
	}
	c.adjust(now.Add(2*time.Second),&b)
	if b.rate!=32 || c.summary.sent!=64 || c.summary.completed!=63 {
		t.Fatalf("premature decision or sampling gap: %+v",c.summary)
	}
	c.observe(now.Add(2100*time.Millisecond),1,false)
	c.adjust(now.Add(2100*time.Millisecond),&b)
	if b.rate!=40 || c.summary.stale!=1 || c.summary.cohorts!=2 {
		t.Fatalf("old generation changed rate twice: rate=%v summary=%+v",b.rate,c.summary)
	}
}

func TestContinuousLowRateAndIdle(t *testing.T) {
	now:=time.Unix(100,0)
	b:=newResolverBucket(8,now)
	var c continuousRate
	for i:=0;i<7;i++ {
		at:=now.Add(time.Duration(i)*125*time.Millisecond)
		e:=c.record(at,b.rate)
		c.observe(at.Add(time.Millisecond),e,true)
	}
	c.adjust(now.Add(time.Second),&b)
	if b.rate!=12 {
		t.Fatalf("low rate stuck: %v",b.rate)
	}
	e:=c.record(now.Add(2*time.Second),b.rate)
	c.observe(now.Add(2100*time.Millisecond),e,true)
	c.adjust(now.Add(10*time.Second),&b)
	if b.rate!=12 {
		t.Fatal("idle evidence changed rate")
	}
}

func TestContinuousDeadlineAndLateReply(t *testing.T) {
	now:=time.Unix(100,0)
	s:=newResolverScheduler(1)
	s.configureContinuousPacing(now)
	s.paths[0].latency=80*time.Millisecond
	q:=resolverQueryKey{1,"old"}
	s.recordStart(now,0,q,true,false)
	q2:=resolverQueryKey{2,"new"}
	s.recordStart(now.Add(1100*time.Millisecond),0,q2,true,false)
	if s.pending[resolverPendingKey{0,q2}].continuousEpoch==0 {
		t.Fatal("new cohort not tracked")
	}
	s.expire(now.Add(1500*time.Millisecond))
	s.finish(now.Add(1600*time.Millisecond),0,q,true)
	s.finish(now.Add(1700*time.Millisecond),0,q2,true)
	c:=s.continuous[0].summary
	if c.sent!=2 || c.completed!=2 || c.failed!=1 || s.paths[0].matchedOK!=2 {
		t.Fatalf("late reply changed accounting: %+v",c)
	}
}
