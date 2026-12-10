package dnstt_client

import (
	"fmt"
	"testing"
	"time"
)

func TestProbeBoundedCreditAndFeedback(t *testing.T) {
	now:=time.Unix(100,0)
	b:=newResolverBucket(32,now)
	c:=continuousRate{probe:rateProbe{enabled:true}}
	p:=&c.probe
	if p.canExtra(now,32) {
		t.Fatal("probe without evidence")
	}
	for i:=0;i<8;i++ {
		p.observe(now,now,0,true,true)
	}
	var id uint64
	for i:=0;i<probeCredit;i++ {
		at:=now.Add(time.Duration(i)*63*time.Millisecond)
		if !p.canExtra(at,32) {
			t.Fatal("probe credit unavailable")
		}
		id=p.startExtra(at,32)
		if p.canExtra(at,32) {
			t.Fatal("probe sends not spaced")
		}
	}
	if p.canExtra(now.Add(time.Second),32) {
		t.Fatal("unresolved trial exceeded credit")
	}
	for i:=0;i<8;i++ {
		p.observe(now.Add(300*time.Millisecond),now.Add(100*time.Millisecond),0,true,true)
	}
	for i:=0;i<3;i++ {
		p.observe(now.Add(400*time.Millisecond),now,id,true,true)
	}
	c.adjustProbe(now.Add(400*time.Millisecond),&b)
	if b.rate!=32 {
		t.Fatal("growth before full extra feedback")
	}
	p.observe(now.Add(450*time.Millisecond),now,id,true,true)
	c.adjustProbe(now.Add(450*time.Millisecond),&b)
	if b.rate!=48 || p.active || p.good!=0 || c.summary.probeAccepted!=1 {
		t.Fatalf("successful trial not applied once: rate=%v probe=%+v",b.rate,p)
	}
}

func TestProbeLossAndOldGeneration(t *testing.T) {
	now:=time.Unix(100,0)
	b:=newResolverBucket(32,now)
	c:=continuousRate{probe:rateProbe{enabled:true,good:8,lastGood:now}}
	p:=&c.probe
	id:=p.startExtra(now,32)
	p.startExtra(now.Add(63*time.Millisecond),32)
	p.observe(now.Add(100*time.Millisecond),now,id,true,false)
	c.adjustProbe(now.Add(100*time.Millisecond),&b)
	if !p.active || p.canExtra(now.Add(time.Second),32) {
		t.Fatal("failed trial permitted more debt")
	}
	c.setRate(&b,22)
	p.observe(now.Add(200*time.Millisecond),now,id,false,true)
	c.adjustProbe(now.Add(200*time.Millisecond),&b)
	if p.active || b.rate!=22 || c.summary.probeRejected!=1 || p.good!=0 {
		t.Fatal("old trial overrode new rate or evidence")
	}
}

func TestProbeRespectsDNSWindowAndBaseTokens(t *testing.T) {
	now:=time.Unix(100,0)
	s:=newResolverScheduler(1)
	s.configureProbePacing(now)
	s.model[0].fixedWindow=8
	s.pacing[0].tokens=0
	p:=&s.continuous[0].probe
	p.good,p.lastGood=8,now
	for i:=0;i<8;i++ {
		s.recordStart(now,0,resolverQueryKey{uint16(i),fmt.Sprint(i)},true,false)
	}
	if i,_,wait:=s.tryStart(now,resolverQueryKey{100,"full"},true,false); i!=-1 || wait<=0 || p.sent!=0 {
		t.Fatal("probe bypassed DNS window")
	}
	s.finish(now,0,resolverQueryKey{0,"0"},true)
	q:=resolverQueryKey{101,"extra"}
	if i,tracked,wait:=s.tryStart(now,q,true,false);i!=0 || !tracked || wait!=0 {
		t.Fatal("eligible probe not admitted")
	}
	if s.pacing[0].tokens!=0 || s.pending[resolverPendingKey{0,q}].probeID==0 || p.sent!=1 {
		t.Fatal("probe consumed base token or lacked feedback identity")
	}
	s.expire(now.Add(3*time.Second))
	if p.completed!=1 || !p.cancelled {
		t.Fatal("probe timeout did not resolve debt")
	}
}
