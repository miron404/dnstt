package dnstt_client

import (
	"fmt"
	"testing"
	"time"
)

func TestCohortDeliveryRate(t *testing.T) {
	now := time.Unix(100, 0)
	if got := cohortDeliveryRate(80, now, now.Add(time.Millisecond), 100); got != 80 {
		t.Fatalf("compressed delivery sample %v", got)
	}
	if got := cohortDeliveryRate(80, now, now.Add(1990*time.Millisecond), 100); got < 39.99 || got > 40.01 {
		t.Fatalf("stretched delivery sample %v", got)
	}
	if got := cohortDeliveryRate(0, now, now, 100); got != 0 {
		t.Fatalf("empty delivery sample %v", got)
	}
}

func TestDNSModelAdmission(t *testing.T) {
	now := time.Unix(100, 0)
	s := newResolverScheduler(1)
	s.configureModelPacing(now)
	s.model[0].observeRTT(now, 20*time.Millisecond, false)
	// Give the scheduler more tokens than slots to isolate admission.
	s.pacing[0].tokens = 100
	s.pacing[0].burst = 100
	limit := s.model[0].window(s.pacing[0].rate)
	for j := 0; j < limit-dnsDataReserve; j++ {
		i, tracked, wait := s.tryStart(now, resolverQueryKey{uint16(j), fmt.Sprint(j)}, true, true)
		if i != 0 || !tracked || wait != 0 {
			t.Fatalf("poll %d: %d %v %v", j, i, tracked, wait)
		}
	}
	if i, _, wait := s.tryStart(now, resolverQueryKey{100, "poll"}, true, true); i != -1 || wait < time.Millisecond {
		t.Fatalf("poll used reserved slots: %d %v", i, wait)
	}
	for j := 0; j < dnsDataReserve; j++ {
		if i, tracked, wait := s.tryStart(now, resolverQueryKey{uint16(200+j), "data"}, true, false); i != 0 || !tracked || wait != 0 {
			t.Fatalf("data reserve unavailable: %d %v %v", i, tracked, wait)
		}
	}
	if i, _, wait := s.tryStart(now, resolverQueryKey{300, "data"}, true, false); i != -1 || wait <= 0 {
		t.Fatal("data exceeded window")
	}
	s.finish(now.Add(20*time.Millisecond), 0, resolverQueryKey{0, "0"}, true)
	if i, tracked, wait := s.tryStart(now.Add(20*time.Millisecond), resolverQueryKey{301, "data"}, true, false); i != 0 || !tracked || wait != 0 {
		t.Fatalf("reply did not release slot: %d %v %v", i, tracked, wait)
	}
}

func TestDNSModelKeepsPollHoldOutOfMinDataRTT(t *testing.T) {
	now := time.Unix(100, 0)
	var m dnsPathModel
	m.observeRTT(now, 80*time.Millisecond, false)
	m.observeRTT(now.Add(time.Second), time.Second, true)
	if m.minDataRTT != 80*time.Millisecond || m.replyRTT <= m.minDataRTT {
		t.Fatal("poll hold affected minimum data RTT")
	}
	if m.window(256) > dnsMaxWindow || m.window(8) < dnsMinWindow {
		t.Fatal("window out of bounds")
	}
}

func TestDNSModelReplyWakeCoalesces(t *testing.T) {
	now := time.Unix(100, 0)
	s := newResolverScheduler(1)
	s.configureModelPacing(now)
	for i := 0; i < 3; i++ {
		q := resolverQueryKey{uint16(i), fmt.Sprint(i)}
		s.recordStart(now, 0, q, true, false)
		s.finish(now.Add(time.Millisecond), 0, q, true)
	}
	select {
	case <-s.modelWake:
	default:
		t.Fatal("matched replies did not wake sender")
	}
	select {
	case <-s.modelWake:
		t.Fatal("notifications did not coalesce")
	default:
	}
	s.finish(now, 0, resolverQueryKey{99, "unmatched"}, true)
	select {
	case <-s.modelWake:
		t.Fatal("unmatched reply woke sender")
	default:
	}
}

func TestDNSModelTimeoutReleasesSlots(t *testing.T) {
	now := time.Unix(100, 0)
	s := newResolverScheduler(1)
	s.configureModelPacing(now)
	s.model[0].observeRTT(now, 20*time.Millisecond, false)
	for i := 0; i < dnsMinWindow; i++ {
		s.recordStart(now, 0, resolverQueryKey{uint16(i), fmt.Sprint(i)}, true, false)
	}
	if i, _, wait := s.tryStart(now, resolverQueryKey{99, "blocked"}, true, false); i != -1 || wait <= 0 {
		t.Fatal("full window admitted new query")
	}
	if i, tracked, wait := s.tryStart(now.Add(resolverFeedbackTimeout+time.Millisecond), resolverQueryKey{100, "recovery"}, true, false); i != 0 || !tracked || wait != 0 {
		t.Fatalf("expired requests prevented recovery: %d %v %v", i, tracked, wait)
	}
	if s.paths[0].inflight != 1 {
		t.Fatalf("expired transactions still counted: %d", s.paths[0].inflight)
	}
}

func TestModelStartupRequiresCompleteCleanDemand(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(32, now)
	a := autoRateController{model:true, delivery:true, startup:true}
	for i := 0; i < 16; i++ {
		epoch := a.record(now.Add(time.Duration(i)*20*time.Millisecond))
		if i != 15 {
			a.recordReplyTime(now.Add(time.Duration(i)*20*time.Millisecond+50*time.Millisecond))
			a.observe(epoch, true)
		}
	}
	a.adjust(now.Add(500*time.Millisecond), &b)
	if b.rate != 32 {
		t.Fatal("startup advanced with pending feedback")
	}
	a.recordReplyTime(now.Add(350*time.Millisecond))
	a.observe(a.epoch, true)
	a.adjust(now.Add(500*time.Millisecond), &b)
	if b.rate != 48 || !a.startup {
		t.Fatalf("clean startup rate=%v active=%v", b.rate, a.startup)
	}
	now = now.Add(time.Second)
	for i:=0;i<24;i++ {
		e := a.record(now.Add(time.Duration(i)*15*time.Millisecond))
		if i!=0 {
			a.recordReplyTime(now.Add(time.Duration(i)*15*time.Millisecond+50*time.Millisecond))
		}
		a.observe(e,i!=0)
	}
	a.adjust(now.Add(500*time.Millisecond), &b)
	if a.startup {
		t.Fatal("startup did not exit after loss")
	}
}

func TestModelStartupSparseDoesNotGrow(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(32, now)
	a := autoRateController{model:true, delivery:true, startup:true}
	for i:=0;i<8;i++ {
		e:=a.record(now)
		a.recordReplyTime(now.Add(20*time.Millisecond))
		a.observe(e,true)
	}
	a.adjust(now.Add(500*time.Millisecond),&b)
	if b.rate != 32 || !a.startup {
		t.Fatalf("sparse startup rate=%v active=%v",b.rate,a.startup)
	}
}

func TestModelStartupSparseLossExits(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(32, now)
	a := autoRateController{model:true, delivery:true, startup:true}
	a.observe(a.record(now), false)
	a.adjust(now.Add(500*time.Millisecond), &b)
	if a.startup || b.rate != 32 || a.period() != time.Second {
		t.Fatal("sparse loss did not end startup")
	}
}

func TestModelStartupCap(t *testing.T) {
	now := time.Unix(100, 0)
	b := newResolverBucket(108, now)
	a := autoRateController{model:true, delivery:true, startup:true}
	for i:=0;i<54;i++ {
		at:=now.Add(time.Duration(i)*9*time.Millisecond)
		e:=a.record(at)
		a.recordReplyTime(at.Add(10*time.Millisecond))
		a.observe(e,true)
	}
	a.adjust(now.Add(500*time.Millisecond), &b)
	if a.startup || b.rate != 128 || a.period() != time.Second {
		t.Fatalf("startup cap rate=%v active=%v",b.rate,a.startup)
	}
}

func TestModelEarlyReleasePreservesLateReply(t *testing.T) {
	now := time.Unix(100, 0)
	s := newResolverScheduler(1)
	s.configureRecoveryPacing(now)
	s.paths[0].latency = 80*time.Millisecond
	q := resolverQueryKey{1, "late"}
	s.recordStart(now, 0, q, true, false)
	if s.paths[0].windowInflight != 1 {
		t.Fatal("missing admission reservation")
	}
	s.expire(now.Add(1500*time.Millisecond))
	if len(s.pending) != 1 || s.paths[0].inflight != 1 || s.paths[0].windowInflight != 0 || s.paths[0].windowReleased != 1 || s.paths[0].timeouts != 0 {
		t.Fatalf("early release affected DNS feedback: %+v",s.paths[0])
	}
	s.finish(now.Add(1600*time.Millisecond),0,q,true)
	if len(s.pending) != 0 || s.paths[0].inflight != 0 || s.paths[0].windowInflight != 0 || s.paths[0].matchedOK != 1 {
		t.Fatalf("late reply double released or was discarded: %+v",s.paths[0])
	}
}

func TestModelEarlyReleaseNoDoubleExpiry(t *testing.T) {
	now := time.Unix(100,0)
	s := newResolverScheduler(1)
	s.configureRecoveryPacing(now)
	s.paths[0].latency = 80*time.Millisecond
	s.recordStart(now,0,resolverQueryKey{1,"lost"},true,false)
	s.expire(now.Add(1500*time.Millisecond))
	s.expire(now.Add(3*time.Second))
	p := s.paths[0]
	if p.inflight != 0 || p.windowInflight != 0 || p.windowReleased != 1 || p.timeouts != 1 || len(s.pending)!=0 {
		t.Fatalf("incorrect final expiry %+v",p)
	}
}

func TestModelEarlyReleaseOutsideCohort(t *testing.T) {
	now := time.Unix(100,0)
	s := newResolverScheduler(1)
	s.configureRecoveryPacing(now)
	s.paths[0].latency = 80*time.Millisecond
	s.recordStart(now,0,resolverQueryKey{1,"first"},true,false)
	q:=resolverQueryKey{2,"outside"}
	s.recordStart(now.Add(1100*time.Millisecond),0,q,true,false)
	o:=s.pending[resolverPendingKey{0,q}]
	if o.rateEpoch!=0 || o.windowDeadline.IsZero() {
		t.Fatal("admission deadline depends on cohort membership")
	}
	s.expire(now.Add(2600*time.Millisecond))
	if s.paths[0].windowInflight!=0 || len(s.pending)!=2 {
		t.Fatalf("outside-cohort credit not released: %+v",s.paths[0])
	}
}

func TestIndependentDNSWindow(t *testing.T) {
	now := time.Unix(100, 0)
	s := newResolverScheduler(1)
	if err := s.configureDNSWindow("16"); err == nil {
		t.Fatal("unpaced window accepted")
	}
	s.configurePacing([]int{128}, now)
	for _, bad := range []string{"7", "257", "x", "0"} {
		if err := s.configureDNSWindow(bad); err == nil {
			t.Fatalf("invalid window accepted: %s", bad)
		}
	}
	if err := s.configureDNSWindow("16"); err != nil {
		t.Fatal(err)
	}
	for i:=0;i<16;i++ {
		s.recordStart(now,0,resolverQueryKey{uint16(i),fmt.Sprint(i)},true,false)
	}
	if i,_,wait:=s.tryStart(now,resolverQueryKey{99,"blocked"},true,false); i!=-1 || wait<=0 {
		t.Fatal("fixed window was exceeded")
	}
	s.finish(now.Add(80*time.Millisecond),0,resolverQueryKey{0,"0"},true)
	if i,tracked,wait:=s.tryStart(now.Add(80*time.Millisecond),resolverQueryKey{100,"next"},true,false); i!=0 || !tracked || wait!=0 {
		t.Fatalf("released slot not usable: %d %v %v",i,tracked,wait)
	}
	if s.pacing[0].rate!=128 || len(s.autoRate)!=0 || s.model[0].window(128)!=16 {
		t.Fatal("window changed fixed rate policy")
	}
	if err:=s.configureDNSWindow("model"); err!=nil || s.model[0].fixedWindow!=0 {
		t.Fatal("model window unavailable",err)
	}
}

func TestBoundedDNSWindowResistsLatencyTail(t *testing.T) {
	now:=time.Unix(100,0)
	m:=dnsPathModel{boundedWindow:true}
	m.observeRTT(now,80*time.Millisecond,false)
	want:=m.window(128)
	if want!=36 { t.Fatalf("window=%d",want) }
	for i:=0;i<20;i++ {
		m.observeRTT(now.Add(time.Duration(i+1)*100*time.Millisecond),time.Second,i%2==0)
	}
	if m.window(128)!=want || m.replyRTT<800*time.Millisecond {
		t.Fatalf("tail inflated bounded window: %+v",m)
	}
	m.observeRTT(now.Add(6*time.Second),600*time.Millisecond,false)
	if m.baseRTT.minimum()!=80*time.Millisecond { t.Fatal("previous bucket lost") }
	m.baseRTT.advance(now.Add(10*time.Second))
	if m.baseRTT.minimum()!=600*time.Millisecond { t.Fatal("old minimum did not expire") }
	m.baseRTT.advance(now.Add(16*time.Second))
	if m.baseRTT.minimum()!=0 || m.window(128)!=116 { t.Fatal("idle fallback wrong") }
}

func TestBoundedDNSWindowIndependentAdmission(t *testing.T) {
	now:=time.Unix(100,0)
	s:=newResolverScheduler(1)
	s.configureModelPacing(now)
	if err:=s.configureDNSWindow("bounded");err!=nil { t.Fatal(err) }
	s.model[0].observeRTT(now,80*time.Millisecond,false)
	limit:=s.model[0].window(32)
	for i:=0;i<limit;i++ {
		s.recordStart(now,0,resolverQueryKey{uint16(i),fmt.Sprint(i)},true,false)
	}
	if i,_,wait:=s.tryStart(now,resolverQueryKey{99,"blocked"},true,false); i!=-1 || wait<=0 {
		t.Fatal("bounded window exceeded")
	}
	if s.pacing[0].rate!=32 || !s.autoRate[0].model { t.Fatal("window changed rate policy") }
	s.finish(now.Add(80*time.Millisecond),0,resolverQueryKey{0,"0"},true)
	if i,tracked,wait:=s.tryStart(now.Add(80*time.Millisecond),resolverQueryKey{100,"next"},true,false); i!=0 || !tracked || wait!=0 {
		t.Fatal("slot not released")
	}
	if err:=s.configureDNSWindow("model");err!=nil || s.model[0].boundedWindow { t.Fatal("cannot restore model",err) }
}
