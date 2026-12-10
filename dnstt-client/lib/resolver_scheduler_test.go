package dnstt_client

import (
	"fmt"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func TestResolverSchedulerCorrelation(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	q := resolverQueryKey{42, "a.t.example.com"}
	i, ok := s.start(now, q, true, false)
	if i != 0 || !ok {
		t.Fatalf("first query: %d %v", i, ok)
	}
	s.finish(now.Add(time.Millisecond), 1, q, true)
	s.finish(now.Add(time.Millisecond), 0, resolverQueryKey{42, "b.t.example.com"}, true)
	if s.paths[0].inflight != 1 || s.paths[0].latency != 0 {
		t.Fatal("unmatched response affected path")
	}
	s.finish(now.Add(50*time.Millisecond), 0, q, true)
	s.finish(now.Add(100*time.Millisecond), 0, q, false)
	if s.paths[0].inflight != 0 || s.paths[0].latency != 50*time.Millisecond || s.paths[0].failures != 0 {
		t.Fatalf("bad matched response state: %+v", s.paths[0])
	}
}

func TestResolverSchedulerTimeoutAndRecovery(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	// Send three unanswered queries to the first path and verify the
	// second path. Set up the state explicitly to avoid timing randomness.
	for i := 0; i < 3; i++ {
		q := resolverQueryKey{uint16(i), "a"}
		s.pending[resolverPendingKey{0, q}] = resolverObservation{sent: now}
		s.paths[0].inflight++
	}
	q := resolverQueryKey{4, "b"}
	s.pending[resolverPendingKey{1, q}] = resolverObservation{sent: now}
	s.paths[1].inflight++
	s.paths[1].lastAttempt = now
	s.finish(now.Add(100*time.Millisecond), 1, q, true)
	now = now.Add(resolverFeedbackTimeout)
	i, _ := s.start(now, resolverQueryKey{5, "c"}, true, false)
	if i != 1 || s.paths[0].inflight != 0 || s.paths[0].failures != 3 {
		t.Fatalf("failed path was not cooled down: %d %+v", i, s.paths[0])
	}
	s.finish(now.Add(100*time.Millisecond), 1, resolverQueryKey{5, "c"}, true)
	now = now.Add(resolverCooldown)
	i, _ = s.start(now, resolverQueryKey{6, "d"}, true, false)
	if i != 0 {
		t.Fatalf("cooled path was not re-probed: %d", i)
	}
	s.finish(now.Add(100*time.Millisecond), 0, resolverQueryKey{6, "d"}, true)
	if s.paths[0].failures != 0 || !s.paths[0].cooldownUntil.IsZero() {
		t.Fatalf("path failed to recover: %+v", s.paths[0])
	}
}

func TestResolverSchedulerBoundedAndNeverAllExcluded(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	s.paths[0].cooldownUntil = now.Add(time.Second)
	s.paths[1].cooldownUntil = now.Add(2*time.Second)
	if i := s.choose(now, false); i != 0 {
		t.Fatalf("all-cooldown fallback = %d", i)
	}
	for i := 0; i < resolverMaxPending+20; i++ {
		s.start(now, resolverQueryKey{uint16(i), fmt.Sprint(i)}, true, false)
	}
	if len(s.pending) != resolverMaxPending {
		t.Fatalf("pending map length = %d", len(s.pending))
	}
	s.start(now.Add(resolverFeedbackTimeout), resolverQueryKey{1, "new"}, true, false)
	if len(s.pending) != 1 {
		t.Fatalf("expired transactions were retained: %d", len(s.pending))
	}
}

func TestResolverDNSReply(t *testing.T) {
	qname, err := dns.ParseName("AbC.t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	msg := dns.Message{
		ID: 23, Flags: 0x8000,
		Question: []dns.Question{{Name: qname, Type: dns.RRTypeTXT, Class: dns.ClassIN}},
		Answer: []dns.RR{{Name: qname, Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: dns.EncodeRDataTXT(nil)}},
	}
	wire, err := msg.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	key, valid, usable := resolverDNSReply(wire)
	if !valid || !usable || key.id != 23 || key.name != "abc.t.example.com" {
		t.Fatalf("valid empty TXT response not recognized: %+v %v %v", key, valid, usable)
	}
	msg.Flags |= 0x0200
	wire, err = msg.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	_, valid, usable = resolverDNSReply(wire)
	if !valid || usable {
		t.Fatal("truncated answer treated as success")
	}
	msg.Flags = 0x8002
	wire, err = msg.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	_, valid, usable = resolverDNSReply(wire)
	if !valid || usable {
		t.Fatal("SERVFAIL treated as success")
	}
}

func TestResolverSchedulerOldTimeoutDoesNotSuspendWorkingPath(t *testing.T) {
	s := newResolverScheduler(1)
	start := time.Unix(100, 0)
	for i := 0; i < 4; i++ {
		s.start(start, resolverQueryKey{uint16(i), "old"}, true, false)
	}
	s.finish(start.Add(time.Second), 0, resolverQueryKey{3, "old"}, true)
	now := start.Add(resolverFeedbackTimeout)
	s.start(now, resolverQueryKey{5, "new"}, true, false)
	p := &s.paths[0]
	if p.failures != 0 || !p.cooldownUntil.IsZero() || p.success >= 1 {
		t.Fatalf("old losses should lower success but not suspend working path: %+v", p)
	}
	// Losses from requests sent after the last confirmed success still
	// count as consecutive failures and can cool down the path.
	s.finish(now, 0, resolverQueryKey{5, "new"}, false)
	for i := 0; i < 2; i++ {
		q := resolverQueryKey{uint16(6 + i), "new"}
		s.start(now, q, true, false)
		s.finish(now, 0, q, false)
	}
	if p.failures != 3 || !p.cooldownUntil.After(now) {
		t.Fatalf("new failures did not trigger cooldown: %+v", p)
	}
}

func TestResolverSchedulerSeparatesQueryClasses(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	// The first path is faster for data, but its empty polls are held
	// longer. A poll response must not overwrite data reply latency.
	for i, dataLatency := range []time.Duration{20 * time.Millisecond, 100 * time.Millisecond} {
		key := resolverPendingKey{i, resolverQueryKey{uint16(i), "data"}}
		s.pending[key] = resolverObservation{sent: now}
		s.paths[i].inflight++
		s.finish(now.Add(dataLatency), i, key.resolverQueryKey, true)
	}
	for i, pollLatency := range []time.Duration{time.Second, 200 * time.Millisecond} {
		key := resolverPendingKey{i, resolverQueryKey{uint16(i), "poll"}}
		s.pending[key] = resolverObservation{sent: now, poll: true}
		s.paths[i].inflight++
		s.finish(now.Add(pollLatency), i, key.resolverQueryKey, true)
		s.paths[i].lastAttempt = now.Add(time.Second)
	}
	now = now.Add(time.Second)
	if s.paths[0].latency != 20*time.Millisecond || s.paths[0].pollLatency != time.Second {
		t.Fatalf("mixed query-class latency: %+v", s.paths[0])
	}
	if i := s.choose(now, false); i != 0 {
		t.Fatalf("data selected path %d, want 0", i)
	}
	if i := s.choose(now, true); i != 1 {
		t.Fatalf("poll selected path %d, want 1", i)
	}
}

func TestResolverSchedulerBoundsUnverifiedProbes(t *testing.T) {
	s := newResolverScheduler(2)
	now := time.Unix(100, 0)
	s.paths[0].lastSuccess = now
	s.paths[0].lastAttempt = now
	s.paths[0].latency = time.Second
	i, _ := s.start(now, resolverQueryKey{1, "probe"}, true, false)
	if i != 1 {
		t.Fatalf("unverified path was not probed: %d", i)
	}
	for j := 0; j < 20; j++ {
		i, _ := s.start(now, resolverQueryKey{uint16(j+2), "data"}, true, false)
		if i != 0 {
			t.Fatalf("sent extra work to unverified path: %d", i)
		}
	}
	// Without a verified path, the probe rule cannot prevent progress.
	s.paths[0].lastSuccess = time.Time{}
	if i := s.choose(now, false); i != 1 {
		t.Fatalf("bootstrap fallback did not choose usable path: %d", i)
	}
}

func TestResolverReplyOutcomeClassification(t *testing.T) {
	name,err:=dns.ParseName("a.t.example.com")
	if err!=nil { t.Fatal(err) }
	for _,tc:=range []struct{flags uint16; want resolverOutcome}{
		{0x8002,replyServfail},{0x8003,replyNXDomain},{0x8005,replyRefused},
		{0x8001,replyOtherRcode},{0x8202,replyTruncated},{0x8000,replyInvalidAnswer},
	} {
		m:=dns.Message{ID:1,Flags:tc.flags,Question:[]dns.Question{{Name:name,Type:dns.RRTypeTXT,Class:dns.ClassIN}}}
		wire,err:=m.WireFormat()
		if err!=nil { t.Fatal(err) }
		_,valid,got:=classifyResolverReply(wire)
		if !valid || got!=tc.want { t.Fatalf("flags %x: %v %v",tc.flags,valid,got) }
	}
}

func TestResolverOutcomesKeepFeedbackSemantics(t *testing.T) {
	s:=newResolverScheduler(1)
	now:=time.Unix(100,0)
	for i,outcome:=range []resolverOutcome{replyServfail,replyLocalWrite,replyUsable} {
		q:=resolverQueryKey{uint16(i),"a"}
		s.start(now,q,true,false)
		s.finishOutcome(now.Add(time.Millisecond),0,q,outcome)
		s.finishOutcome(now.Add(2*time.Millisecond),0,q,outcome)
	}
	p:=s.peekPaths()[0]
	if p.matchedError!=2 || p.matchedOK!=1 || p.inflight!=0 || p.outcomes[replyServfail]!=1 || p.outcomes[replyLocalWrite]!=1 || p.unmatchedReplies!=2 {
		t.Fatalf("incorrect outcome accounting: %+v",p)
	}
}
