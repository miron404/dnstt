package dnstt_client

import (
	"testing"
	"time"
)

func TestQueueTimingSeparatesWaitAndSend(t *testing.T) {
	now:=time.Unix(100,0)
	var s queueTimingStats
	p:=testKCPSegment(kcpCmdAck,1,nil)
	s.enqueue(now,p)
	s.enqueue(now.Add(10*time.Millisecond),p)
	s.dequeue(now.Add(20*time.Millisecond),p)
	s.sent(now.Add(25*time.Millisecond),p)
	s.dequeue(now.Add(40*time.Millisecond),p)
	s.sent(now.Add(45*time.Millisecond),p)
	a:=s.snapshot()
	if a.all.count!=2 || a.ack.total!=50*time.Millisecond || a.ack.max!=30*time.Millisecond || a.send.total!=10*time.Millisecond || s.pending!=0 {
		t.Fatalf("wrong timing %+v pending=%d",a,s.pending)
	}
}

func TestQueueTimingPushBeforeAndAfterUDP(t *testing.T) {
	now:=time.Unix(100,0)
	var s queueTimingStats
	p:=testKCPSegment(kcpCmdPush,1,[]byte{1})
	s.output(now,p)
	s.output(now,p)
	s.sent(now,p)
	s.output(now,p)
	a:=s.snapshot()
	if a.outputPush!=3 || a.repeatBefore!=1 || a.repeatAfter!=1 {
		t.Fatalf("wrong repeat timing %+v",a)
	}
}

func TestQueueTimingBound(t *testing.T) {
	now:=time.Unix(100,0)
	var s queueTimingStats
	p:=testKCPSegment(kcpCmdAck,1,nil)
	for i:=0;i<queueTimingLimit+10;i++ {
		s.enqueue(now,p)
	}
	if s.pending!=queueTimingLimit || s.summary.overflow!=10 {
		t.Fatal("unbounded diagnostic queue")
	}
}
