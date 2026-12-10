package dnstt_client

import (
	"testing"
	"time"
)

func TestOutgoingAgeIncludesPacerHeldPacket(t *testing.T) {
	now:=time.Unix(100,0)
	var q outgoingAge
	q.enqueue(now)
	q.enqueue(now.Add(20*time.Millisecond))
	q.dequeue()
	if age,n,ok:=q.sample(now.Add(100*time.Millisecond)); !ok || n!=2 || age!=100*time.Millisecond {
		t.Fatalf("age with active: %v %d %v",age,n,ok)
	}
	q.finish()
	if age,n,ok:=q.sample(now.Add(100*time.Millisecond)); !ok || n!=1 || age!=80*time.Millisecond {
		t.Fatalf("age after send: %v %d %v",age,n,ok)
	}
	q.dequeue()
	q.finish()
	if age,n,ok:=q.sample(now.Add(time.Second)); !ok || n!=0 || age!=0 {
		t.Fatal("idle queue not empty")
	}
}

func TestOutgoingAgeBoundAndInvalid(t *testing.T) {
	var q outgoingAge
	now:=time.Unix(100,0)
	for i:=0;i<len(q.times);i++ { q.enqueue(now) }
	if _,n,ok:=q.sample(now); !ok || n!=len(q.times) {
		t.Fatal("valid capacity rejected")
	}
	q.enqueue(now)
	if _,_,ok:=q.sample(now); ok {
		t.Fatal("overflow silently accepted")
	}
}

func TestDelayWindowPersistentBacklog(t *testing.T) {
	now:=time.Unix(100,0)
	w:=adaptiveWindow{current:32}
	if got:=w.updateDelay(now,128,600*time.Millisecond,time.Second,1,0,true); got!=32 {
		t.Fatalf("one blocked packet changed window: %d",got)
	}
	w.updateDelay(now,128,600*time.Millisecond,300*time.Millisecond,8,0,true)
	if got:=w.updateDelay(now.Add(100*time.Millisecond),128,600*time.Millisecond,300*time.Millisecond,8,0,true); got!=24 {
		t.Fatalf("persistent age not reduced: %d",got)
	}
	if got:=w.updateDelay(now.Add(200*time.Millisecond),128,600*time.Millisecond,0,0,0,true); got!=24 {
		t.Fatal("growth during drain")
	}
	if got:=w.updateDelay(now.Add(400*time.Millisecond),128,600*time.Millisecond,0,0,0,true); got!=28 {
		t.Fatal("did not resume growth")
	}
	if got:=w.updateDelay(now.Add(500*time.Millisecond),128,600*time.Millisecond,0,0,1,true); got!=21 {
		t.Fatal("drop did not override cooldown")
	}
}

func TestDelayWindowIdleHighRTT(t *testing.T) {
	now:=time.Unix(100,0)
	w:=adaptiveWindow{current:16}
	for i:=0;i<20;i++ {
		w.updateDelay(now.Add(time.Duration(i)*100*time.Millisecond),128,600*time.Millisecond,0,0,0,false)
	}
	if w.current!=16 { t.Fatal("stale growth") }
	for i:=0;i<20;i++ {
		w.updateDelay(now.Add(time.Duration(i)*100*time.Millisecond),128,600*time.Millisecond,0,0,0,true)
	}
	if w.current!=64 { t.Fatal("high RTT failed to grow") }
}
