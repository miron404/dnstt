package dnstt_client

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestACKTimingFirstArrivalAndFirstSend(t *testing.T) {
	now:=time.Unix(100,0)
	var a ackTimingStats
	push:=testKCPSegment(kcpCmdPush,7,[]byte{1})
	ack:=testKCPSegment(kcpCmdAck,7,nil)
	a.received(now,push)
	a.received(now.Add(30*time.Millisecond),push)
	a.sent(now.Add(60*time.Millisecond),ack)
	a.sent(now.Add(time.Second),ack)
	got:=a.snapshot()
	if got.samples!=1 || got.repeat!=1 || got.total!=60*time.Millisecond || got.max!=60*time.Millisecond || got.over50!=1 || got.over200!=0 {
		t.Fatalf("incorrect ACK timing: %+v",got)
	}
}

func TestACKTimingRejectsMalformedAndOtherConversation(t *testing.T) {
	now:=time.Unix(100,0)
	var a ackTimingStats
	push:=testKCPSegment(kcpCmdPush,8,[]byte{1})
	ack:=testKCPSegment(kcpCmdAck,8,nil)
	a.received(now,append(append([]byte(nil),push...),1))
	a.sent(now,ack)
	a.received(now,push)
	binary.LittleEndian.PutUint32(ack[:4],1)
	a.sent(now,ack)
	binary.LittleEndian.PutUint32(ack[:4],0)
	a.sent(now.Add(250*time.Millisecond),ack)
	got:=a.snapshot()
	if got.samples!=1 || got.unmatched!=2 || got.over200!=1 {
		t.Fatalf("incorrect ACK identity: %+v",got)
	}
}
