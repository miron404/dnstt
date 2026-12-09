package dnstt_client

import (
	"encoding/binary"
	"testing"
)

func testKCPSegment(cmd byte, seq uint32, payload []byte) []byte {
	p := make([]byte, kcpHeaderLen+len(payload))
	p[4] = cmd
	binary.LittleEndian.PutUint32(p[12:16], seq)
	binary.LittleEndian.PutUint32(p[20:24], uint32(len(payload)))
	copy(p[kcpHeaderLen:], payload)
	return p
}

func TestKCPWireStats(t *testing.T) {
	s := new(kcpWireStats)
	push := testKCPSegment(kcpCmdPush, 0, []byte{1, 2, 3})
	ack := testKCPSegment(kcpCmdAck, 0, nil)
	s.observe(append(append([]byte(nil), push...), ack...))
	s.observe(push)
	s.observe(ack)
	s.observe(testKCPSegment(kcpCmdWindowAsk, 0, nil))
	if s.push.Load() != 2 || s.repeated.Load() != 1 || s.ack.Load() != 2 || s.ackOnly.Load() != 1 {
		t.Fatal("incorrect KCP wire counters")
	}
	s.observe(append(append([]byte(nil), push...), 1))
	if s.invalid.Load() != 1 || s.push.Load() != 2 {
		t.Fatal("malformed datagram partially affected counters")
	}
	s.observe(testKCPSegment(kcpCmdPush, kcpHistorySize, []byte{1}))
	s.observe(push)
	if s.repeated.Load() != 1 {
		t.Fatal("evicted sequence incorrectly matched")
	}
}

func TestKCPWirePayloadClasses(t *testing.T) {
	s := new(kcpWireStats)
	push := testKCPSegment(kcpCmdPush, 3, []byte{1,2,3})
	ack := testKCPSegment(kcpCmdAck, 1, nil)
	if class := s.observe(push); class != kcpClassPush {
		t.Fatalf("push class = %v",class)
	}
	if class := s.observe(append(append([]byte(nil),push...),ack...)); class != kcpClassPush|kcpClassAck {
		t.Fatalf("mixed class = %v",class)
	}
	if class := s.observe(ack); class != kcpClassAck {
		t.Fatalf("ack class = %v",class)
	}
	if got:=s.uniquePushBytes.Load(); got!=3 {
		t.Fatalf("unique push bytes = %d",got)
	}
	binary.LittleEndian.PutUint32(push[:4],1)
	s.observe(push)
	if got:=s.uniquePushBytes.Load(); got!=6 {
		t.Fatalf("different conv not counted: %d",got)
	}
	if class:=s.observe([]byte{1}); class!=kcpClassInvalid {
		t.Fatalf("invalid class = %v",class)
	}
}

func TestReplyComposition(t *testing.T) {
	s:=new(udpSessionStats)
	for _,class:=range []kcpPacketClass{0,kcpClassPush,kcpClassPush|kcpClassAck,kcpClassAck,kcpClassControl,kcpClassInvalid|kcpClassPush} {
		s.recordReplyComposition(class,12)
	}
	for i:=range s.replyClasses {
		if got:=s.replyClasses[i].Load(); got!=1 {
			t.Fatalf("class %d count = %d",i,got)
		}
	}
	if s.decodedTXTBytes.Load()!=72 {
		t.Fatal("wrong TXT count")
	}
}
