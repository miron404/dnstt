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
