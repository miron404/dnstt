package dnstt_client

import (
	"encoding/binary"
	"sync/atomic"
)

const (
	kcpHeaderLen = 24
	kcpCmdPush = 81
	kcpCmdAck = 82
	kcpCmdWindowAsk = 83
	kcpCmdWindowTell = 84
	kcpHistorySize = 4096
)

type kcpSequenceSlot struct {
	seq uint32
	valid bool
}

// kcpWireStats observes successfully sent raw KCP datagrams (DNSTT uses
// neither KCP FEC nor packet-level encryption). The history is owned only
// by the DNS send loop. Counters may be read by diagnostics concurrently.
type kcpWireStats struct {
	history [kcpHistorySize]kcpSequenceSlot
	push atomic.Uint64
	repeated atomic.Uint64
	ack atomic.Uint64
	ackOnly atomic.Uint64
	invalid atomic.Uint64
}

// Walk twice so malformed datagrams never partially update counters.
// This is diagnostics only and does not filter or modify traffic.
func walkKCPSegments(p []byte, visit func(cmd byte, seq uint32)) bool {
	if len(p) == 0 {
		return false
	}
	for len(p) != 0 {
		if len(p) < kcpHeaderLen {
			return false
		}
		cmd := p[4]
		if cmd < kcpCmdPush || cmd > kcpCmdWindowTell {
			return false
		}
		n := binary.LittleEndian.Uint32(p[20:24])
		if uint64(n) > uint64(len(p)-kcpHeaderLen) {
			return false
		}
		if visit != nil {
			visit(cmd, binary.LittleEndian.Uint32(p[12:16]))
		}
		p = p[kcpHeaderLen+int(n):]
	}
	return true
}

func (s *kcpWireStats) observe(p []byte) {
	if !walkKCPSegments(p, nil) {
		s.invalid.Add(1)
		return
	}
	onlyAck := true
	walkKCPSegments(p, func(cmd byte, seq uint32) {
		switch cmd {
		case kcpCmdPush:
			onlyAck = false
			s.push.Add(1)
			slot := &s.history[seq%kcpHistorySize]
			if slot.valid && slot.seq == seq {
				s.repeated.Add(1)
			}
			*slot = kcpSequenceSlot{seq: seq, valid: true}
		case kcpCmdAck:
			s.ack.Add(1)
		default:
			onlyAck = false
		}
	})
	if onlyAck {
		s.ackOnly.Add(1)
	}
}
