package dnstt_client

import (
	"sync"
	"time"
)

type ackTimingSlot struct {
	conv, seq uint32
	first time.Time
	acked bool
}

type ackTimingSummary struct {
	samples, unmatched, repeat, over50, over200 uint64
	total, max time.Duration
}

// Observe the first client-side arrival of a PUSH and the first matching
// explicit ACK in a successfully written DNS query. This measures client
// receive-to-send delay, including KCP processing, queues and pacing.
// It does not measure server RTT, cumulative UNA acknowledgements, or
// exact queue residence. Bounded history; no contents retained.
type ackTimingStats struct {
	mu sync.Mutex
	slots [kcpHistorySize]ackTimingSlot
	summary ackTimingSummary
}

func (a *ackTimingStats) received(now time.Time,p []byte) {
	if !walkKCPSegments(p,nil) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	walkKCPSegments(p,func(cmd byte,conv,seq,length uint32) {
		if cmd!=kcpCmdPush {
			return
		}
		s:=&a.slots[seq%kcpHistorySize]
		if s.first.IsZero() || s.conv!=conv || s.seq!=seq {
			*s=ackTimingSlot{conv:conv,seq:seq,first:now}
		}
	})
}

func (a *ackTimingStats) sent(now time.Time,p []byte) {
	if !walkKCPSegments(p,nil) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	walkKCPSegments(p,func(cmd byte,conv,seq,length uint32) {
		if cmd!=kcpCmdAck {
			return
		}
		s:=&a.slots[seq%kcpHistorySize]
		if s.first.IsZero() || s.conv!=conv || s.seq!=seq {
			a.summary.unmatched++
			return
		}
		if s.acked {
			a.summary.repeat++
			return
		}
		s.acked=true
		delay:=max(time.Duration(0),now.Sub(s.first))
		a.summary.samples++
		a.summary.total+=delay
		a.summary.max=max(a.summary.max,delay)
		if delay>=50*time.Millisecond {
			a.summary.over50++
		}
		if delay>=200*time.Millisecond {
			a.summary.over200++
		}
	})
}

func (a *ackTimingStats) snapshot() ackTimingSummary {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.summary
}
