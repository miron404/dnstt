package dnstt_client

import (
	"crypto/sha256"
	"sync"
	"time"
)

const queueTimingLimit=256

type timingAggregate struct {
	count uint64
	total,max time.Duration
}

func (a *timingAggregate) add(d time.Duration) {
	d=max(d,0)
	a.count++
	a.total+=d
	a.max=max(a.max,d)
}

type queueTimingSummary struct {
	all,ack,push,send timingAggregate
	unmatched,overflow,outputPush,repeatBefore,repeatAfter,evictions uint64
}

type outputSequence struct {
	conv,seq uint32
	valid,sent bool
}

// A diagnostics-only FIFO of accepted packet fingerprints, synchronized
// with WriteTo and the sole DNS send loop. It retains no packet contents.
// The queue is bounded independently of the transport queue.
type queueTimingStats struct {
	mu sync.Mutex
	entries map[[32]byte][]time.Time
	pending int
	dequeued time.Time
	history [kcpHistorySize]outputSequence
	summary queueTimingSummary
}

// output and enqueue are called with mu held.
func (s *queueTimingStats) output(now time.Time,p []byte) {
	if !walkKCPSegments(p,nil) {
		return
	}
	walkKCPSegments(p,func(cmd byte,conv,seq,length uint32) {
		if cmd!=kcpCmdPush {
			return
		}
		s.summary.outputPush++
		h:=&s.history[seq%kcpHistorySize]
		if h.valid && h.conv==conv && h.seq==seq {
			if h.sent {
				s.summary.repeatAfter++
			} else {
				s.summary.repeatBefore++
			}
			return
		}
		if h.valid {
			s.summary.evictions++
		}
		*h=outputSequence{conv:conv,seq:seq,valid:true}
	})
}

func (s *queueTimingStats) enqueue(now time.Time,p []byte) {
	if s.pending>=queueTimingLimit {
		s.summary.overflow++
		return
	}
	if s.entries==nil {
		s.entries=make(map[[32]byte][]time.Time)
	}
	key:=sha256.Sum256(p)
	s.entries[key]=append(s.entries[key],now)
	s.pending++
}

func (s *queueTimingStats) dequeue(now time.Time,p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dequeued=now
	key:=sha256.Sum256(p)
	times:=s.entries[key]
	if len(times)==0 {
		s.summary.unmatched++
		return
	}
	at:=times[0]
	if len(times)==1 {
		delete(s.entries,key)
	} else {
		s.entries[key]=times[1:]
	}
	s.pending--
	delay:=now.Sub(at)
	s.summary.all.add(delay)
	var class kcpPacketClass
	if walkKCPSegments(p,nil) {
		walkKCPSegments(p,func(cmd byte,conv,seq,length uint32) {
			switch cmd {
			case kcpCmdPush: class|=kcpClassPush
			case kcpCmdAck: class|=kcpClassAck
			default: class|=kcpClassControl
			}
		})
	}
	if class==kcpClassAck {
		s.summary.ack.add(delay)
	} else if class&kcpClassPush!=0 {
		s.summary.push.add(delay)
	}
}

func (s *queueTimingStats) sent(now time.Time,p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dequeued.IsZero() {
		s.summary.send.add(now.Sub(s.dequeued))
		s.dequeued=time.Time{}
	}
	if !walkKCPSegments(p,nil) {
		return
	}
	walkKCPSegments(p,func(cmd byte,conv,seq,length uint32) {
		if cmd==kcpCmdPush {
			h:=&s.history[seq%kcpHistorySize]
			if h.valid && h.conv==conv && h.seq==seq {
				h.sent=true
			}
		}
	})
}

func (s *queueTimingStats) snapshot() queueTimingSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.summary
}
