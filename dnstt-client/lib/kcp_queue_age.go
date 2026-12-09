package dnstt_client

import (
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Single FIFO, single send worker. A dequeue can remove one item from
// the channel before obtaining mu; reserve one additional timestamp.
// Only accepted writes are tracked. Invalid tracking falls back to
// the existing depth controller, not an unbounded allocation.
type outgoingAge struct {
	mu sync.Mutex
	times [turbotunnel.QueueSize+1]time.Time
	head,count int
	active time.Time
	invalid bool
}

// enqueue requires mu held by WriteTo across actual queue admission.
func (q *outgoingAge) enqueue(now time.Time) {
	if q.invalid { return }
	if q.count==len(q.times) {
		q.invalid=true
		return
	}
	q.times[(q.head+q.count)%len(q.times)]=now
	q.count++
}

func (q *outgoingAge) dequeue() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.invalid { return }
	if q.count==0 || !q.active.IsZero() {
		q.invalid=true
		return
	}
	q.active=q.times[q.head]
	q.times[q.head]=time.Time{}
	q.head=(q.head+1)%len(q.times)
	q.count--
}

func (q *outgoingAge) finish() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.active=time.Time{}
}

func (q *outgoingAge) sample(now time.Time) (time.Duration,int,bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.invalid { return 0,0,false }
	oldest,count:=q.active,q.count
	if !q.active.IsZero() {
		count++
	}
	if oldest.IsZero() && q.count!=0 {
		oldest=q.times[q.head]
	}
	if oldest.IsZero() { return 0,count,true }
	return max(0,now.Sub(oldest)),count,true
}
