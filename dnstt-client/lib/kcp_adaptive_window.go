package dnstt_client

import (
	"math"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const (
	initialAdaptiveWindow = 16
	minAdaptiveWindow = 8
	windowSamplePeriod = 250 * time.Millisecond
)

// adaptiveWindow is an experimental client send-window controller. DNS
// queries and KCP segments are not equivalent, and DNS reply time may
// include server hold: the BDP-like estimate is only a target, not a
// measured congestion window. Queue pressure takes precedence.
type adaptiveWindow struct {
	current int
	highSamples int
	lastDrops uint64
	lastCut time.Time
}

func (w *adaptiveWindow) update(rate float64, latency time.Duration, depth int, drops uint64, fresh bool) int {
	limit := turbotunnel.QueueSize / 2
	target := w.current
	if fresh && rate > 0 && latency > 0 {
		target = max(minAdaptiveWindow, min(limit, int(math.Ceil(min(float64(limit), 1.25*rate*latency.Seconds())))+4))
	}
	// Approximate 200 ms of queued queries, with bounds to avoid either
	// tiny thresholds or allowing a nearly full queue.
	threshold := max(8, min(32, int(math.Ceil(min(rate, 160)*0.2))))
	if depth > threshold {
		w.highSamples++
	} else {
		w.highSamples = 0
	}
	dropped := drops > w.lastDrops
	w.lastDrops = drops
	switch {
	case dropped || w.highSamples >= 2:
		w.current = max(minAdaptiveWindow, min(target, w.current*3/4))
		w.highSamples = 0
	case target < w.current:
		w.current = max(target, w.current-4)
	case fresh && target > w.current && depth <= threshold/2:
		w.current = min(target, w.current+4)
	}
	return w.current
}

// The worker owns its controller state and stops before the session is
// closed. It never modifies KCP's receive window, retransmission logic,
// wire format or DNS pacer. Only used with one configured paced resolver.
func (c *DNSPacketConn) startAdaptiveKCPWindow(conn *kcp.UDPSession) func() {
	multi := c.transport.(*multiUDPConn)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		period:=windowSamplePeriod
		if c.queueAge!=nil {
			period=100*time.Millisecond
		}
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		w := adaptiveWindow{current: initialAdaptiveWindow}
		for {
			select {
			case <-stop:
				return
			case <-c.Done():
				return
			case <-ticker.C:
				now := time.Now()
				p := multi.adaptive.peekPaths()[0]
				depth, _ := c.OutgoingQueueDepth(c.peer)
				_, drops := c.QueueDrops()
				fresh := !p.lastDataSuccess.IsZero() && now.Sub(p.lastDataSuccess) <= 5*time.Second && !now.Before(p.cooldownUntil)
				previous := w.current
				var next int
				if c.queueAge!=nil {
					age,count,valid:=c.queueAge.sample(now)
					if valid {
						next=w.updateDelay(now,p.pacingRate,p.latency,age,count,drops,fresh)
					} else {
						next=w.update(p.pacingRate,p.latency,depth,drops,fresh)
					}
				} else {
					next=w.update(p.pacingRate,p.latency,depth,drops,fresh)
				}
				if next == previous {
					continue
				}
				conn.SetWindowSize(next, turbotunnel.QueueSize/2)
				if c.stats != nil {
					c.stats.kcpWindow.Store(int32(next))
					if next > previous {
						c.stats.kcpWindowIncreases.Add(1)
					} else {
						c.stats.kcpWindowDecreases.Add(1)
					}
				}
			}
		}
	}()
	return func() { close(stop); <-done }
}

// Queue-age experiment: actual age of the oldest admitted packet,
// including the packet held by the pacer, rather than depth/rate.
// A single stalled packet suppresses growth but is not a backlog signal.
func (w *adaptiveWindow) updateDelay(now time.Time, rate float64, latency, age time.Duration, count int, drops uint64, fresh bool) int {
	limit:=turbotunnel.QueueSize/2
	target:=w.current
	if fresh && rate>0 && latency>0 {
		target=max(minAdaptiveWindow,min(limit,int(math.Ceil(min(float64(limit),1.25*rate*latency.Seconds())))+4))
	}
	budget:=max(100*time.Millisecond,min(250*time.Millisecond,latency/3))
	if rate>0 {
		budget=max(budget,time.Duration(2*float64(time.Second)/rate))
	}
	if count>=2 && age>budget {
		w.highSamples++
	} else {
		w.highSamples=0
	}
	dropped:=drops>w.lastDrops
	w.lastDrops=drops
	switch {
	case dropped || (w.highSamples>=2 && (w.lastCut.IsZero() || now.Sub(w.lastCut)>=300*time.Millisecond)):
		w.current=max(minAdaptiveWindow,min(target,w.current*3/4))
		w.highSamples=0
		w.lastCut=now
	case target<w.current:
		w.current=max(target,w.current-4)
	case fresh && target>w.current && age<=budget/2 && (w.lastCut.IsZero() || now.Sub(w.lastCut)>=300*time.Millisecond):
		w.current=min(target,w.current+4)
	}
	return w.current
}
