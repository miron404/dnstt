package dnstt_client

import (
	"fmt"
	"sort"
	"testing"
	"time"
)

func TestRobustGrowthLosslessTailPhases(t *testing.T) {
	const rate = 32
	start := time.Unix(100, 0)
	for phase := -1; phase < 9; phase++ {
		t.Run(fmt.Sprint(phase), func(t *testing.T) {
			s := newResolverScheduler(1)
			s.configureRobustGrowthPacing(start)
			a, b := &s.autoRate[0], &s.pacing[0]
			if !a.robustGrowth || !a.model || !a.delivery || a.startup || a.ignoreGrowthGate || len(s.model) != 1 {
				t.Fatal("wrong robust profile configuration")
			}
			replies := make([]time.Time, 0, rate)
			for i := 0; i < rate; i++ {
				at := start.Add(time.Duration(i)*time.Second/rate)
				a.record(at)
				delay := 80*time.Millisecond
				if phase >= 0 && i%9 == phase {
					delay += 800*time.Millisecond
				}
				replies = append(replies, at.Add(delay))
			}
			sort.Slice(replies, func(i,j int) bool { return replies[i].Before(replies[j]) })
			for i, at := range replies {
				a.recordReplyTime(at)
				a.observe(a.epoch, true)
				if i == len(replies)-2 {
					a.adjust(start.Add(time.Second), b)
					if b.rate != rate { t.Fatal("advanced with pending feedback") }
				}
			}
			sample := a.prefixDeliveryRate(rate,1)
			b.tokens = 0.5
			a.adjust(replies[len(replies)-1], b)
			want := float64(36)
			if phase == -1 { want = 40 }
			if b.rate != want || len(a.replyTimes) != 0 || b.tokens != 0.5 {
				t.Fatalf("phase=%d rate=%v want=%v prefix=%.3f", phase, b.rate, want, sample)
			}
			t.Logf("phase=%d prefix=%.3f full=%.3f next=%.0f",phase,sample,a.deliveryQPS,b.rate)
		})
	}
}

func TestRobustGrowthKeepsExistingGuards(t *testing.T) {
	start := time.Unix(100,0)
	for _, tc := range []struct {
		name string
		sent, usable int
		span time.Duration
		want float64
	}{
		{"uniform-slow",32,32,2*time.Second,32},
		{"moderate-loss",32,30,1600*time.Millisecond,32},
		{"severe-loss",32,16,1600*time.Millisecond,11},
		{"sparse",8,8,2*time.Second,32},
	} {
		t.Run(tc.name,func(t *testing.T) {
			a := autoRateController{model:true,delivery:true,robustGrowth:true}
			b := newResolverBucket(32,start)
			for i:=0;i<tc.sent;i++ { a.record(start.Add(time.Duration(i)*time.Second/32)) }
			for i:=0;i<tc.sent;i++ {
				ok := i<tc.usable
				if ok { a.recordReplyTime(start.Add(80*time.Millisecond+time.Duration(i)*tc.span/time.Duration(tc.usable-1))) }
				a.observe(a.epoch,ok)
			}
			a.adjust(start.Add(3*time.Second),&b)
			if b.rate!=tc.want { t.Fatalf("rate=%v want=%v",b.rate,tc.want) }
		})
	}
}

func TestRobustGrowthSampleBound(t *testing.T) {
	a:=autoRateController{robustGrowth:true}
	now:=time.Unix(100,0)
	for i:=0;i<autoMaxQPS+9;i++ {
		a.record(now)
		a.recordReplyTime(now)
		a.observe(a.epoch,true)
	}
	if len(a.replyTimes)!=autoMaxQPS+8 || a.prefixDeliveryRate(256,1)!=0 {
		t.Fatal("overflowed sample enabled fallback")
	}
}
