package dnstt_client

import (
	"fmt"
	"sort"
	"testing"
	"time"
)

// Characterize the current growth gate independently of DNS admission,
// KCP, and relay drops. The synthetic timing uses the bounded-window
// tail scenario's 80 ms base RTT and 800 ms extra delay every ninth
// reply. Sweep its phase relative to the one-second send cohort.
func TestModelGrowthGateWithLosslessReplyTails(t *testing.T) {
	const rate = 32
	start := time.Unix(100, 0)
	for phase := -1; phase < 9; phase++ {
		t.Run(fmt.Sprintf("phase_%d", phase), func(t *testing.T) {
			model := autoRateController{model: true, delivery: true}
			delivery := autoRateController{delivery: true}
			mb := newResolverBucket(rate, start)
			db := newResolverBucket(rate, start)
			replies := make([]time.Time, 0, rate)
			for i := 0; i < rate; i++ {
				at := start.Add(time.Duration(i) * time.Second / rate)
				model.record(at)
				delivery.record(at)
				delay := 80 * time.Millisecond
				if phase >= 0 && i%9 == phase {
					delay += 800 * time.Millisecond
				}
				replies = append(replies, at.Add(delay))
			}
			sort.Slice(replies, func(i, j int) bool {
				return replies[i].Before(replies[j])
			})
			// Simulate completed feedback in arrival order, including
			// attempts to advance both controllers at the cohort boundary.
			cutoff := start.Add(time.Second)
			for _, at := range replies {
				if at.Before(cutoff) {
					model.recordReplyTime(at)
					model.observe(model.epoch, true)
					delivery.observe(delivery.epoch, true)
				}
			}
			model.adjust(cutoff, &mb)
			delivery.adjust(cutoff, &db)
			if mb.rate != rate || db.rate != rate {
				t.Fatal("controller advanced before all replies completed")
			}
			for _, at := range replies {
				if !at.Before(cutoff) {
					model.recordReplyTime(at)
					model.observe(model.epoch, true)
					delivery.observe(delivery.epoch, true)
				}
			}
			last := replies[len(replies)-1]
			model.adjust(last, &mb)
			delivery.adjust(last, &db)
			if db.rate != 40 {
				t.Fatalf("delivery growth=%v, want 40", db.rate)
			}
			want := float64(rate)
			if phase == -1 {
				want = 40
			}
			if mb.rate != want {
				t.Fatalf("model growth=%v, want %v (delivery sample %.3f)", mb.rate, want, model.deliveryQPS)
			}
			t.Logf("all %d replies usable; cohort closes after %v; model sample=%.3f QPS; next rate model=%v delivery=%v",
				rate, last.Sub(start), model.deliveryQPS, mb.rate, db.rate)
		})
	}
}
