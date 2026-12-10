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

// The ablation changes only the ordinary growth gate. It retains
// demand checks, the model sample, and the original severe-loss cut.
func TestModelGrowthGateAblation(t *testing.T) {
	start := time.Unix(100, 0)
	for _, tc := range []struct {
		name string
		sent, usable int
		model, ablation float64
	}{
		{"lossless-tail", 32, 32, 32, 40},
		{"moderate-loss-tail", 32, 30, 32, 36},
		{"severe-loss-tail", 32, 16, 11, 11},
		{"sparse-demand", 8, 8, 32, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sample float64
			for _, bypass := range []bool{false, true} {
				s := newResolverScheduler(1)
				if bypass {
					s.configureModelGrowthAblation(start)
				} else {
					s.configureModelPacing(start)
				}
				a, b := &s.autoRate[0], &s.pacing[0]
				if !a.model || !a.delivery || a.startup || a.ignoreGrowthGate != bypass || len(s.model) != 1 {
					t.Fatal("ablation changed model configuration")
				}
				for i := 0; i < tc.sent; i++ {
					a.record(start.Add(time.Duration(i)*time.Second/32))
				}
				for i := 0; i < tc.sent; i++ {
					ok := i < tc.usable
					if ok {
						a.recordReplyTime(start.Add(100*time.Millisecond + time.Duration(i)*1600*time.Millisecond/time.Duration(tc.usable-1)))
					}
					a.observe(a.epoch, ok)
				}
				a.adjust(start.Add(3*time.Second), b)
				want := tc.model
				if bypass {
					want = tc.ablation
					if a.deliveryQPS != sample {
						t.Fatal("ablation changed delivery sample")
					}
				} else {
					sample = a.deliveryQPS
				}
				if b.rate != want {
					t.Fatalf("bypass=%v rate=%v want=%v sample=%.3f", bypass, b.rate, want, a.deliveryQPS)
				}
			}
		})
	}
}
