package main

import (
	"fmt"
	"os"
	"testing"
	"time"

	client "www.bamsoftware.com/git/dnstt.git/dnstt-client/lib"
)

// A one-byte application exchange reduces outstanding KCP traffic during
// the pause. It complements the bulk-upload experiment, which can retain
// ACKs and retransmissions and therefore does not isolate idle polling.
func TestUDPTransportPollingInteractive(t *testing.T) {
	if os.Getenv("DNSTT_POLL_EXPERIMENT") != "1" {
		t.Skip("set DNSTT_POLL_EXPERIMENT=1 to compare polling profiles")
	}
	tc := udpTestChannel{name: "interactive", delay: 25 * time.Millisecond, jitter: 10 * time.Millisecond}
	for _, pause := range []time.Duration{3 * time.Second, 5 * time.Second, 12 * time.Second} {
		for _, mode := range []client.PollMode{client.PollLegacy, client.PollWarm, client.PollResponsive, client.PollInFlight} {
			t.Run(fmt.Sprintf("%s/%s", pause, mode), func(t *testing.T) {
				runUDPTransportWithPolling(t, tc, kcpTestProfile{name: "production"}, 1, mode, pause)
			})
		}
	}
}
