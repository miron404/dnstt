package dnstt_client

import (
	"fmt"
	"time"
)

// PollMode controls timer-driven idle polling. The response-triggered
// polling mechanism and preference for outgoing KCP data are unchanged.
type PollMode string

const (
	PollLegacy     PollMode = "legacy"
	PollWarm       PollMode = "warm"
	PollResponsive PollMode = "responsive"

	warmPollDelay = time.Second
	warmPeriod    = 10 * time.Second
)

func ParsePollMode(value string) (PollMode, error) {
	switch mode := PollMode(value); mode {
	case PollLegacy, PollWarm, PollResponsive:
		return mode, nil
	default:
		return PollLegacy, fmt.Errorf("unknown polling profile %q (use legacy, warm or responsive)", value)
	}
}

// pollSchedule belongs exclusively to sendLoop. A timer-driven empty poll
// must not extend the warm period: otherwise idle sessions never cool down.
type pollSchedule struct {
	mode         PollMode
	delay        time.Duration
	lastActivity time.Time
}

func newPollSchedule(mode PollMode, now time.Time) pollSchedule {
	return pollSchedule{mode: mode, delay: initPollDelay, lastActivity: now}
}

func (s *pollSchedule) next(now time.Time, timerExpired bool) time.Duration {
	if !timerExpired {
		s.lastActivity = now
		s.delay = initPollDelay
		return s.delay
	}
	limit := maxPollDelay
	if s.mode == PollResponsive || (s.mode == PollWarm && now.Sub(s.lastActivity) < warmPeriod) {
		limit = warmPollDelay
	}
	s.delay = min(time.Duration(float64(s.delay)*pollDelayMultiplier), limit)
	return s.delay
}
