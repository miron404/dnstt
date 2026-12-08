package dnstt_client

import (
	"errors"
	"testing"
)

func TestUDPSessionStatsRecordSend(t *testing.T) {
	s := new(udpSessionStats)
	s.recordSend(0, 60, nil)
	s.recordSend(24, 100, nil)
	s.recordSend(42, 0, errors.New("write failure"))
	if s.dataQueries.Load() != 2 || s.emptyQueries.Load() != 1 ||
		s.writeErrors.Load() != 1 || s.queryWireBytes.Load() != 160 ||
		s.kcpSentBytes.Load() != 24 {
		t.Fatal("incorrect DNS send accounting")
	}
}
