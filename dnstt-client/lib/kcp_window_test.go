package dnstt_client

import "testing"

func TestParseKCPSendWindow(t *testing.T) {
	for _, value := range []string{"8", "16", "32", "64"} {
		if _, err := parseKCPSendWindow(value); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"0", "7", "65", "-1", "x", ""} {
		if _, err := parseKCPSendWindow(value); err == nil {
			t.Errorf("accepted invalid window %q", value)
		}
	}
}
