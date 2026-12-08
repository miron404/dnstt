package dnstt_client

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func allPackets(buf []byte) ([][]byte, error) {
	var packets [][]byte
	r := bytes.NewReader(buf)
	for {
		p, err := nextPacket(r)
		if err != nil {
			return packets, err
		}
		packets = append(packets, p)
	}
}

func packetsEqual(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func TestNextPacket(t *testing.T) {
	for _, test := range []struct {
		input   string
		packets [][]byte
		err     error
	}{
		{"", [][]byte{}, io.EOF},
		{"\x00", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x00", [][]byte{{}}, io.EOF},
		{"\x00\x00\x00", [][]byte{{}}, io.ErrUnexpectedEOF},
		{"\x00\x01", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x05hello\x00\x05world", [][]byte{[]byte("hello"), []byte("world")}, io.EOF},
	} {
		packets, err := allPackets([]byte(test.input))
		if !packetsEqual(packets, test.packets) || err != test.err {
			t.Errorf("%x\nreturned %x %v\nexpected %x %v",
				test.input, packets, err, test.packets, test.err)
		}
	}
}

func waitDNSWorkers(t *testing.T, c *DNSPacketConn) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		c.workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("DNS workers did not stop")
	}
}

func TestDNSPacketConnClose(t *testing.T) {
	transport, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		transport.Close()
		t.Fatal(err)
	}
	c := NewDNSPacketConn(transport, transport.LocalAddr(), domain)
	defer c.Close()
	readDone := make(chan error, 1)
	go func() {
		_, _, err := c.ReadFrom(make([]byte, 4096))
		readDone <- err
	}()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	waitDNSWorkers(t, c)
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("ReadFrom unexpectedly succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom did not unblock")
	}
	if _, err := c.WriteTo([]byte{1}, transport.LocalAddr()); err == nil {
		t.Fatal("WriteTo unexpectedly succeeded after close")
	}
	if _, err := transport.WriteTo([]byte{1}, transport.LocalAddr()); err == nil {
		t.Fatal("underlying UDP socket was not closed")
	}
}

func TestDNSPacketConnTransportFailure(t *testing.T) {
	transport, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		transport.Close()
		t.Fatal(err)
	}
	c := NewDNSPacketConn(transport, transport.LocalAddr(), domain)
	defer c.Close()
	// Simulate failure of the underlying transport.
	_ = transport.Close()
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("transport failure did not close DNS connection")
	}
	waitDNSWorkers(t, c)
}
