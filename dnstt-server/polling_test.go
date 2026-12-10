package main

import (
	"bytes"
	"encoding/binary"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

func testResponse(t *testing.T, id uint16, client turbotunnel.ClientID) *record {
	t.Helper()
	name, err := dns.ParseName("x.t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return &record{
		Resp: &dns.Message{
			ID: id,
			Flags: 0x8000,
			Question: []dns.Question{
				{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN},
			},
		},
		Addr: turbotunnel.DummyAddr{},
		ClientID: client,
	}
}

func checkResponsePayload(t *testing.T, q <-chan []byte, id uint16, packets ...[]byte) {
	t.Helper()
	var wire []byte
	select {
	case wire = <-q:
	default:
		t.Fatal("missing response")
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatal(err)
	}
	if msg.ID != id || len(msg.Answer) != 1 {
		t.Fatalf("unexpected DNS response: %v", msg)
	}
	got, err := dns.DecodeRDataTXT(msg.Answer[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	for _, p := range packets {
		_ = binary.Write(&want, binary.BigEndian, uint16(len(p)))
		want.Write(p)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("response %d payload: %x, want %x", id, got, want.Bytes())
	}
}

func TestSendLoopBundlesAndStashes(t *testing.T) {
	network := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0)
	defer network.Close()
	tunnel := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0)
	defer tunnel.Close()
	client := turbotunnel.ClientID{1}
	p1, p2, p3 := []byte{1, 2, 3}, []byte{4, 5, 6}, []byte{7, 8}
	for _, p := range [][]byte{p1, p2, p3} {
		if _, err := tunnel.WriteTo(p, client); err != nil {
			t.Fatal(err)
		}
	}
	ch := make(chan *record, 3)
	for i := uint16(1); i <= 3; i++ {
		ch <- testResponse(t, i, client)
	}
	close(ch)
	if err := sendLoop(network, tunnel, ch, 10); err != nil {
		t.Fatal(err)
	}
	q := network.OutgoingQueue(turbotunnel.DummyAddr{})
	checkResponsePayload(t, q, 1, p1, p2)
	checkResponsePayload(t, q, 2, p3)
	checkResponsePayload(t, q, 3)
}

func TestSendLoopNewQueryEvictsEmptyResponse(t *testing.T) {
	network := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0)
	defer network.Close()
	tunnel := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0)
	defer tunnel.Close()
	a, b := turbotunnel.ClientID{1}, turbotunnel.ClientID{2}
	p := []byte{1, 2, 3}
	if _, err := tunnel.WriteTo(p, b); err != nil {
		t.Fatal(err)
	}
	ch := make(chan *record, 2)
	ch <- testResponse(t, 1, a)
	ch <- testResponse(t, 2, b)
	close(ch)
	if err := sendLoop(network, tunnel, ch, 10); err != nil {
		t.Fatal(err)
	}
	q := network.OutgoingQueue(turbotunnel.DummyAddr{})
	checkResponsePayload(t, q, 1)
	checkResponsePayload(t, q, 2, p)
}
