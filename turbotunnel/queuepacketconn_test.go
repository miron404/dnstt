package turbotunnel

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func TestWriteToQueueFull(t *testing.T) {
	c := NewQueuePacketConn(DummyAddr{}, 0)
	defer c.Close()
	addr := DummyAddr{}
	p := []byte{42}
	for i := 0; i < QueueSize+1; i++ {
		if n, err := c.WriteTo(p, addr); n != len(p) || err != nil {
			t.Fatalf("WriteTo: %d, %v", n, err)
		}
	}
	p[0] = 0
	q := c.OutgoingQueue(addr)
	for i := 0; i < QueueSize; i++ {
		select {
		case got := <-q:
			if !bytes.Equal(got, []byte{42}) {
				t.Fatalf("packet %d: %v", i, got)
			}
		default:
			t.Fatalf("missing packet %d", i)
		}
	}
	select {
	case p := <-q:
		t.Fatalf("unexpected packet: %v", p)
	default:
	}
}

func TestWriteToConcurrentExpiration(t *testing.T) {
	c := NewQueuePacketConn(DummyAddr{}, 0)
	defer c.Close()
	addr := DummyAddr{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 5000; j++ {
				if _, err := c.WriteTo([]byte{1}, addr); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 5000; i++ {
			c.remotes.lock.Lock()
			c.remotes.inner.removeExpired(time.Now(), 0)
			c.remotes.lock.Unlock()
		}
	}()
	close(start)
	wg.Wait()

	// A new write must work even after the old peer has been expired.
	c.remotes.lock.Lock()
	c.remotes.inner.removeExpired(time.Now(), 0)
	c.remotes.lock.Unlock()
	if _, err := c.WriteTo([]byte{2}, addr); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-c.OutgoingQueue(addr):
		if !bytes.Equal(got, []byte{2}) {
			t.Fatalf("unexpected packet %v", got)
		}
	default:
		t.Fatal("missing packet after expiration")
	}
}

func TestQueueDropsCountsOnlyFullQueues(t *testing.T) {
	c := NewQueuePacketConn(DummyAddr{}, 0)
	defer c.Close()
	addr := DummyAddr{}
	for i := 0; i < QueueSize+3; i++ {
		c.QueueIncoming([]byte{1}, addr)
		if _, err := c.WriteTo([]byte{1}, addr); err != nil {
			t.Fatal(err)
		}
	}
	if in, out := c.QueueDrops(); in != 3 || out != 3 {
		t.Fatalf("queue drops = %d, %d; want 3, 3", in, out)
	}
	_ = c.Close()
	c.QueueIncoming([]byte{1}, addr)
	_, _ = c.WriteTo([]byte{1}, addr)
	if in, out := c.QueueDrops(); in != 3 || out != 3 {
		t.Fatalf("closed queue changed overflow counts: %d, %d", in, out)
	}
}

func TestOutgoingQueueDepthAndPeak(t *testing.T) {
	c := NewQueuePacketConn(DummyAddr{}, 0)
	defer c.Close()
	addr := DummyAddr{}
	for i := 0; i < QueueSize; i++ {
		if _, err := c.WriteTo([]byte{1}, addr); err != nil {
			t.Fatal(err)
		}
	}
	if depth, peak := c.OutgoingQueueDepth(addr); depth != QueueSize || peak != QueueSize {
		t.Fatalf("depth/peak = %d/%d; want %d", depth, peak, QueueSize)
	}
	<-c.OutgoingQueue(addr)
	if depth, peak := c.OutgoingQueueDepth(addr); depth != QueueSize-1 || peak != QueueSize {
		t.Fatalf("depth/peak after dequeue = %d/%d", depth, peak)
	}
}
