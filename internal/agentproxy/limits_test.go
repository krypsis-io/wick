package agentproxy

import (
	"sync"
	"testing"
)

func TestLimiterSlotsAndBytes(t *testing.T) {
	l := newLimiter(limits{regular: 2, streams: 1, inFlight: 100})

	a, b := l.acquire(false), l.acquire(false)
	if a == nil || b == nil {
		t.Fatal("a free regular slot was refused")
	}
	if l.acquire(false) != nil {
		t.Error("a third regular slot was given")
	}
	stream := l.acquire(true)
	if stream == nil {
		t.Fatal("the stream slot was refused while only regular slots were in use")
	}
	if l.acquire(true) != nil {
		t.Error("a second stream slot was given")
	}

	if !a.hold(60) || !b.hold(40) {
		t.Fatal("bytes up to the limit were refused")
	}
	if stream.hold(1) {
		t.Error("a byte over the limit was accepted")
	}
	b.drop(10)
	if !stream.hold(10) || stream.hold(1) {
		t.Error("dropped bytes were not free again, or too many were")
	}

	// A release frees the slot and its bytes once.
	a.release()
	a.release()
	if got := l.bytes.Load(); got != 40 {
		t.Errorf("bytes in flight = %d, want 40", got)
	}
	if c := l.acquire(false); c == nil {
		t.Error("a released slot was not free")
	} else if l.acquire(false) != nil {
		t.Error("a double release freed two slots")
	}
}

func TestHoldDoesNotRefuseAFitDuringAFailedHold(t *testing.T) {
	l := newLimiter(limits{regular: 3, inFlight: 100})
	base, fits, over := l.acquire(false), l.acquire(false), l.acquire(false)
	if !base.hold(60) {
		t.Fatal("bytes under the limit were refused")
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				if over.hold(50) {
					t.Error("a hold over the limit was accepted")
					return
				}
			}
		}
	})
	for i := range 200000 {
		if !fits.hold(40) {
			t.Errorf("a hold that fits the limit exactly was refused at try %d", i)
			break
		}
		fits.drop(40)
	}
	close(stop)
	wg.Wait()
}
