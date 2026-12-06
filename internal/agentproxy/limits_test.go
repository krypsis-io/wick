package agentproxy

import "testing"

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
