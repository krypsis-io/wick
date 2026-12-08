package agentproxy

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// The limits of the response stage. The design document has the same table.
const (
	maxBodyBytes       = 64 << 20
	maxWatchEventBytes = 8 << 20
	maxRegularRequests = 32
	maxStreamRequests  = 64
	// maxInFlightBytes limits the upstream body bytes that all responses hold
	// at the same time. BenchmarkList10k sampled a peak process heap of
	// about 9 times the body size for a list of 10k items. Scaled to this
	// value, that estimate is about 1.2 GiB.
	maxInFlightBytes = 128 << 20
	maxHealthzBytes  = 256

	// A redaction gets redactBaseDeadline plus redactDeadlinePerMiB for each
	// MiB of its input. BenchmarkList10k redacts about 1.5 MB per second on
	// a fast laptop, so a 64 MiB body takes about 46 seconds of its 330
	// second deadline.
	redactBaseDeadline   = 10 * time.Second
	redactDeadlinePerMiB = 5 * time.Second
	// maxAbandonedRedactions is the number of redactions that passed their
	// deadline and still run, at which the proxy stops starting new
	// redactions. Go cannot stop a regular expression match, so such a
	// redaction runs to its end and keeps its slot and bytes. The check is
	// made when a redaction starts, so redactions that already run can pass
	// the number. The slot limits bound that excess.
	maxAbandonedRedactions = 4
)

var (
	errRedactTimeout = errors.New("the redaction did not finish in time")
	errRedactBusy    = errors.New("too many redactions that did not finish in time are still running")
)

type limits struct {
	body, event, inFlight    int64
	regular, streams         int
	redactBase, redactPerMiB time.Duration
	abandoned                int64
}

func defaultLimits() limits {
	return limits{
		body:     maxBodyBytes,
		event:    maxWatchEventBytes,
		inFlight: maxInFlightBytes,
		regular:  maxRegularRequests,
		streams:  maxStreamRequests,

		redactBase:   redactBaseDeadline,
		redactPerMiB: redactDeadlinePerMiB,
		abandoned:    maxAbandonedRedactions,
	}
}

// limiter counts the responses in progress and the body bytes that they hold.
type limiter struct {
	regular  chan struct{}
	streams  chan struct{}
	bytes    atomic.Int64
	maxBytes int64

	redactBase, redactPerMiB time.Duration
	// abandoned counts the redactions that passed their deadline and have
	// not returned yet.
	abandoned    atomic.Int64
	maxAbandoned int64
}

func newLimiter(l limits) *limiter {
	return &limiter{
		regular:      make(chan struct{}, l.regular),
		streams:      make(chan struct{}, l.streams),
		maxBytes:     l.inFlight,
		redactBase:   l.redactBase,
		redactPerMiB: l.redactPerMiB,
		maxAbandoned: l.abandoned,
	}
}

// busy reports whether the abandoned redactions are at their limit.
func (l *limiter) busy() bool {
	return l.abandoned.Load() >= l.maxAbandoned
}

// deadline returns the time that a redaction of n input bytes gets.
func (l *limiter) deadline(n int) time.Duration {
	return l.redactBase + time.Duration(n)*l.redactPerMiB/(1<<20)
}

// redact runs fn for an input of n bytes and waits at most the deadline for
// n. After the deadline it returns errRedactTimeout, and fn continues on its
// own goroutine with the slot pinned. The caller must not use the output of
// fn unless redact returns nil, and must not send the input to the agent.
func (l *limiter) redact(s *slot, n int, fn func() error) error {
	if l.busy() {
		return errRedactBusy
	}
	const (
		running = iota
		finished
		abandoned
	)
	var state atomic.Int32
	var err error
	done := make(chan struct{})
	s.pin()
	go func() {
		defer func() {
			// A panic value can hold text of the input.
			if recover() != nil {
				err = errRedact
			}
			s.unpin()
			if !state.CompareAndSwap(running, finished) {
				l.abandoned.Add(-1)
			}
			close(done)
		}()
		err = fn()
	}()

	timer := time.NewTimer(l.deadline(n))
	defer timer.Stop()
	select {
	case <-done:
		return err
	case <-timer.C:
	}
	l.abandoned.Add(1)
	if state.CompareAndSwap(running, abandoned) {
		return errRedactTimeout
	}
	// fn returned between the timer and the state change.
	l.abandoned.Add(-1)
	<-done
	return err
}

// acquire takes a slot without waiting. It returns nil when no slot is free.
func (l *limiter) acquire(stream bool) *slot {
	slots := l.regular
	if stream {
		slots = l.streams
	}
	select {
	case slots <- struct{}{}:
		s := &slot{limiter: l, slots: slots}
		s.refs.Store(1)
		return s
	default:
		return nil
	}
}

// slot is the share of the limits that one response holds.
type slot struct {
	limiter *limiter
	slots   chan struct{}
	held    atomic.Int64
	once    sync.Once
	// refs is one for the response, plus one for each redaction that runs.
	// The slot and its bytes are free when refs is zero.
	refs atomic.Int32
}

// hold adds n body bytes to the slot. It returns false, and adds nothing,
// when the total of all slots would pass the limit.
func (s *slot) hold(n int64) bool {
	// A failed hold must not add its bytes even for a moment, or a concurrent
	// hold that fits could see them and fail too.
	for {
		cur := s.limiter.bytes.Load()
		if cur+n > s.limiter.maxBytes {
			return false
		}
		if s.limiter.bytes.CompareAndSwap(cur, cur+n) {
			s.held.Add(n)
			return true
		}
	}
}

// drop removes n body bytes that hold added.
func (s *slot) drop(n int64) {
	s.held.Add(-n)
	s.limiter.bytes.Add(-n)
}

// release ends the hold of the response on the slot. Later calls do
// nothing. The slot and its bytes are free when no redaction runs.
func (s *slot) release() {
	s.once.Do(s.unpin)
}

func (s *slot) pin() { s.refs.Add(1) }

func (s *slot) unpin() {
	if s.refs.Add(-1) == 0 {
		s.limiter.bytes.Add(-s.held.Swap(0))
		<-s.slots
	}
}
