package agentproxy

import (
	"sync"
	"sync/atomic"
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
)

type limits struct {
	body, event, inFlight int64
	regular, streams      int
}

func defaultLimits() limits {
	return limits{
		body:     maxBodyBytes,
		event:    maxWatchEventBytes,
		inFlight: maxInFlightBytes,
		regular:  maxRegularRequests,
		streams:  maxStreamRequests,
	}
}

// limiter counts the responses in progress and the body bytes that they hold.
type limiter struct {
	regular  chan struct{}
	streams  chan struct{}
	bytes    atomic.Int64
	maxBytes int64
}

func newLimiter(l limits) *limiter {
	return &limiter{
		regular:  make(chan struct{}, l.regular),
		streams:  make(chan struct{}, l.streams),
		maxBytes: l.inFlight,
	}
}

// acquire takes a slot without waiting. It returns nil when no slot is free.
func (l *limiter) acquire(stream bool) *slot {
	slots := l.regular
	if stream {
		slots = l.streams
	}
	select {
	case slots <- struct{}{}:
		return &slot{limiter: l, slots: slots}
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

// release frees the slot and its bytes. Later calls do nothing.
func (s *slot) release() {
	s.once.Do(func() {
		s.limiter.bytes.Add(-s.held.Swap(0))
		<-s.slots
	})
}
