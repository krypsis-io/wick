package agentproxy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
)

var errEventTooLarge = errors.New("a watch event is larger than the limit of the agent proxy")

// eventReader stops the JSON decoder from reading more than limit bytes past
// the start of the current event. The decoder asks for more bytes only while
// the current event is not complete, so a read with no room left means that
// the event is over the limit. It also adds each byte to the slot as it
// arrives, so that the bytes of an event that is not complete yet, and the
// read-ahead of the decoder, count toward the in-flight byte limit.
type eventReader struct {
	src   io.Reader
	slot  *slot
	limit int64
	// read counts all bytes from src. start is the offset of the event that
	// the decoder reads now.
	read, start int64
}

func (e *eventReader) Read(p []byte) (int, error) {
	room := e.limit - (e.read - e.start)
	if room <= 0 {
		return 0, errEventTooLarge
	}
	if int64(len(p)) > room {
		p = p[:room]
	}
	n, err := e.src.Read(p)
	if n > 0 && !e.slot.hold(int64(n)) {
		return 0, errInFlightBytes
	}
	e.read += int64(n)
	return n, err
}

// watchBody is the body of a watch response for the agent. Each Read decodes
// at most one event from the upstream body, redacts it and returns it as one
// line. It never holds more than one event.
type watchBody struct {
	upstream io.Closer
	src      *eventReader
	dec      *json.Decoder
	red      *redactor
	secret   bool
	slot     *slot
	limiter  *limiter

	pending []byte
	// freed is the offset up to which the bytes from src are no longer held
	// in the slot.
	freed int64
	// abandoned is true when a redaction passed its deadline. It still
	// reads the bytes of its event, so they stay held until the slot is
	// free.
	abandoned bool
	done      bool
	closing   sync.Once
}

func newWatchBody(upstream io.ReadCloser, red *redactor, secret bool, s *slot, limit int64, l *limiter) *watchBody {
	src := &eventReader{src: upstream, slot: s, limit: limit}
	dec := json.NewDecoder(src)
	return &watchBody{upstream: upstream, src: src, dec: dec, red: red, secret: secret, slot: s, limiter: l}
}

func (w *watchBody) Read(p []byte) (int, error) {
	for len(w.pending) == 0 {
		if w.done {
			w.free(w.src.read)
			return 0, io.EOF
		}
		// The agent has the last event, so its bytes are free. Bytes that
		// the decoder read ahead stay held.
		w.free(w.dec.InputOffset())
		w.next()
	}
	n := copy(p, w.pending)
	w.pending = w.pending[n:]
	return n, nil
}

func (w *watchBody) next() {
	w.src.start = w.dec.InputOffset()
	var ev map[string]json.RawMessage
	err := w.dec.Decode(&ev)
	if errors.Is(err, io.EOF) {
		w.done = true
		return
	}
	if err != nil {
		w.fail(decodeError(err))
		return
	}
	var line []byte
	err = w.limiter.redact(w.slot, int(w.dec.InputOffset()-w.src.start), func() error {
		var redactErr error
		line, redactErr = w.red.event(ev, w.secret)
		return redactErr
	})
	if errors.Is(err, errRedactTimeout) {
		w.abandoned = true
	}
	if err != nil {
		w.fail(err)
		return
	}
	w.pending = line
}

// fail ends the stream with one ERROR event. The event holds the fixed text
// of err and nothing from the event that failed.
func (w *watchBody) fail(err error) {
	w.done = true
	_ = w.upstream.Close()
	w.free(w.src.read)
	line, encodeErr := encodeJSON(map[string]any{
		"type": "ERROR",
		"object": status{
			Kind:       "Status",
			APIVersion: "v1",
			Status:     "Failure",
			Message:    "wick: the watch stream was stopped: " + err.Error(),
			Code:       http.StatusBadGateway,
		},
	})
	if encodeErr != nil {
		line = nil
	}
	w.pending = line
}

// free drops the bytes before offset from the slot.
func (w *watchBody) free(offset int64) {
	if offset > w.freed && !w.abandoned {
		w.slot.drop(offset - w.freed)
		w.freed = offset
	}
}

func (w *watchBody) Close() error {
	var err error
	w.closing.Do(func() {
		err = w.upstream.Close()
		w.slot.release()
	})
	return err
}
