package agentproxy

import (
	"net/http"
	"sync/atomic"
	"time"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

// The decisions that an Event records.
const (
	DecisionAllow        = "allow"
	DecisionDeny         = "deny"
	DecisionUnauthorized = "unauthorized"
	DecisionInvalid      = "invalid"
	DecisionClosed       = "closed"
)

// Event describes one request that the session received. It holds no values:
// no object name, no query, no header and no body.
type Event struct {
	Time   time.Time
	Method string
	// Decision is DecisionAllow, DecisionDeny, DecisionUnauthorized for a
	// request without the session token, DecisionInvalid for a path that does
	// not parse, or DecisionClosed after Close.
	Decision string
	// The request fields are empty for an unauthorized or invalid request.
	Verb        string
	Group       string
	Version     string
	Namespace   string
	Resource    string
	Subresource string
	// Path is set only for an allowed request outside the resource paths,
	// such as /version. The policy allows a fixed set of these paths.
	Path string
	// Status is the status code that the agent received.
	Status int
	// Redacted is the number of replacements that the response stage made.
	// One value can count more than once, for example a Secret value that
	// both the Secret rule and the detector replace.
	Redacted int64
	Duration time.Duration
}

// newEvent returns the event fields that the parsed request gives.
func newEvent(start time.Time, method string, req *Request) Event {
	ev := Event{Time: start, Method: method}
	if req == nil {
		return ev
	}
	ev.Verb = req.Verb
	if req.IsResource {
		ev.Group, ev.Version = req.Group, req.Version
		ev.Namespace, ev.Resource, ev.Subresource = req.Namespace, req.Resource, req.Subresource
	}
	return ev
}

// statusWriter records the status code that the agent receives.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController flush the stream of a watch or a log.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// countingReplacer counts each value that it replaces for one request.
type countingReplacer struct {
	next redact.Replacer
	n    *atomic.Int64
}

func (c countingReplacer) Replace(value string, finding detect.Finding) string {
	c.n.Add(1)
	return c.next.Replace(value, finding)
}
