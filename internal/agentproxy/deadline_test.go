package agentproxy

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krypsis-io/wick/detect"
)

// blockingReplacer stands for a redaction that runs past its deadline. It
// waits on release for the value block and returns [REDACTED] at once for
// any other value.
type blockingReplacer struct {
	block   string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingReplacer(block string) *blockingReplacer {
	return &blockingReplacer{block: block, entered: make(chan struct{}, 16), release: make(chan struct{})}
}

func (b *blockingReplacer) Replace(value string, _ detect.Finding) string {
	if value == b.block {
		b.entered <- struct{}{}
		<-b.release
	}
	return "[REDACTED]"
}

func (b *blockingReplacer) unblock() { b.once.Do(func() { close(b.release) }) }

// deadlineResponder returns a responder whose redactions get 300 ms and
// whose replacer blocks on the returned value.
func deadlineResponder(t *testing.T, abandoned int64) (*Responder, *blockingReplacer, string) {
	t.Helper()
	value := randomAWSKeyID(t)
	rep := newBlockingReplacer(value)
	t.Cleanup(rep.unblock)
	l := defaultLimits()
	l.redactBase, l.redactPerMiB, l.abandoned = 300*time.Millisecond, 0, abandoned
	r, err := newResponder(ResponseOptions{Detector: proxyDetector(t, false), Replacer: rep}, l)
	if err != nil {
		t.Fatal(err)
	}
	return r, rep, value
}

// waitFree waits until no slot and no byte of the limiter is in use.
func waitFree(t *testing.T, l *limiter) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(l.regular)+len(l.streams) != 0 || l.bytes.Load() != 0 || l.abandoned.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the limiter is not free: %d regular, %d stream slots, %d bytes, %d abandoned",
				len(l.regular), len(l.streams), l.bytes.Load(), l.abandoned.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBodyRedactionTimeout(t *testing.T) {
	r, rep, value := deadlineResponder(t, 4)
	body := `{"kind":"PodList","apiVersion":"v1","items":[{"metadata":{"name":"a"},"note":"key ` + value + `"}]}`
	s := responderSession(t, r, serveJSON(body))

	got := do(t, s, "GET", "/api/v1/pods")
	st := wantStatus(t, got, http.StatusBadGateway)
	wantAbsent(t, got, value)
	if !strings.Contains(st.Message, errRedactTimeout.Error()) {
		t.Errorf("message = %q", st.Message)
	}

	// The redaction still runs, so it keeps its slot and bytes.
	if len(r.limiter.regular) != 1 || r.limiter.bytes.Load() == 0 || r.limiter.abandoned.Load() != 1 {
		t.Errorf("after the timeout: %d slots, %d bytes, %d abandoned; want the slot and bytes held",
			len(r.limiter.regular), r.limiter.bytes.Load(), r.limiter.abandoned.Load())
	}
	rep.unblock()
	waitFree(t, r.limiter)
}

func TestWatchEventRedactionTimeout(t *testing.T) {
	r, rep, value := deadlineResponder(t, 4)
	body := watchEvent("ADDED", "a", "") + "\n" + watchEvent("MODIFIED", "a", "key "+value) + "\n" + watchEvent("MODIFIED", "after", "") + "\n"
	s := responderSession(t, r, serveJSON(body))

	got := do(t, s, "GET", "/api/v1/pods?watch=true")
	wantOK(t, got)
	wantAbsent(t, got, value)
	wantStreamError(t, got.body, 1)
	if !strings.Contains(got.body, errRedactTimeout.Error()) || strings.Contains(got.body, `"after"`) {
		t.Errorf("body = %s", got.body)
	}
	rep.unblock()
	waitFree(t, r.limiter)
}

func TestLogLineRedactionTimeout(t *testing.T) {
	r, rep, value := deadlineResponder(t, 4)
	s := responderSession(t, r, serve("text/plain", "line one\nkey "+value+"\nline three\n"))

	got := do(t, s, "GET", "/api/v1/namespaces/n/pods/p/log")
	wantOK(t, got)
	wantAbsent(t, got, value)
	want := "line one\n" + stoppedMarker + errRedactTimeout.Error() + "]\n"
	if got.body != want {
		t.Errorf("body = %q, want %q", got.body, want)
	}
	rep.unblock()
	waitFree(t, r.limiter)
}

func TestAbandonedRedactionLimit(t *testing.T) {
	r, rep, value := deadlineResponder(t, 1)
	s := responderSession(t, r, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		note := "plain"
		if req.URL.Path == "/api/v1/pods" {
			note = "key " + value
		}
		_, _ = io.WriteString(w, `{"kind":"PodList","apiVersion":"v1","items":[{"metadata":{"name":"a"},"note":"`+note+`"}]}`)
	}))

	wantStatus(t, do(t, s, "GET", "/api/v1/pods"), http.StatusBadGateway)
	// While the abandoned redaction runs, a new response fails closed.
	got := wantStatus(t, do(t, s, "GET", "/api/v1/namespaces/n/pods"), http.StatusTooManyRequests)
	if got.Reason != "TooManyRequests" {
		t.Errorf("reason = %q", got.Reason)
	}

	rep.unblock()
	waitFree(t, r.limiter)
	wantOK(t, do(t, s, "GET", "/api/v1/namespaces/n/pods"))
	waitFree(t, r.limiter)
}

func TestRedactionDeadlineScalesWithSize(t *testing.T) {
	l := newLimiter(defaultLimits())
	for _, c := range []struct {
		n    int
		want time.Duration
	}{
		{0, 10 * time.Second},
		{1 << 20, 15 * time.Second},
		{maxWatchEventBytes, 50 * time.Second},
		{maxBodyBytes, 330 * time.Second},
	} {
		if got := l.deadline(c.n); got != c.want {
			t.Errorf("deadline(%d) = %v, want %v", c.n, got, c.want)
		}
	}
}
