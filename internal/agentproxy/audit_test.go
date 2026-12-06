package agentproxy

import (
	"bufio"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

type eventLog struct {
	mu     sync.Mutex
	events []Event
	// seen is the number of events that last has returned.
	seen int
}

func (l *eventLog) record(ev Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
}

// last waits for an event that it has not returned yet. The session records
// a request in a deferred call, which can run after the agent has the
// response.
func (l *eventLog) last(t *testing.T) Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		if len(l.events) > l.seen {
			l.seen = len(l.events)
			ev := l.events[len(l.events)-1]
			l.mu.Unlock()
			return ev
		}
		l.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("the session recorded no new event")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (l *eventLog) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}

func auditSession(t *testing.T, handler http.Handler, policy func(*Request) Decision) (*Session, *eventLog) {
	t.Helper()
	r := testResponder(t, false, nil)
	log := &eventLog{}
	s := startSession(t, Config{
		Upstream: startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)}),
		Policy:   policy,
		Response: r.Handle,
		Redact:   r.Redact,
		Record:   log.record,
	})
	return s, log
}

func TestRecordAllowedRequest(t *testing.T) {
	secret := toJSON(t, map[string]any{
		"kind": "Secret", "apiVersion": "v1",
		"metadata": map[string]any{"name": "db", "namespace": "payments"},
		"data":     map[string]any{"a": b64("one"), "b": b64("two")},
	})
	s, log := auditSession(t, serveJSON(secret), allowAll)

	wantOK(t, do(t, s, "GET", "/api/v1/namespaces/payments/secrets/db?resourceVersion=0"))

	ev := log.last(t)
	if ev.Decision != DecisionAllow || ev.Status != http.StatusOK || ev.Method != "GET" || ev.Verb != "get" ||
		ev.Namespace != "payments" || ev.Resource != "secrets" || ev.Version != "v1" || ev.Path != "" {
		t.Errorf("event = %+v", ev)
	}
	if ev.Redacted < 2 {
		t.Errorf("Redacted = %d, want at least 2", ev.Redacted)
	}
}

func TestRecordDeniedAndRejectedRequests(t *testing.T) {
	deny := func(r *Request) Decision { return Decision{Allow: r.Resource != "secrets"} }
	s, log := auditSession(t, serveJSON(`{"kind":"Status","apiVersion":"v1"}`), deny)

	wantStatus(t, do(t, s, "GET", "/api/v1/namespaces/payments/secrets"), http.StatusForbidden)
	if ev := log.last(t); ev.Decision != DecisionDeny || ev.Status != http.StatusForbidden || ev.Resource != "secrets" {
		t.Errorf("denied event = %+v", ev)
	}

	wantStatus(t, doWith(t, s, "GET", "/api/v1/pods", "Authorization", "Bearer "+randomToken(t)), http.StatusUnauthorized)
	if ev := log.last(t); ev.Decision != DecisionUnauthorized || ev.Status != http.StatusUnauthorized || ev.Resource != "" {
		t.Errorf("unauthorized event = %+v", ev)
	}

	wantStatus(t, do(t, s, "GET", "/api/v1/namespaces/a/../b/pods"), http.StatusBadRequest)
	if ev := log.last(t); ev.Decision != DecisionInvalid || ev.Status != http.StatusBadRequest {
		t.Errorf("invalid event = %+v", ev)
	}
}

func TestRecordNonResourcePath(t *testing.T) {
	s, log := auditSession(t, serveJSON(`{"major":"1","minor":"31"}`), allowAll)
	wantOK(t, do(t, s, "GET", "/version"))
	if ev := log.last(t); ev.Path != "/version" || ev.Resource != "" || ev.Decision != DecisionAllow {
		t.Errorf("event = %+v", ev)
	}
}

func TestRecordLogStreamRedactions(t *testing.T) {
	key := randomAWSKeyID(t)
	s, log := auditSession(t, serve("text/plain", "start\naws_access_key_id="+key+"\nend\n"), allowAll)
	got := do(t, s, "GET", podLogPath)
	wantOK(t, got)
	wantAbsent(t, got, key)
	if ev := log.last(t); ev.Subresource != "log" || ev.Redacted < 1 {
		t.Errorf("event = %+v", ev)
	}
}

// The reverse proxy aborts the handler when the agent disconnects during a
// stream. The session must still record the request once.
func TestRecordStreamAfterDisconnect(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		for {
			_, _ = io.WriteString(w, "a log line\n")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	})
	s, log := auditSession(t, handler, allowAll)
	resp := openStream(t, s, podLogPath+"?follow=true")
	if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	deadline := time.Now().Add(10 * time.Second)
	for log.len() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the session recorded no event after the agent disconnected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := log.len(); n != 1 {
		t.Errorf("the session recorded %d events, want 1", n)
	}
	if ev := log.last(t); ev.Subresource != "log" || ev.Status != http.StatusOK || ev.Decision != DecisionAllow {
		t.Errorf("event = %+v", ev)
	}
}

// Close must return after the event of a watch that it ends.
func TestRecordWatchBeforeClose(t *testing.T) {
	opened := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"ADDED","object":{"kind":"Pod","apiVersion":"v1","metadata":{"name":"web"}}}`+"\n")
		w.(http.Flusher).Flush()
		close(opened)
		<-r.Context().Done()
	})
	s, log := auditSession(t, handler, allowAll)
	resp := openStream(t, s, "/api/v1/namespaces/payments/pods?watch=true")
	defer resp.Body.Close()
	<-opened
	if n := log.len(); n != 0 {
		t.Fatalf("the session recorded %d events while the watch was open", n)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Close returns after the record of every request, so the event is
	// already there.
	if n := log.len(); n != 1 {
		t.Fatalf("the session recorded %d events when Close returned, want 1", n)
	}
	if ev := log.last(t); ev.Verb != "watch" || ev.Status != http.StatusOK {
		t.Errorf("event = %+v", ev)
	}
}
