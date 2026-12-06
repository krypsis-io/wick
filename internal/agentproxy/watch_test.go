package agentproxy

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func watchEvent(eventType, name, note string) string {
	return `{"type":"` + eventType + `","object":{"kind":"Pod","apiVersion":"v1","metadata":{"name":"` + name + `","resourceVersion":"` + phoneShaped + `"},"note":"` + note + `"}}`
}

func TestWatchRedactsEachEvent(t *testing.T) {
	key, value := randomAWSKeyID(t), randomToken(t)
	events := []string{
		watchEvent("ADDED", ipShaped, "key "+key),
		`{"type":"MODIFIED","object":{"metadata":{"name":"a","resourceVersion":"` + phoneShaped + `"},"data":{"k":"` + b64(value) + `"}}}`,
		`{"type":"ADDED","object":{"kind":"Table","apiVersion":"meta.k8s.io/v1","columnDefinitions":[{"name":"Name"},{"name":"Note"}],` +
			`"rows":[{"cells":["` + ipShaped + `","` + key + `"],"object":{"kind":"PartialObjectMetadata","metadata":{"name":"` + ipShaped + `"}}}]}}`,
		`{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","status":"Failure","message":"too old resource version: ` + key + `","reason":"Expired","code":410}}`,
		`{"type":"BOOKMARK","object":{"kind":"Secret","apiVersion":"v1","metadata":{"resourceVersion":"` + phoneShaped + `"}},"extra":"` + key + `"}`,
	}
	// The API server ends each event with a line feed. The decoder does not
	// need it.
	body := strings.Join(events[:3], "\n") + events[3] + "  " + events[4]
	s := responderSession(t, testResponder(t, true, nil), serveJSON(body))
	got := do(t, s, "GET", "/api/v1/namespaces/n/secrets?watch=true")
	wantOK(t, got)
	for _, v := range []string{key, value, b64(value)} {
		wantAbsent(t, got, v)
	}
	lines := strings.Split(strings.TrimSuffix(got.body, "\n"), "\n")
	if len(lines) != len(events) {
		t.Fatalf("the stream has %d lines, want %d: %s", len(lines), len(events), got.body)
	}
	first := decodeBody(t, lines[0])
	if first["type"] != "ADDED" || at(t, first, "object", "metadata", "name") != ipShaped || at(t, first, "object", "note") != "key [REDACTED]" {
		t.Errorf("event 0 = %s", lines[0])
	}
	if at(t, decodeBody(t, lines[1]), "object", "data", "k") != b64("[REDACTED]") {
		t.Errorf("event 1 = %s", lines[1])
	}
	if cells := at(t, decodeBody(t, lines[2]), "object", "rows", 0, "cells"); cells.([]any)[0] != ipShaped || cells.([]any)[1] != "[REDACTED]" {
		t.Errorf("event 2 = %s", lines[2])
	}
	if at(t, decodeBody(t, lines[3]), "object", "reason") != "Expired" {
		t.Errorf("event 3 = %s", lines[3])
	}
	// A client resumes a watch from the resourceVersion of the last event.
	last := decodeBody(t, lines[4])
	if at(t, last, "object", "metadata", "resourceVersion") != phoneShaped || len(last) != 2 {
		t.Errorf("event 4 = %s", lines[4])
	}
	if ct := got.header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
}

// Each event must reach the agent when the upstream sends it, not when the
// stream ends.
func TestWatchStreamsWithoutBuffering(t *testing.T) {
	next := make(chan string)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json;stream=watch")
		w.(http.Flusher).Flush()
		for {
			select {
			case event := <-next:
				_, _ = io.WriteString(w, event+"\n")
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	s := responderSession(t, testResponder(t, false, nil), handler)
	resp := openStream(t, s, "/api/v1/pods?watch=true")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	for _, name := range []string{"a", "b", "c"} {
		select {
		case next <- watchEvent("ADDED", name, ""):
		case <-time.After(10 * time.Second):
			t.Fatal("the upstream did not take the event")
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if at(t, decodeBody(t, line), "object", "metadata", "name") != name {
			t.Errorf("event = %s", line)
		}
	}
}

func TestWatchBadEventEndsStream(t *testing.T) {
	marker := randomToken(t)
	good := watchEvent("ADDED", "a", "")
	bad := map[string]string{
		"truncated":          `{"type":"ADDED","object":{"note":"` + marker + `"`,
		"not JSON":           "log line " + marker,
		"protobuf":           "k8s\x00\n\x0c" + marker,
		"array":              `["` + marker + `"]`,
		"no type":            `{"object":{"note":"` + marker + `"}}`,
		"unknown type":       `{"type":"` + marker + `","object":{"note":"` + marker + `"}}`,
		"type not a string":  `{"type":1,"object":{"note":"` + marker + `"}}`,
		"no object":          `{"type":"ADDED","note":"` + marker + `"}`,
		"object a string":    `{"type":"ADDED","object":"` + marker + `"}`,
		"a list, not events": `{"kind":"PodList","items":[{"note":"` + marker + `"}]}`,
	}
	for name, event := range bad {
		t.Run(name, func(t *testing.T) {
			after := watchEvent("ADDED", "after-"+marker, "")
			s := responderSession(t, testResponder(t, false, nil), serveJSON(good+"\n"+event+"\n"+after+"\n"))
			got := do(t, s, "GET", "/api/v1/pods?watch=true")
			wantOK(t, got)
			wantAbsent(t, got, marker)
			wantStreamError(t, got.body, 1)
		})
	}

	t.Run("an error status is not a stream", func(t *testing.T) {
		gone := `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old","reason":"Expired","code":410}`
		handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			_, _ = io.WriteString(w, gone)
		})
		got := do(t, responderSession(t, testResponder(t, false, nil), handler), "GET", "/api/v1/pods?watch=true")
		if got.code != http.StatusGone || at(t, decodeBody(t, got.body), "reason") != "Expired" {
			t.Errorf("got %d: %s", got.code, got.body)
		}
	})
}

func TestWatchEventLimit(t *testing.T) {
	// A small limit keeps the detector work low under the race detector.
	const limit = 16 << 10
	marker := randomToken(t)
	small := func(l *limits) { l.event = limit }
	sized := func(size int) string {
		event := watchEvent("ADDED", "big", marker)
		return watchEvent("ADDED", "big", marker+strings.Repeat("a", size-len(event)))
	}

	t.Run("over the limit", func(t *testing.T) {
		body := watchEvent("ADDED", "a", "") + "\n" + sized(limit+1) + "\n" + watchEvent("ADDED", "after-"+marker, "") + "\n"
		got := do(t, responderSession(t, testResponder(t, false, small), serveJSON(body)), "GET", "/api/v1/pods?watch=true")
		wantOK(t, got)
		wantAbsent(t, got, marker)
		wantStreamError(t, got.body, 1)
	})

	t.Run("an event that never ends", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"type":"ADDED","object":{"note":"`+marker)
			part := strings.Repeat("a", 4096)
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, part); err != nil {
					return
				}
			}
		})
		got := do(t, responderSession(t, testResponder(t, false, small), handler), "GET", "/api/v1/pods?watch=true")
		wantOK(t, got)
		wantAbsent(t, got, marker)
		wantStreamError(t, got.body, 0)
	})

	// The decoder reads ahead. Events that arrive together must not count
	// against the limit of the event before them.
	t.Run("many events at the limit", func(t *testing.T) {
		var body strings.Builder
		const events = 40
		for i := range events {
			if i%4 == 0 {
				body.WriteString(sized(limit - 1))
			} else {
				body.WriteString(sized(limit / 3))
			}
			body.WriteString("\n")
		}
		got := do(t, responderSession(t, testResponder(t, false, small), serveJSON(body.String())), "GET", "/api/v1/pods?watch=true")
		wantOK(t, got)
		lines := strings.Split(strings.TrimSuffix(got.body, "\n"), "\n")
		if len(lines) != events {
			t.Fatalf("the stream has %d events, want %d", len(lines), events)
		}
		for _, line := range lines {
			if decodeBody(t, line)["type"] != "ADDED" {
				t.Fatalf("event = %.200s", line)
			}
		}
	})
}

// In a Table watch, the API server sends the column definitions in the first
// event only. The name cell of every later event is still an identity field.
func TestWatchTableKeepsNameCell(t *testing.T) {
	key := randomAWSKeyID(t)
	row := func(name, note string) string {
		return `"rows":[{"cells":["` + note + `","` + name + `"],"object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"` + name + `"}}}]`
	}
	table := `{"kind":"Table","apiVersion":"meta.k8s.io/v1","metadata":{"resourceVersion":"` + phoneShaped + `"},`
	events := []string{
		`{"type":"ADDED","object":` + table + `"columnDefinitions":[{"name":"Note"},{"name":"Name"}],` + row(ipShaped, key) + `}}`,
		`{"type":"MODIFIED","object":` + table + `"columnDefinitions":null,` + row(ipShaped, key) + `}}`,
		`{"type":"ADDED","object":` + table + `"columnDefinitions":[],` + row(phoneShaped, ipShaped) + `}}`,
		// An object that is not a Table does not change the name columns.
		`{"type":"ADDED","object":{"kind":"Widget","apiVersion":"example.com/v1","metadata":{"name":"w"},"columnDefinitions":[{"name":"Name"},{"name":"Note"}]}}`,
		`{"type":"DELETED","object":` + table + row(ipShaped, phoneShaped) + `}}`,
	}
	s := responderSession(t, testResponder(t, true, nil), serveJSON(strings.Join(events, "\n")+"\n"))
	got := do(t, s, "GET", "/api/v1/pods?watch=true")
	wantOK(t, got)
	wantAbsent(t, got, key)
	lines := strings.Split(strings.TrimSuffix(got.body, "\n"), "\n")
	if len(lines) != len(events) {
		t.Fatalf("the stream has %d lines, want %d: %s", len(lines), len(events), got.body)
	}
	for i, name := range []string{ipShaped, ipShaped, phoneShaped, "", ipShaped} {
		if name == "" {
			continue
		}
		cells := at(t, decodeBody(t, lines[i]), "object", "rows", 0, "cells").([]any)
		if cells[0] != "[REDACTED]" || cells[1] != name {
			t.Errorf("event %d cells = %v, want [[REDACTED] %s]", i, cells, name)
		}
	}
}

// The bytes of an event that has not ended count toward the in-flight byte
// limit while the upstream pauses inside the event.
func TestWatchPartialEventCountsTowardInFlightBytes(t *testing.T) {
	marker := randomToken(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, watchEvent("ADDED", "a", "first")+"\n")
		_, _ = io.WriteString(w, `{"type":"ADDED","object":{"kind":"Pod","note":"`+marker+strings.Repeat("a", 8192))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	responder := testResponder(t, false, func(l *limits) { l.inFlight = 4096 })
	s := responderSession(t, responder, handler)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+s.Addr()+"/api/v1/pods?watch=true", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	client := sessionClient(t, s)
	client.Timeout = 0
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("the watch did not open: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("the stream did not end with an error event while the upstream paused inside an event: %v", err)
	}
	got := result{code: resp.StatusCode, header: resp.Header, body: string(body)}
	wantOK(t, got)
	wantAbsent(t, got, marker)
	wantStreamError(t, got.body, 1)

	deadline := time.Now().Add(10 * time.Second)
	for responder.limiter.bytes.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes are still held after the stream closed", responder.limiter.bytes.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
