package agentproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// list10k returns a list of 5000 pods and 5000 Secrets, built from the items
// of the captured fixtures. Every item has its own name.
func list10k(b *testing.B) []byte {
	b.Helper()
	var pods, secrets struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(loadFixture(b, "pod_list.json")), &pods); err != nil {
		b.Fatal(err)
	}
	if err := json.Unmarshal([]byte(loadFixture(b, "secret_list.json")), &secrets); err != nil {
		b.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString(`{"kind":"List","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[`)
	for i := range 10000 {
		item := pods.Items[i%len(pods.Items)]
		if i%2 == 1 {
			item = secrets.Items[i%len(secrets.Items)]
			item["kind"] = "Secret"
		}
		item["metadata"].(map[string]any)["name"] = fmt.Sprintf("item-%d", i)
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := json.NewEncoder(&buf).Encode(item); err != nil {
			b.Fatal(err)
		}
	}
	buf.WriteString("]}")
	return buf.Bytes()
}

func benchResponse(target string, body []byte) (*Request, *http.Response) {
	r := httptest.NewRequest("GET", target, nil)
	req, err := ParseRequest(r.Method, r.URL)
	if err != nil {
		panic(err)
	}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	return req, &http.Response{
		StatusCode:    http.StatusOK,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       r,
	}
}

// BenchmarkList10k reports the peak heap while the response stage redacts a
// list of 10k items. The in-flight byte limit comes from this number.
func BenchmarkList10k(b *testing.B) {
	body := list10k(b)
	responder := testResponder(b, false, nil)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()

	var peak atomic.Uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	stopSampler := sync.OnceFunc(func() {
		close(stop)
		<-sampled
	})
	b.Cleanup(stopSampler)
	runtime.GC()
	go func() {
		defer close(sampled)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()

	for b.Loop() {
		req, resp := benchResponse("/api/v1/pods", body)
		if err := responder.Handle(req, resp); err != nil {
			b.Fatal(err)
		}
		out, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || len(out) < len(body)/2 || strings.Contains(string(out), "Zml4dHVyZS12YWx1ZS1vbmU=") {
			b.Fatalf("the output has %d bytes for %d bytes of input", len(out), len(body))
		}
	}
	stopSampler()
	b.ReportMetric(float64(len(body))/(1<<20), "body-MiB")
	b.ReportMetric(float64(peak.Load())/(1<<20), "peak-heap-MiB")
}

// BenchmarkOpenAPIScan compares the strict decode and encode of an OpenAPI
// document with the full scan, to show the time that the detector adds.
func BenchmarkOpenAPIScan(b *testing.B) {
	doc := []byte(loadFixture(b, "openapi_policy_v1.json"))
	responder := testResponder(b, false, nil)

	b.Run("decode-only", func(b *testing.B) {
		b.SetBytes(int64(len(doc)))
		for b.Loop() {
			v, err := decodeStrict(bytes.NewReader(doc))
			if err != nil {
				b.Fatal(err)
			}
			if _, err := encodeJSON(v); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("scan", func(b *testing.B) {
		b.SetBytes(int64(len(doc)))
		for b.Loop() {
			req, resp := benchResponse("/openapi/v3/apis/policy/v1", doc)
			if err := responder.Handle(req, resp); err != nil {
				b.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				b.Fatal(err)
			}
			resp.Body.Close()
		}
	})
}
