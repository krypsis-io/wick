package agentproxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func setListenerLimits(t *testing.T, idle time.Duration, conns int) {
	t.Helper()
	oldIdle, oldConns := sessionIdleTimeout, maxSessionConns
	sessionIdleTimeout, maxSessionConns = idle, conns
	t.Cleanup(func() { sessionIdleTimeout, maxSessionConns = oldIdle, oldConns })
}

func dialSession(t *testing.T, s *Session, timeout time.Duration) (*tls.Conn, error) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(s.CAPEM())
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", s.Addr(), &tls.Config{RootCAs: pool})
	if err == nil {
		t.Cleanup(func() { _ = conn.Close() })
	}
	return conn, err
}

func TestIdleConnectionClosed(t *testing.T) {
	setListenerLimits(t, 200*time.Millisecond, 256)
	s := startSession(t, Config{Upstream: bearerUpstream(t, &recorder{})})
	conn, err := dialSession(t, s, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.Close {
		t.Fatal("the server closed the connection after the response; the test needs a kept connection")
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = reader.ReadByte()
	if !errors.Is(err, io.EOF) {
		t.Errorf("read on the idle connection: %v, want EOF from the server", err)
	}
}

// A watch is one request, so the idle timeout between requests does not end
// it, over HTTP/1.1 or HTTP/2.
func TestWatchOutlivesIdleTimeout(t *testing.T) {
	setListenerLimits(t, 200*time.Millisecond, 256)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json;stream=watch")
		w.(http.Flusher).Flush()
		for _, name := range []string{"a", "b", "c"} {
			select {
			case <-time.After(500 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, watchEvent("ADDED", name, "")+"\n")
			w.(http.Flusher).Flush()
		}
	})
	s := responderSession(t, testResponder(t, false, nil), handler)
	for _, h2 := range []bool{false, true} {
		client := sessionClient(t, s)
		client.Timeout = 0
		client.Transport.(*http.Transport).ForceAttemptHTTP2 = h2
		req, err := http.NewRequest("GET", "https://"+s.Addr()+"/api/v1/pods?watch=true", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+s.Token())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.ProtoMajor == 2; got != h2 {
			t.Fatalf("protocol %s, want HTTP/2 %v", resp.Proto, h2)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: %v", resp.Proto, err)
		}
		if lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n"); len(lines) != 3 {
			t.Errorf("%s: the watch has %d events, want 3: %s", resp.Proto, len(lines), body)
		}
	}
}

func TestConnectionLimit(t *testing.T) {
	setListenerLimits(t, time.Minute, 2)
	s := startSession(t, Config{Upstream: bearerUpstream(t, &recorder{})})
	first, err := dialSession(t, s, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialSession(t, s, 5*time.Second); err != nil {
		t.Fatal(err)
	}

	// The third connection waits in the accept queue, so its handshake does
	// not finish.
	var netErr net.Error
	if _, err := dialSession(t, s, 500*time.Millisecond); !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("third connection: %v, want a handshake timeout", err)
	}

	_ = first.Close()
	if _, err := dialSession(t, s, 5*time.Second); err != nil {
		t.Errorf("a connection after one closed: %v", err)
	}
}
