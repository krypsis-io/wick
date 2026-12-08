// Package agentproxy is a local proxy between an AI agent and a Kubernetes API
// server. The design is in docs/design/agent-proxy.md.
package agentproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/netutil"
)

// Decision is the answer of the policy stage for one request. The zero value
// denies the request.
type Decision struct {
	Allow bool
	// Message is the text of the 403 response for a denied request.
	Message string
}

// Config holds the parts of a session. Every field except Record is
// required, so that a session cannot start without a policy or a response
// stage.
type Config struct {
	Upstream *Upstream
	// Policy decides whether a request goes upstream.
	Policy func(*Request) Decision
	// Response checks and rewrites each upstream response before the agent
	// receives it. An error makes the proxy return 502 and drop the response.
	Response func(*Request, *http.Response) error
	// Redact removes sensitive values from the text of proxy-owned errors.
	Redact func(string) string
	// Record, when set, receives one Event for each request after the agent
	// has the whole response. A watch or a log follow gives its event when
	// the stream ends. Close returns after the events of all requests.
	Record func(Event)
}

// Session is one running proxy. It listens on 127.0.0.1 with its own CA and
// bearer token.
type Session struct {
	cfg      Config
	listener net.Listener
	server   *http.Server
	proxy    *httputil.ReverseProxy
	caPEM    []byte
	token    string
	done     chan struct{}

	// ctx ends when Close starts. Every proxied request stops with it.
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
	// idle is closed when no request is in progress after Close. One
	// goroutine waits for it, however often Close runs.
	idle     chan struct{}
	idleOnce sync.Once
}

const certLifetime = 7 * 24 * time.Hour

// The limits of the session listener. The idle timeout applies between
// requests on a connection, so it does not end a watch or a log follow. It is
// longer than the 90 second idle timeout of client-go, so the client usually
// closes an idle connection first. A connection over the cap waits in the
// accept queue until another connection closes.
var (
	sessionIdleTimeout = 2 * time.Minute
	maxSessionConns    = 256
)

// New starts a session on a random port of 127.0.0.1.
func New(cfg Config) (*Session, error) {
	switch {
	case cfg.Upstream == nil || cfg.Upstream.Transport == nil || cfg.Upstream.URL == nil:
		return nil, errors.New("agentproxy: an upstream is required")
	case cfg.Policy == nil:
		return nil, errors.New("agentproxy: a policy is required")
	case cfg.Response == nil:
		return nil, errors.New("agentproxy: a response stage is required")
	case cfg.Redact == nil:
		return nil, errors.New("agentproxy: a redact function is required")
	}

	caPEM, serverCert, err := newSessionCA()
	if err != nil {
		return nil, err
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	listener = netutil.LimitListener(listener, maxSessionConns)
	s := &Session{
		cfg:      cfg,
		listener: listener,
		caPEM:    caPEM,
		token:    base64.RawURLEncoding.EncodeToString(tokenBytes),
		done:     make(chan struct{}),
		idle:     make(chan struct{}),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	discard := log.New(io.Discard, "", 0)
	s.proxy = &httputil.ReverseProxy{
		Rewrite:        s.rewrite,
		Transport:      sessionTransport{next: cfg.Upstream.Transport},
		FlushInterval:  -1,
		ModifyResponse: s.modifyResponse,
		ErrorHandler:   s.upstreamError,
		ErrorLog:       discard,
	}
	s.server = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       sessionIdleTimeout,
		ErrorLog:          discard,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			MinVersion:   tls.VersionTLS12,
		},
	}
	go func() {
		defer close(s.done)
		_ = s.server.ServeTLS(listener, "", "")
	}()
	return s, nil
}

// Addr returns the listener address as 127.0.0.1:PORT.
func (s *Session) Addr() string { return s.listener.Addr().String() }

// CAPEM returns the session CA certificate in PEM form.
func (s *Session) CAPEM() []byte { return append([]byte(nil), s.caPEM...) }

// Token returns the bearer token that every request must carry.
func (s *Session) Token() string { return s.token }

// Done is closed when the session no longer serves requests.
func (s *Session) Done() <-chan struct{} { return s.done }

// closeWait is how long Close waits for requests in progress. A kubeconfig
// exec plugin runs without the request context, so a stalled plugin can keep
// a request running after the connections are closed.
var closeWait = 10 * time.Second

// Close stops the listener and closes all connections, including watches.
// It returns when no request is in progress, or after closeWait.
func (s *Session) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	// Ending the request contexts also ends requests that http.Server.Close
	// does not reach, such as a watch that is waiting for the upstream.
	s.cancel()
	err := s.server.Close()
	<-s.done
	s.idleOnce.Do(func() {
		go func() {
			s.active.Wait()
			close(s.idle)
		}()
	})
	select {
	case <-s.idle:
	case <-time.After(closeWait):
		return errors.Join(err, errors.New("a request is still running after the session closed"))
	}
	return err
}

// begin counts one request as in progress. It returns false after Close.
func (s *Session) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.active.Add(1)
	return true
}

// ServeHTTP handles one request from the agent.
func (s *Session) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.begin() {
		writeStatus(w, http.StatusServiceUnavailable, "ServiceUnavailable", "wick: the session is closed")
		return
	}
	defer s.active.Done()
	var ev Event
	if s.cfg.Record == nil {
		s.serve(w, r, &ev)
		return
	}
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	// The reverse proxy panics with http.ErrAbortHandler when the agent
	// disconnects during a stream. The deferred call records the request and
	// lets the panic continue.
	defer func() {
		ev.Status = sw.status
		ev.Duration = time.Since(start)
		s.cfg.Record(ev)
	}()
	s.serve(sw, r, &ev)
}

// serve handles one request and fills ev, except for the status and the
// duration.
func (s *Session) serve(w http.ResponseWriter, r *http.Request, ev *Event) {
	*ev = newEvent(time.Now(), r.Method, nil)
	if !s.authorized(r) {
		writeStatus(w, http.StatusUnauthorized, "Unauthorized", "wick: the session token is missing or wrong")
		ev.Decision = DecisionUnauthorized
		return
	}
	// An upgraded connection carries raw bytes in both directions, so no
	// response stage could see them. The API server also serves watches over
	// WebSocket. No request that the proxy allows needs an upgrade.
	if isUpgrade(r) {
		writeStatus(w, http.StatusForbidden, "Forbidden", "wick: protocol upgrades are not supported by the agent proxy")
		ev.Decision = DecisionDeny
		return
	}
	req, err := ParseRequest(r.Method, r.URL)
	if err != nil {
		writeStatus(w, http.StatusBadRequest, "BadRequest", "wick: "+err.Error())
		ev.Decision = DecisionInvalid
		return
	}
	*ev = newEvent(ev.Time, r.Method, req)
	if d := s.cfg.Policy(req); !d.Allow {
		message := d.Message
		if message == "" {
			message = "wick: the request is denied by agent policy"
		}
		writeStatus(w, http.StatusForbidden, "Forbidden", message)
		ev.Decision = DecisionDeny
		return
	}
	// Close can start while the policy runs. A request must not start
	// upstream work, such as an exec plugin, after that.
	if s.ctx.Err() != nil {
		writeStatus(w, http.StatusServiceUnavailable, "ServiceUnavailable", "wick: the session is closed")
		ev.Decision = DecisionClosed
		return
	}
	ev.Decision = DecisionAllow
	if !req.IsResource {
		ev.Path = req.Path
	}

	accept := rewriteAccept(strings.Join(r.Header.Values("Accept"), ","))
	cleanHeaders(r.Header)

	f := &flow{request: req, accept: accept, marked: s.cfg.Upstream.marked}
	defer func() { ev.Redacted = f.redacted.Load() }()
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), flowKey{}, f))
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()
	s.proxy.ServeHTTP(w, r.WithContext(ctx))
}

// isUpgrade reports whether the request asks for a protocol upgrade.
func isUpgrade(r *http.Request) bool {
	if len(r.Header.Values("Upgrade")) > 0 {
		return true
	}
	for _, v := range r.Header.Values("Connection") {
		for token := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func (s *Session) authorized(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) == 1
}

func (s *Session) rewrite(pr *httputil.ProxyRequest) {
	base := s.cfg.Upstream.URL
	pr.Out.URL.Scheme = base.Scheme
	pr.Out.URL.Host = base.Host
	pr.Out.URL.Path = strings.TrimSuffix(base.Path, "/") + pr.In.URL.Path
	pr.Out.URL.RawPath = ""
	pr.Out.Host = ""
	// The reverse proxy removes headers that Connection names before Rewrite,
	// so the rewritten Accept header is set here, after that step.
	if f := flowFrom(pr.Out.Context()); f != nil {
		pr.Out.Header.Set("Accept", f.accept)
	}
}

func (s *Session) modifyResponse(resp *http.Response) error {
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return &responseError{err: errors.New("the upstream switched protocols")}
	}
	// Trailer values arrive after the body, when the response stage has
	// already run, so the proxy drops all trailers.
	resp.Trailer = nil
	resp.Body = &dropTrailers{ReadCloser: resp.Body, resp: resp}
	f := flowFrom(resp.Request.Context())
	if f == nil {
		return &responseError{err: errors.New("the request has no session state")}
	}
	if err := s.cfg.Response(f.request, resp); err != nil {
		return &responseError{err: err}
	}
	return nil
}

// sessionTransport wraps every upstream transport that the session uses.
// The reverse proxy forwards 1xx responses, such as 103 Early Hints, through
// a client trace, so their headers would reach the agent before the response
// stage. Without the trace, the transport drops them. The wrapper also sets
// the request of each response to the request that the session sent.
type sessionTransport struct{ next http.RoundTripper }

func (t sessionTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r.WithContext(noTrace{r.Context()}))
	if resp != nil {
		// The response stage reads the request state from resp.Request, so it
		// must be this request, even when the transport set another one.
		resp.Request = r
	}
	return resp, err
}

// noTrace hides any client trace from the transport. All other values,
// the deadline and cancellation stay the same.
type noTrace struct{ context.Context }

func (c noTrace) Value(key any) any {
	v := c.Context.Value(key)
	if _, ok := v.(*httptrace.ClientTrace); ok {
		return nil
	}
	return v
}

// dropTrailers clears the response trailers when the body ends. The
// transport sets them as it reads the end of the body, and the reverse proxy
// copies them to the agent after the body.
type dropTrailers struct {
	io.ReadCloser
	resp *http.Response
}

func (d *dropTrailers) Read(p []byte) (int, error) {
	n, err := d.ReadCloser.Read(p)
	if err != nil {
		d.resp.Trailer = nil
	}
	return n, err
}

func (s *Session) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	code, reason, message := upstreamErrorStatus(r, err, s.cfg.Redact)
	writeStatus(w, code, reason, message)
}

// status has the JSON shape of a Kubernetes metav1.Status, which kubectl and
// client-go print as the error of a failed request.
type status struct {
	Kind       string   `json:"kind"`
	APIVersion string   `json:"apiVersion"`
	Metadata   struct{} `json:"metadata"`
	Status     string   `json:"status"`
	Message    string   `json:"message"`
	Reason     string   `json:"reason,omitempty"`
	Code       int      `json:"code"`
}

func writeStatus(w http.ResponseWriter, code int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(status{
		Kind:       "Status",
		APIVersion: "v1",
		Status:     "Failure",
		Message:    message,
		Reason:     reason,
		Code:       code,
	})
}

// newSessionCA makes a CA and a server certificate for 127.0.0.1. The CA
// private key is not kept, so no other certificate can be signed with it.
func newSessionCA() (caPEM []byte, serverCert tls.Certificate, err error) {
	now := time.Now()
	notBefore, notAfter := now.Add(-time.Minute), now.Add(certLifetime)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caSerial, err := randomSerial()
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "wick session CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	serverSerial, err := randomSerial()
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: serverSerial,
		Subject:      pkix.Name{CommonName: "wick session"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}

	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return caPEM, tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}, nil
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
