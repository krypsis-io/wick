package agentproxy

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krypsis-io/wick"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const (
	pluginModeEnv  = "WICK_TEST_EXEC_PLUGIN"
	pluginValueEnv = "WICK_TEST_EXEC_VALUE"
	pluginStateEnv = "WICK_TEST_EXEC_STATE"
)

// TestMain lets the test binary act as a kubeconfig exec plugin, so the exec
// tests need no shell script and run on every OS.
func TestMain(m *testing.M) {
	value := os.Getenv(pluginValueEnv)
	switch os.Getenv(pluginModeEnv) {
	case "token":
		fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":%q}}`, value)
		os.Exit(0)
	case "bad-credential":
		// Exit 0 with a credential that client-go cannot decode. client-go
		// quotes these fields in its error.
		fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":%q,"status":{"token":"x","expirationTimestamp":%q}}`, "Kind"+value, "time"+value)
		os.Exit(0)
	case "bad-time":
		fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"x","expirationTimestamp":%q}}`, "time"+value)
		os.Exit(0)
	case "expired-then-bad":
		// The first run gives a token that is already expired, so client-go
		// runs the plugin again at its next credential check. Later runs
		// print a credential that does not decode.
		state := os.Getenv(pluginStateEnv)
		if _, err := os.Stat(state); err != nil {
			if err := os.WriteFile(state, nil, 0o600); err != nil {
				os.Exit(1)
			}
			fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"x","expirationTimestamp":"2000-01-01T00:00:00Z"}}`)
			os.Exit(0)
		}
		fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":%q,"status":{"token":"x"}}`, "Kind"+value)
		os.Exit(0)
	case "hang":
		// Stand for a plugin that waits for input that never comes.
		if err := os.WriteFile(os.Getenv(pluginStateEnv), nil, 0o600); err != nil {
			os.Exit(1)
		}
		// Close the inherited output, so that go test does not wait for this
		// process after the tests end.
		_ = os.Stdout.Close()
		_ = os.Stderr.Close()
		// Wait until the test releases the plugin, or at most 20 seconds. On
		// Windows a running copy of the test binary stops go test from
		// deleting it.
		release := os.Getenv(pluginStateEnv) + ".release"
		for range 400 {
			if _, err := os.Stat(release); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		os.Exit(1)
	case "fail":
		fmt.Println("plugin stdout " + value)
		fmt.Fprintln(os.Stderr, "plugin stderr "+value)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// randomAWSKeyID returns a value that the detector reports as an AWS access
// key ID.
func randomAWSKeyID(t *testing.T) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	for range 100 {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		for i := range b {
			b[i] = alphabet[int(b[i])%len(alphabet)]
		}
		key := "AKIA" + string(b)
		out, _, err := wick.Redact(key)
		if err != nil {
			t.Fatalf("redact: %v", err)
		}
		if !strings.Contains(out, key) {
			return key
		}
	}
	t.Fatal("the detector reported none of 100 generated AWS key IDs")
	return ""
}

func randomToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", b)
}

func testRedact(s string) string {
	out, _, err := wick.Redact(s)
	if err != nil {
		return "[REDACTED]"
	}
	return out
}

func allowAll(*Request) Decision { return Decision{Allow: true} }

func passThrough(*Request, *http.Response) error { return nil }

// recorder is an upstream handler that keeps the requests it receives.
type recorder struct {
	mu       sync.Mutex
	requests []*http.Request
	// token, when set, is the only bearer token that the upstream accepts.
	token string
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec.mu.Lock()
	rec.requests = append(rec.requests, r.Clone(r.Context()))
	rec.mu.Unlock()
	if rec.token != "" && r.Header.Get("Authorization") != "Bearer "+rec.token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"kind":"PodList","items":[]}`)
}

func (rec *recorder) count() int {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return len(rec.requests)
}

func (rec *recorder) last(t *testing.T) *http.Request {
	t.Helper()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.requests) == 0 {
		t.Fatal("the upstream received no request")
	}
	return rec.requests[len(rec.requests)-1]
}

// writeKubeconfig writes a kubeconfig with one context for server, and makes
// it the only kubeconfig that the test process can load.
func writeKubeconfig(t *testing.T, server string, caPEM []byte, user *clientcmdapi.AuthInfo) string {
	t.Helper()
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters["test-cluster"] = &clientcmdapi.Cluster{Server: server, CertificateAuthorityData: caPEM}
	cfg.AuthInfos["test-user"] = user
	cfg.Contexts["test-context"] = &clientcmdapi.Context{Cluster: "test-cluster", AuthInfo: "test-user"}
	cfg.CurrentContext = "test-context"
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := clientcmd.WriteToFile(*cfg, path); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
	return path
}

func serverCAPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// testBinary returns the absolute path of the test binary. client-go resolves
// a relative plugin path from the kubeconfig directory.
func testBinary() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	p, _ := filepath.Abs(os.Args[0])
	return p
}

func execUser(mode, value string) *clientcmdapi.AuthInfo {
	return &clientcmdapi.AuthInfo{Exec: &clientcmdapi.ExecConfig{
		APIVersion:      "client.authentication.k8s.io/v1",
		Command:         testBinary(),
		InteractiveMode: clientcmdapi.NeverExecInteractiveMode,
		Env: []clientcmdapi.ExecEnvVar{
			{Name: pluginModeEnv, Value: mode},
			{Name: pluginValueEnv, Value: value},
		},
	}}
}

// startUpstream starts a TLS test server and returns an Upstream that reaches
// it through a kubeconfig with the given user.
func startUpstream(t *testing.T, handler http.Handler, user *clientcmdapi.AuthInfo) *Upstream {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return loadUpstream(t, srv.URL, serverCAPEM(srv), user)
}

func loadUpstream(t *testing.T, server string, caPEM []byte, user *clientcmdapi.AuthInfo) *Upstream {
	t.Helper()
	path := writeKubeconfig(t, server, caPEM, user)
	up, err := NewUpstream(UpstreamOptions{Kubeconfig: path, Context: "test-context"})
	if err != nil {
		t.Fatal(err)
	}
	return up
}

func startSession(t *testing.T, cfg Config) *Session {
	t.Helper()
	if cfg.Policy == nil {
		cfg.Policy = allowAll
	}
	if cfg.Response == nil {
		cfg.Response = passThrough
	}
	if cfg.Redact == nil {
		cfg.Redact = testRedact
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func sessionClient(t *testing.T, s *Session) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(s.CAPEM()) {
		t.Fatal("the session CA is not a PEM certificate")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}
}

type result struct {
	code   int
	header http.Header
	body   string
}

// do sends a request to the session with the session token, plus any extra
// headers as name and value pairs.
func do(t *testing.T, s *Session, method, target string, headers ...string) result {
	t.Helper()
	return doWith(t, s, method, target, append([]string{"Authorization", "Bearer " + s.Token()}, headers...)...)
}

func doWith(t *testing.T, s *Session, method, target string, headers ...string) result {
	t.Helper()
	req, err := http.NewRequest(method, "https://"+s.Addr()+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := sessionClient(t, s).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return result{code: resp.StatusCode, header: resp.Header, body: string(body)}
}

// wantStatus checks that the response is a Status object with the given code.
func wantStatus(t *testing.T, got result, code int) status {
	t.Helper()
	if got.code != code {
		t.Fatalf("status code = %d, want %d; body: %s", got.code, code, got.body)
	}
	var st status
	if err := json.Unmarshal([]byte(got.body), &st); err != nil {
		t.Fatalf("the body is not JSON: %v; body: %s", err, got.body)
	}
	if st.Kind != "Status" || st.APIVersion != "v1" || st.Status != "Failure" || st.Code != code {
		t.Fatalf("the body is not a failure Status with code %d: %s", code, got.body)
	}
	if !strings.HasPrefix(st.Message, "wick: ") {
		t.Errorf("message %q does not start with %q", st.Message, "wick: ")
	}
	return st
}

func wantAbsent(t *testing.T, got result, value string) {
	t.Helper()
	if strings.Contains(got.body, value) {
		t.Errorf("the response body contains the generated value: %s", got.body)
	}
	for name, values := range got.header {
		if strings.Contains(name+strings.Join(values, ","), value) {
			t.Errorf("the response header %s contains the generated value", name)
		}
	}
}

func bearerUpstream(t *testing.T, rec *recorder) *Upstream {
	t.Helper()
	rec.token = randomToken(t)
	return startUpstream(t, rec, &clientcmdapi.AuthInfo{Token: rec.token})
}

func TestSessionListensOnLoopback(t *testing.T) {
	s := startSession(t, Config{Upstream: bearerUpstream(t, &recorder{})})
	host, port, err := net.SplitHostPort(s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if host != "127.0.0.1" || port == "0" || port == "" {
		t.Errorf("Addr() = %q, want 127.0.0.1 and a real port", s.Addr())
	}
}

func TestSessionCA(t *testing.T) {
	up := bearerUpstream(t, &recorder{})
	s1 := startSession(t, Config{Upstream: up})
	s2 := startSession(t, Config{Upstream: up})

	if got := do(t, s1, "GET", "/api/v1/pods"); got.code != http.StatusOK {
		t.Fatalf("a client that trusts the session CA got %d: %s", got.code, got.body)
	}

	systemPool := &http.Client{Transport: &http.Transport{}, Timeout: 30 * time.Second}
	if resp, err := systemPool.Get("https://" + s1.Addr() + "/api/v1/pods"); err == nil {
		resp.Body.Close()
		t.Error("a client that does not trust the session CA connected")
	}

	otherCA := &http.Client{Transport: sessionClient(t, s2).Transport, Timeout: 30 * time.Second}
	if resp, err := otherCA.Get("https://" + s1.Addr() + "/api/v1/pods"); err == nil {
		resp.Body.Close()
		t.Error("a client that trusts the CA of another session connected")
	}

	if string(s1.CAPEM()) == string(s2.CAPEM()) {
		t.Error("two sessions have the same CA")
	}
	if s1.Token() == s2.Token() || len(s1.Token()) < 43 {
		t.Error("two sessions have the same token, or the token is short")
	}
}

func TestSessionClose(t *testing.T) {
	s := startSession(t, Config{Upstream: bearerUpstream(t, &recorder{})})
	client := sessionClient(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	default:
		t.Error("Done() is open after Close")
	}
	req, _ := http.NewRequest("GET", "https://"+s.Addr()+"/api/v1/pods", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token())
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		t.Error("a request succeeded after Close")
	}
}

func TestNewRequiresSeams(t *testing.T) {
	up := &Upstream{Transport: http.DefaultTransport, URL: &url.URL{Scheme: "https", Host: "127.0.0.1:1"}}
	full := Config{Upstream: up, Policy: allowAll, Response: passThrough, Redact: testRedact}
	tests := map[string]func(*Config){
		"upstream":           func(c *Config) { c.Upstream = nil },
		"upstream transport": func(c *Config) { c.Upstream = &Upstream{URL: up.URL} },
		"policy":             func(c *Config) { c.Policy = nil },
		"response":           func(c *Config) { c.Response = nil },
		"redact":             func(c *Config) { c.Redact = nil },
	}
	for name, remove := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := full
			remove(&cfg)
			s, err := New(cfg)
			if err == nil {
				_ = s.Close()
				t.Error("New succeeded")
			}
		})
	}
}

func TestWrongToken(t *testing.T) {
	rec := &recorder{}
	up := bearerUpstream(t, rec)
	s := startSession(t, Config{Upstream: up})
	other := startSession(t, Config{Upstream: up})

	tests := map[string][]string{
		"no header":            nil,
		"wrong token":          {"Authorization", "Bearer " + randomToken(t)},
		"empty token":          {"Authorization", "Bearer "},
		"basic scheme":         {"Authorization", "Basic " + s.Token()},
		"token without scheme": {"Authorization", s.Token()},
		"other session":        {"Authorization", "Bearer " + other.Token()},
		"upstream token":       {"Authorization", "Bearer " + rec.token},
		"token with suffix":    {"Authorization", "Bearer " + s.Token() + "x"},
		"two headers":          {"Authorization", "Bearer " + s.Token(), "Authorization", "Bearer " + rec.token},
	}
	for name, headers := range tests {
		t.Run(name, func(t *testing.T) {
			wantStatus(t, doWith(t, s, "GET", "/api/v1/pods", headers...), http.StatusUnauthorized)
		})
	}
	if n := rec.count(); n != 0 {
		t.Errorf("the upstream received %d requests, want 0", n)
	}
}

func TestBearerUpstream(t *testing.T) {
	rec := &recorder{}
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec)})
	got := do(t, s, "GET", "/api/v1/namespaces/payments/pods?limit=500")
	if got.code != http.StatusOK || !strings.Contains(got.body, "PodList") {
		t.Fatalf("got %d: %s", got.code, got.body)
	}
	if u := rec.last(t).URL; u.Path != "/api/v1/namespaces/payments/pods" || u.RawQuery != "limit=500" {
		t.Errorf("the upstream received %s", u)
	}
}

func TestExecUpstream(t *testing.T) {
	rec := &recorder{token: randomToken(t)}
	s := startSession(t, Config{Upstream: startUpstream(t, rec, execUser("token", rec.token))})
	got := do(t, s, "GET", "/api/v1/pods")
	if got.code != http.StatusOK || !strings.Contains(got.body, "PodList") {
		t.Fatalf("got %d: %s", got.code, got.body)
	}
}

func TestUpstreamNames(t *testing.T) {
	up := bearerUpstream(t, &recorder{})
	if up.Context != "test-context" || up.Cluster != "test-cluster" {
		t.Errorf("Context = %q, Cluster = %q", up.Context, up.Cluster)
	}
}

func TestUpstreamPathPrefix(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewTLSServer(rec)
	t.Cleanup(srv.Close)
	up := loadUpstream(t, srv.URL+"/k8s/clusters/c1/", serverCAPEM(srv), &clientcmdapi.AuthInfo{Token: randomToken(t)})
	s := startSession(t, Config{Upstream: up})
	if got := do(t, s, "GET", "/api/v1/pods?watch=true"); got.code != http.StatusOK {
		t.Fatalf("got %d: %s", got.code, got.body)
	}
	if u := rec.last(t).URL; u.Path != "/k8s/clusters/c1/api/v1/pods" || u.RawQuery != "watch=true" {
		t.Errorf("the upstream received %s", u)
	}
}

func TestHeadersRemoved(t *testing.T) {
	rec := &recorder{}
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec)})
	got := do(t, s, "GET", "/api/v1/pods",
		"Impersonate-User", "system:admin",
		"Impersonate-Group", "system:masters",
		"Impersonate-Uid", "0",
		"Impersonate-Extra-Scopes", "all",
		"impersonate-extra-reason", "none",
		"Accept-Encoding", "gzip",
		"Range", "bytes=0-10",
		"If-Range", `"etag"`,
		"User-Agent", "kubectl/v1.34.1",
	)
	if got.code != http.StatusOK {
		t.Fatalf("got %d: %s", got.code, got.body)
	}
	upstream := rec.last(t)
	if auth := upstream.Header.Values("Authorization"); len(auth) != 1 || auth[0] != "Bearer "+rec.token {
		t.Error("the upstream did not receive exactly the kubeconfig token")
	}
	for _, name := range []string{"Range", "If-Range"} {
		if values := upstream.Header.Values(name); len(values) > 0 {
			t.Errorf("the upstream received %s: %q", name, values)
		}
	}
	for name, values := range upstream.Header {
		if strings.HasPrefix(strings.ToLower(name), "impersonate-") {
			t.Errorf("the upstream received %s", name)
		}
		if strings.Contains(strings.Join(values, ","), s.Token()) {
			t.Errorf("the upstream received the session token in %s", name)
		}
	}
	if ua := upstream.Header.Get("User-Agent"); ua != "kubectl/v1.34.1" {
		t.Errorf("User-Agent = %q", ua)
	}
}

func TestAcceptReachesUpstream(t *testing.T) {
	rec := &recorder{}
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec)})
	for _, c := range loadAcceptCases(t) {
		if got := do(t, s, c.Method, c.Path, "Accept", c.Accept); got.code != http.StatusOK {
			t.Fatalf("%s %s: got %d: %s", c.Method, c.Path, got.code, got.body)
		}
		if accept := rec.last(t).Header.Values("Accept"); len(accept) != 1 || accept[0] != c.Want {
			t.Errorf("%s: the upstream received Accept %q, want %q", c.Command, accept, c.Want)
		}
	}
	if got := do(t, s, "GET", "/api/v1/pods"); got.code != http.StatusOK {
		t.Fatalf("got %d: %s", got.code, got.body)
	}
	if accept := rec.last(t).Header.Get("Accept"); accept != "application/json" {
		t.Errorf("without an Accept header the upstream received %q", accept)
	}
}

func TestMalformedPath(t *testing.T) {
	rec := &recorder{}
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec)})
	wantStatus(t, do(t, s, "GET", "/api/v1/namespaces/a%2Fb/pods"), http.StatusBadRequest)
	if n := rec.count(); n != 0 {
		t.Errorf("the upstream received %d requests, want 0", n)
	}
}

func TestPolicyDeny(t *testing.T) {
	rec := &recorder{}
	var mu sync.Mutex
	var seen []Request
	policy := func(r *Request) Decision {
		mu.Lock()
		seen = append(seen, *r)
		mu.Unlock()
		if r.Subresource == "exec" {
			return Decision{Message: "wick: pods/exec is denied by agent policy"}
		}
		return Decision{}
	}
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec), Policy: policy})

	st := wantStatus(t, do(t, s, "POST", "/api/v1/namespaces/payments/pods/web/exec"), http.StatusForbidden)
	if st.Message != "wick: pods/exec is denied by agent policy" || st.Reason != "Forbidden" {
		t.Errorf("status = %+v", st)
	}
	wantStatus(t, do(t, s, "GET", "/api/v1/pods"), http.StatusForbidden)

	if n := rec.count(); n != 0 {
		t.Errorf("the upstream received %d requests, want 0", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0].Verb != "create" || seen[0].Resource != "pods" || seen[0].Namespace != "payments" {
		t.Errorf("the policy received %+v", seen)
	}
}

func TestResponseSeam(t *testing.T) {
	rec := &recorder{}
	secret := randomAWSKeyID(t)
	response := func(r *Request, resp *http.Response) error {
		if r.Resource == "secrets" {
			return errors.New("cannot decode a body with " + secret)
		}
		resp.Header.Set("X-Verb", r.Verb)
		return nil
	}
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec), Response: response})

	got := do(t, s, "GET", "/api/v1/pods?watch=true")
	if got.code != http.StatusOK || got.header.Get("X-Verb") != "watch" {
		t.Errorf("got %d with X-Verb %q", got.code, got.header.Get("X-Verb"))
	}

	got = do(t, s, "GET", "/api/v1/secrets")
	wantStatus(t, got, http.StatusBadGateway)
	wantAbsent(t, got, secret)
	if strings.Contains(got.body, "PodList") {
		t.Errorf("the upstream body passed a failed response stage: %s", got.body)
	}
}

func TestDeadUpstream(t *testing.T) {
	srv := httptest.NewTLSServer(&recorder{})
	server, ca := srv.URL, serverCAPEM(srv)
	srv.Close()
	s := startSession(t, Config{Upstream: loadUpstream(t, server, ca, &clientcmdapi.AuthInfo{Token: randomToken(t)})})

	got := do(t, s, "GET", "/api/v1/pods")
	st := wantStatus(t, got, http.StatusBadGateway)
	if !strings.Contains(st.Message, "unreachable") {
		t.Errorf("message = %q", st.Message)
	}
}

// A plain transport has no network mark, so a dial failure must not look
// like a credential failure.
func TestDeadUpstreamPlainTransport(t *testing.T) {
	srv := httptest.NewTLSServer(&recorder{})
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := srv.Client().Transport
	srv.Close()
	s := startSession(t, Config{Upstream: &Upstream{Transport: transport, URL: u}})

	st := wantStatus(t, do(t, s, "GET", "/api/v1/pods"), http.StatusBadGateway)
	if strings.Contains(st.Message, "login") {
		t.Errorf("message = %q", st.Message)
	}
}

// staleTransport returns a response that refers to an earlier request.
type staleTransport struct {
	next  http.RoundTripper
	stale *http.Request
}

func (s staleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := s.next.RoundTrip(r)
	if resp != nil {
		resp.Request = s.stale
	}
	return resp, err
}

// The response stage must see the request that the session sent, even when
// the transport sets another request on the response.
func TestResponseBoundToRequest(t *testing.T) {
	srv := httptest.NewTLSServer(&recorder{})
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := http.NewRequest("GET", srv.URL+"/api/v1/namespaces/payments/configmaps", nil)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	response := func(r *Request, _ *http.Response) error {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Resource)
		return nil
	}
	s := startSession(t, Config{
		Upstream: &Upstream{Transport: staleTransport{next: srv.Client().Transport, stale: stale}, URL: u},
		Response: response,
	})
	if got := do(t, s, "GET", "/api/v1/namespaces/payments/secrets"); got.code != http.StatusOK {
		t.Fatalf("status code = %d, want 200; body: %s", got.code, got.body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "secrets" {
		t.Errorf("the response stage saw %q, want [secrets]", seen)
	}
}

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

func TestUpstreamErrorRedacted(t *testing.T) {
	secret := randomAWSKeyID(t)
	up := &Upstream{
		Transport: &networkMark{next: failingTransport{err: errors.New("proxyconnect tcp: bad key " + secret)}},
		URL:       &url.URL{Scheme: "https", Host: "127.0.0.1:1"},
	}
	s := startSession(t, Config{Upstream: up})

	got := do(t, s, "GET", "/api/v1/pods")
	st := wantStatus(t, got, http.StatusBadGateway)
	wantAbsent(t, got, secret)
	if !strings.Contains(st.Message, "proxyconnect tcp") {
		t.Errorf("message %q lost the error text", st.Message)
	}
}

func TestExecPluginFails(t *testing.T) {
	rec := &recorder{token: randomToken(t)}
	secret := randomAWSKeyID(t)
	s := startSession(t, Config{Upstream: startUpstream(t, rec, execUser("fail", secret))})

	got := do(t, s, "GET", "/api/v1/pods")
	st := wantStatus(t, got, http.StatusUnauthorized)
	wantAbsent(t, got, secret)
	if strings.Contains(got.body, "plugin stdout") || strings.Contains(got.body, "plugin stderr") {
		t.Errorf("the response contains plugin output: %s", got.body)
	}
	if st.Reason != "Unauthorized" || !strings.Contains(st.Message, "login failed") {
		t.Errorf("status = %+v", st)
	}
	if n := rec.count(); n != 0 {
		t.Errorf("the upstream received %d requests, want 0", n)
	}
}

// A plugin that exits with 0 and prints a credential that does not decode
// makes client-go quote parts of the plugin output in its error. The test
// uses a redact function that changes nothing, so it passes only when the
// proxy keeps that error text out of the response.
func TestExecPluginOutputNotInResponse(t *testing.T) {
	for _, mode := range []string{"bad-credential", "bad-time"} {
		t.Run(mode, func(t *testing.T) {
			rec := &recorder{token: randomToken(t)}
			value := randomToken(t)
			s := startSession(t, Config{
				Upstream: startUpstream(t, rec, execUser(mode, value)),
				Redact:   func(text string) string { return text },
			})

			got := do(t, s, "GET", "/api/v1/pods")
			st := wantStatus(t, got, http.StatusUnauthorized)
			wantAbsent(t, got, value)
			if st.Message != loginFailedMessage || st.Reason != "Unauthorized" {
				t.Errorf("status = %+v", st)
			}
			if n := rec.count(); n != 0 {
				t.Errorf("the upstream received %d requests, want 0", n)
			}
		})
	}
}

// The upstream asks for a client certificate, so client-go runs the plugin
// again inside the TLS handshake. The first credential is already expired
// then, and the second run prints a credential that does not decode. The
// redact function changes nothing, so the test passes only when the proxy
// keeps the client-go error text out of the response.
func TestExecPluginOutputNotInResponseFromTLSHandshake(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewUnstartedServer(rec)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	value := randomToken(t)
	user := execUser("expired-then-bad", value)
	user.Exec.Env = append(user.Exec.Env, clientcmdapi.ExecEnvVar{
		Name:  pluginStateEnv,
		Value: filepath.Join(t.TempDir(), "plugin-ran"),
	})
	s := startSession(t, Config{
		Upstream: loadUpstream(t, srv.URL, serverCAPEM(srv), user),
		Redact:   func(text string) string { return text },
	})

	got := do(t, s, "GET", "/api/v1/pods")
	st := wantStatus(t, got, http.StatusUnauthorized)
	wantAbsent(t, got, value)
	if st.Message != loginFailedMessage || st.Reason != "Unauthorized" {
		t.Errorf("status = %+v", st)
	}
	if n := rec.count(); n != 0 {
		t.Errorf("the upstream received %d requests, want 0", n)
	}
}

// The API server serves watches over WebSocket. An upgraded connection would
// carry the watch events past the response stage, so the proxy rejects every
// upgrade request before it reaches the upstream.
func TestUpgradeRequestsRejected(t *testing.T) {
	cases := []struct {
		name    string
		headers []string
	}{
		{"websocket watch", []string{"Connection", "Upgrade", "Upgrade", "websocket"}},
		{"upgrade header only", []string{"Upgrade", "SPDY/3.1"}},
		{"upgrade in a connection list", []string{"Connection", "keep-alive, upgrade"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{}
			s := startSession(t, Config{Upstream: startUpstream(t, rec, &clientcmdapi.AuthInfo{Token: randomToken(t)})})
			got := do(t, s, "GET", "/api/v1/namespaces/payments/secrets?watch=1", c.headers...)
			st := wantStatus(t, got, http.StatusForbidden)
			if !strings.Contains(st.Message, "protocol upgrades") {
				t.Errorf("status = %+v", st)
			}
			if n := rec.count(); n != 0 {
				t.Errorf("the upstream received %d requests, want 0", n)
			}
		})
	}
}

// An upstream that switches protocols without being asked must not give the
// agent a raw connection.
func TestSwitchingProtocolsResponseRejected(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	})
	s := startSession(t, Config{Upstream: startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)})})
	got := do(t, s, "GET", "/api/v1/namespaces/payments/secrets?watch=1")
	if got.code == http.StatusSwitchingProtocols {
		t.Fatal("the agent received 101 Switching Protocols")
	}
	wantStatus(t, got, http.StatusBadGateway)
}

// Close must end a watch that is still streaming, on both sides.
func TestSessionCloseEndsWatch(t *testing.T) {
	upstreamDone := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(upstreamDone)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"type":"ADDED","object":{"kind":"Pod","apiVersion":"v1","metadata":{"name":"web"}}}`+"\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	s := startSession(t, Config{Upstream: startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)})})

	req, err := http.NewRequest("GET", "https://"+s.Addr()+"/api/v1/namespaces/payments/pods?watch=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, err := sessionClient(t, s).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200", resp.StatusCode)
	}
	if _, err := resp.Body.Read(make([]byte, 1)); err != nil {
		t.Fatalf("read the first watch event: %v", err)
	}

	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return while a watch was open")
	}
	select {
	case <-upstreamDone:
	case <-time.After(10 * time.Second):
		t.Error("the upstream watch is still open after Close")
	}
	bodyDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		close(bodyDone)
	}()
	select {
	case <-bodyDone:
	case <-time.After(10 * time.Second):
		t.Error("the agent watch stream is still open after Close")
	}
}

// Headers on an upstream 1xx response, such as 103 Early Hints, would reach
// the agent before the response stage.
// The test runs with the client-go transport from NewUpstream and with a
// plain http.Transport, because the session accepts any transport.
func TestInformationalResponseNotForwarded(t *testing.T) {
	hint := randomToken(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Hint", hint)
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("X-Hint")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"PodList","apiVersion":"v1","items":[]}`)
	})
	t.Run("client-go transport", func(t *testing.T) {
		checkNoInformational(t, startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)}))
	})
	t.Run("plain transport", func(t *testing.T) {
		srv := httptest.NewTLSServer(handler)
		t.Cleanup(srv.Close)
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		checkNoInformational(t, &Upstream{Transport: srv.Client().Transport, URL: u})
	})
}

func checkNoInformational(t *testing.T, up *Upstream) {
	t.Helper()
	s := startSession(t, Config{Upstream: up})

	var mu sync.Mutex
	var informational []string
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
		mu.Lock()
		defer mu.Unlock()
		informational = append(informational, fmt.Sprintf("%d %v", code, header))
		return nil
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), "GET", "https://"+s.Addr()+"/api/v1/pods", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, err := sessionClient(t, s).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200; body: %s", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(informational) != 0 {
		t.Errorf("the agent received informational responses: %q", informational)
	}
}

// Trailer values arrive after the response stage has run, so the proxy drops
// them.
func TestTrailersNotForwarded(t *testing.T) {
	value := randomToken(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Leak")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"PodList","apiVersion":"v1","items":[]}`)
		w.Header().Set("X-Leak", value)
		w.Header().Set(http.TrailerPrefix+"X-Unannounced", value)
	})
	s := startSession(t, Config{Upstream: startUpstream(t, handler, &clientcmdapi.AuthInfo{Token: randomToken(t)})})

	req, err := http.NewRequest("GET", "https://"+s.Addr()+"/api/v1/pods", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, err := sessionClient(t, s).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200; body: %s", resp.StatusCode, body)
	}
	if len(resp.Trailer) != 0 {
		t.Errorf("the agent received trailers: %v", resp.Trailer)
	}
	for k, v := range resp.Header {
		if strings.Contains(strings.Join(v, ","), value) {
			t.Errorf("header %s carries the trailer value", k)
		}
	}
}

// A Connection header that names Accept must not remove the JSON Accept
// header that the proxy sends upstream.
func TestAcceptSurvivesConnectionHeader(t *testing.T) {
	rec := &recorder{}
	s := startSession(t, Config{Upstream: bearerUpstream(t, rec)})
	if got := do(t, s, "GET", "/api/v1/pods", "Accept", "application/vnd.kubernetes.protobuf", "Connection", "Accept"); got.code != http.StatusOK {
		t.Fatalf("status code = %d, want 200; body: %s", got.code, got.body)
	}
	if got := rec.last(t).Header.Get("Accept"); !strings.Contains(got, "application/json") || strings.Contains(got, "protobuf") {
		t.Errorf("upstream Accept = %q", got)
	}
}

// A kubeconfig exec plugin runs without the request context. Close must not
// wait for a plugin that never ends.
func TestSessionCloseWithStalledExecPlugin(t *testing.T) {
	old := closeWait
	closeWait = 500 * time.Millisecond
	t.Cleanup(func() { closeWait = old })

	state := filepath.Join(t.TempDir(), "plugin-started")
	user := execUser("hang", randomToken(t))
	user.Exec.Env = append(user.Exec.Env, clientcmdapi.ExecEnvVar{Name: pluginStateEnv, Value: state})
	s := startSession(t, Config{Upstream: startUpstream(t, &recorder{}, user)})

	client := sessionClient(t, s)
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		req, err := http.NewRequest("GET", "https://"+s.Addr()+"/api/v1/pods", nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+s.Token())
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	// Release the plugin and wait for the request, so that no plugin process
	// outlives the test.
	t.Cleanup(func() {
		if err := os.WriteFile(state+".release", nil, 0o600); err != nil {
			t.Error(err)
		}
		// Only Close starts the wait for idle. The test body may have stopped
		// before its own Close call.
		_ = s.Close()
		select {
		case <-requestDone:
		case <-time.After(30 * time.Second):
			t.Error("the request did not end after the plugin was released")
		}
		select {
		case <-s.idle:
		case <-time.After(30 * time.Second):
			t.Error("the session handler did not end after the plugin was released")
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(state); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the exec plugin did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	start := time.Now()
	err := s.Close()
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("Close took %s with a stalled exec plugin", took)
	}
	if err == nil {
		t.Error("Close returned no error while a request was still running")
	}
}

// With no kubeconfig file, client-go's deferred loader would use the
// in-cluster service account. The proxy must fail instead of switching to an
// identity that the user did not name.
func TestNewUpstreamNoKubeconfigNoInClusterFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("KUBECONFIG", filepath.Join(dir, "missing"))
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")

	// On a machine without a service account token the in-cluster path also
	// fails, so the test checks that the error comes from the kubeconfig check.
	_, err := NewUpstream(UpstreamOptions{})
	if err == nil || !strings.Contains(err.Error(), "no kubeconfig with a context") {
		t.Fatalf("NewUpstream error = %v, want the missing kubeconfig error", err)
	}
	if _, err := NewUpstream(UpstreamOptions{Kubeconfig: filepath.Join(dir, "also-missing")}); err == nil {
		t.Fatal("NewUpstream returned no error for a missing kubeconfig path")
	}
}
