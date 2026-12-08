package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/klog/v2"

	"github.com/krypsis-io/wick"
	"github.com/krypsis-io/wick/internal/agentproxy"
)

const (
	// helperWickEnv makes the test binary run as wick.
	helperWickEnv = "WICK_TEST_RUN_AS_WICK"
	// helperAgentEnv makes the test binary run as an agent.
	helperAgentEnv = "WICK_TEST_RUN_AS_AGENT"
	// helperPluginEnv makes the test binary run as a kubeconfig exec plugin.
	helperPluginEnv        = "WICK_TEST_RUN_AS_PLUGIN"
	helperPluginReleaseEnv = "WICK_TEST_PLUGIN_RELEASE"

	testContext   = "test-context"
	testNamespace = "payments"
	podsPath      = "/api/v1/namespaces/" + testNamespace + "/pods"
)

// fakeAPI is an API server that answers access reviews and one pod list.
type fakeAPI struct {
	token string
	// allowed holds the access review answers by "verb group resource".
	allowed map[string]bool
	// reviewStatus, when set, is the status code of every access review.
	reviewStatus int
	// envValue is the value of an environment variable in the pod list.
	envValue string

	mu       sync.Mutex
	requests []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","code":401}`)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
		if f.reviewStatus != 0 {
			w.WriteHeader(f.reviewStatus)
			return
		}
		var review struct {
			Spec struct {
				ResourceAttributes resourceAttributes `json:"resourceAttributes"`
			} `json:"spec"`
		}
		_ = json.NewDecoder(r.Body).Decode(&review)
		a := review.Spec.ResourceAttributes
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind": "SelfSubjectAccessReview", "apiVersion": "authorization.k8s.io/v1",
			"status": map[string]any{"allowed": f.allowed[a.Verb+" "+a.Group+" "+a.Resource]},
		})
	case r.Method == http.MethodGet && r.URL.Path == podsPath:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind": "PodList", "apiVersion": "v1", "metadata": map[string]any{},
			"items": []any{map[string]any{
				"metadata": map[string]any{"name": "ledger-api", "namespace": testNamespace},
				"spec": map[string]any{"containers": []any{map[string]any{
					"name": "app", "image": "busybox",
					"env": []any{map[string]any{"name": "AWS_ACCESS_KEY_ID", "value": f.envValue}},
				}}},
			}},
		})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","code":404}`)
	}
}

func (f *fakeAPI) received() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

// testCluster points HOME, the state directory and the working directory at
// empty temporary directories, starts a fake API server, and writes a
// kubeconfig for it. The kubeconfig is the only one that the test can load.
func testCluster(t *testing.T) (kubeconfig string, api *fakeAPI) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv(keyEnv, "")
	t.Chdir(t.TempDir())
	keyring.MockInit()

	api = &fakeAPI{token: randomString(t), allowed: map[string]bool{}, envValue: randomAWSKeyID(t)}
	srv := httptest.NewTLSServer(api)
	t.Cleanup(srv.Close)

	cfg := clientcmdapi.NewConfig()
	cfg.Clusters["test-cluster"] = &clientcmdapi.Cluster{
		Server:                   srv.URL,
		CertificateAuthorityData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
	}
	cfg.AuthInfos["test-user"] = &clientcmdapi.AuthInfo{Token: api.token}
	cfg.Contexts[testContext] = &clientcmdapi.Context{Cluster: "test-cluster", AuthInfo: "test-user", Namespace: testNamespace}
	cfg.Contexts["other"] = &clientcmdapi.Context{Cluster: "test-cluster", AuthInfo: "test-user"}
	cfg.CurrentContext = testContext
	kubeconfig = filepath.Join(t.TempDir(), "kubeconfig")
	if err := clientcmd.WriteToFile(*cfg, kubeconfig); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kubeconfig)
	return kubeconfig, api
}

func randomString(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func startTestSession(t *testing.T, f proxyFlags) *agentSession {
	t.Helper()
	a, err := startAgentSession(context.Background(), f, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	return a
}

// agentRequest sends one request through the derived kubeconfig, as an agent
// would, and returns the status code and the body.
func agentRequest(kubeconfig, contextName, path string) (int, string, error) {
	cfg, err := clientcmd.LoadFromFile(kubeconfig)
	if err != nil {
		return 0, "", err
	}
	restConfig, err := clientcmd.NewNonInteractiveClientConfig(*cfg, contextName, &clientcmd.ConfigOverrides{CurrentContext: contextName}, nil).ClientConfig()
	if err != nil {
		return 0, "", err
	}
	transport, err := rest.TransportFor(restConfig)
	if err != nil {
		return 0, "", err
	}
	resp, err := (&http.Client{Transport: transport, Timeout: 30 * time.Second}).Get(restConfig.Host + path)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

// agentHelper is the test binary as an agent. It returns the exit code.
func agentHelper(mode string) int {
	kubeconfig := os.Getenv("KUBECONFIG")
	if info, err := os.Stat(os.Getenv("KUBECACHEDIR")); err != nil || !info.IsDir() {
		fmt.Println("agent: KUBECACHEDIR is not a directory")
		return 10
	}
	if filepath.Dir(os.Getenv("KUBECACHEDIR")) != filepath.Dir(kubeconfig) {
		fmt.Println("agent: KUBECACHEDIR is not in the session directory")
		return 10
	}
	switch mode {
	case "request":
		if _, _, err := agentRequest(kubeconfig, "other", podsPath); err == nil {
			fmt.Println("agent: the other context works")
			return 11
		}
		code, body, err := agentRequest(kubeconfig, "", podsPath)
		if err != nil {
			fmt.Println("agent:", err)
			return 12
		}
		fmt.Printf("agent: %d %s\n", code, body)
		return 4
	case "print":
		fmt.Println("agent: kubeconfig", kubeconfig)
		return 5
	}
	return 13
}

func TestPlatformError(t *testing.T) {
	err := platformError("windows")
	if err == nil || !strings.HasPrefix(err.Error(), "wick: ") || !strings.Contains(err.Error(), "Windows") {
		t.Errorf("platformError(windows) = %v", err)
	}
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		if err := platformError(goos); err != nil {
			t.Errorf("platformError(%s) = %v", goos, err)
		}
	}
}

func TestCommandsRefuseWindows(t *testing.T) {
	kubeconfig, api := testCluster(t)
	orig := goos
	goos = "windows"
	t.Cleanup(func() { goos = orig })

	f := proxyFlags{kubeconfig: kubeconfig}
	var out, errOut bytes.Buffer
	for name, err := range map[string]error{
		"run":             runAgentCommand(f, []string{"sh", "-c", "exit 0"}, nil, &out, &errOut),
		"proxy":           runProxyCommand(f, false, &out, &errOut),
		"proxy --explain": runProxyCommand(f, true, &out, &errOut),
	} {
		if err == nil || !strings.Contains(err.Error(), "Windows") || exitCode(err) != 2 {
			t.Errorf("%s: error %v, exit code %d", name, err, exitCode(err))
		}
	}
	if out.Len() > 0 || errOut.Len() > 0 {
		t.Errorf("the commands printed %q and %q", out.String(), errOut.String())
	}
	if got := api.received(); len(got) > 0 {
		t.Errorf("the API server received %q", got)
	}
}

func TestDerivedKubeconfig(t *testing.T) {
	kubeconfig, api := testCluster(t)
	a := startTestSession(t, proxyFlags{kubeconfig: kubeconfig, context: testContext})

	info, err := os.Stat(a.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 && goos != "windows" {
		t.Errorf("derived kubeconfig mode = %o, want 600", mode)
	}
	cfg, err := clientcmd.LoadFromFile(a.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Contexts) != 1 || cfg.CurrentContext != testContext || cfg.Contexts[testContext] == nil || cfg.Contexts[testContext].Namespace != testNamespace {
		t.Errorf("derived contexts = %v, current %q", cfg.Contexts, cfg.CurrentContext)
	}
	for _, cluster := range cfg.Clusters {
		if !strings.HasPrefix(cluster.Server, "https://127.0.0.1:") {
			t.Errorf("derived server = %q", cluster.Server)
		}
	}
	data, err := os.ReadFile(a.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), api.token) {
		t.Error("the derived kubeconfig holds the upstream token")
	}

	if _, _, err := agentRequest(a.kubeconfig, "other", podsPath); err == nil || !strings.Contains(err.Error(), "other") {
		t.Errorf("--context other: err %v, want an error that names the context", err)
	}
	code, body, err := agentRequest(a.kubeconfig, testContext, podsPath)
	if err != nil || code != http.StatusOK || !strings.Contains(body, "ledger-api") {
		t.Fatalf("request through the derived kubeconfig: %d %s %v", code, body, err)
	}
	if strings.Contains(body, api.envValue) {
		t.Errorf("the response holds the generated value: %s", body)
	}
}

func TestCurrentContextIsPrinted(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	var stderr bytes.Buffer
	a, err := startAgentSession(context.Background(), proxyFlags{kubeconfig: kubeconfig}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	if want := `wick: using the current context "test-context", cluster "test-cluster"`; !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want %q", stderr.String(), want)
	}
}

func TestUnknownContextFails(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	_, err := startAgentSession(context.Background(), proxyFlags{kubeconfig: kubeconfig, context: "missing"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("err = %v, want an error that names the context", err)
	}
}

func TestIdentityWarning(t *testing.T) {
	tests := []struct {
		name    string
		allowed map[string]bool
		status  int
		want    string
	}{
		{"cluster-admin", map[string]bool{"* * *": true, "list  secrets": true}, 0, "has cluster-admin access"},
		{"list secrets", map[string]bool{"list  secrets": true}, 0, "can read Secrets in all namespaces"},
		{"get secrets", map[string]bool{"get  secrets": true}, 0, "can read Secrets in all namespaces"},
		{"limited", map[string]bool{}, 0, ""},
		{"review fails", nil, http.StatusInternalServerError, "cannot check the access of the identity: the API server returned status 500"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kubeconfig, api := testCluster(t)
			api.allowed, api.reviewStatus = tt.allowed, tt.status
			var stderr bytes.Buffer
			a, err := startAgentSession(context.Background(), proxyFlags{kubeconfig: kubeconfig, context: testContext}, &stderr)
			if err != nil {
				t.Fatal(err)
			}
			_ = a.close()
			warnings := strings.Count(stderr.String(), "wick: warning:")
			switch {
			case tt.want == "" && warnings != 0:
				t.Errorf("stderr = %q, want no warning", stderr.String())
			case tt.want != "" && (warnings != 1 || !strings.Contains(stderr.String(), tt.want)):
				t.Errorf("stderr = %q, want one warning with %q", stderr.String(), tt.want)
			}
		})
	}
}

func TestSummary(t *testing.T) {
	var a agentSession
	var buf bytes.Buffer
	a.summary(&buf)
	if want := "wick: 0 requests, 0 denied, 0 redactions\nwick: the agent sent no requests through the proxy. It may have used the real kubeconfig.\n"; buf.String() != want {
		t.Errorf("summary = %q, want %q", buf.String(), want)
	}

	a.record(agentproxy.Event{Decision: agentproxy.DecisionAllow, Redacted: 3})
	a.record(agentproxy.Event{Decision: agentproxy.DecisionDeny})
	buf.Reset()
	a.summary(&buf)
	if want := "wick: 2 requests, 1 denied, 3 redactions\n"; buf.String() != want {
		t.Errorf("summary = %q, want %q", buf.String(), want)
	}
}

func TestAuditFile(t *testing.T) {
	kubeconfig, api := testCluster(t)
	policyPath, err := agentproxy.DefaultPolicyPath()
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, policyPath, "namespaces:\n  deny: [kube-system]\n")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	a := startTestSession(t, proxyFlags{kubeconfig: kubeconfig, context: testContext, audit: auditPath})
	if code, _, err := agentRequest(a.kubeconfig, testContext, podsPath); err != nil || code != http.StatusOK {
		t.Fatalf("pod list: %d %v", code, err)
	}
	if code, _, err := agentRequest(a.kubeconfig, testContext, "/api/v1/namespaces/kube-system/secrets"); err != nil || code != http.StatusForbidden {
		t.Fatalf("denied request: %d %v", code, err)
	}
	if err := a.close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), api.envValue) || strings.Contains(string(data), api.token) {
		t.Fatalf("the audit file holds a value:\n%s", data)
	}
	var lines []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var line map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			t.Fatalf("audit line is not JSON: %s", scanner.Text())
		}
		lines = append(lines, line)
	}
	if len(lines) != 4 {
		t.Fatalf("audit file has %d lines, want 4:\n%s", len(lines), data)
	}
	policy, err := agentproxy.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if first := lines[0]; first["event"] != "session" || first["policy_sha256"] != policy.Hash() || first["policy_file"] != policyPath || policy.Hash() == "" {
		t.Errorf("first line = %v, want the policy file and hash %s", first, policy.Hash())
	}
	if l := lines[1]; l["event"] != "request" || l["decision"] != "allow" || l["resource"] != "pods" || l["namespace"] != testNamespace || l["status"] != 200.0 || l["redacted"].(float64) < 1 {
		t.Errorf("allowed request line = %v", l)
	}
	if l := lines[2]; l["decision"] != "deny" || l["status"] != 403.0 || l["resource"] != "secrets" {
		t.Errorf("denied request line = %v", l)
	}
	if l := lines[3]; l["event"] != "end" || l["requests"] != 2.0 || l["denied"] != 1.0 {
		t.Errorf("end line = %v", l)
	}
}

func TestSessionEnvAndCleanup(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	a := startTestSession(t, proxyFlags{kubeconfig: kubeconfig, context: testContext})
	env := a.env([]string{"PATH=/bin", "KUBECONFIG=/real/config", keyEnv + "=" + mustKey(t), "KUBECACHEDIR=/real/cache", "KUBECONFIGX=keep", keyEnv + "X=keep"})
	want := []string{"PATH=/bin", "KUBECONFIGX=keep", keyEnv + "X=keep", "KUBECONFIG=" + a.kubeconfig, "KUBECACHEDIR=" + a.cacheDir}
	if strings.Join(env, "\n") != strings.Join(want, "\n") {
		t.Errorf("env = %q, want %q", env, want)
	}
	mixed := []string{"Wick_Key=" + mustKey(t), "KubeConfig=/real/config"}
	want = []string{"KUBECONFIG=" + a.kubeconfig, "KUBECACHEDIR=" + a.cacheDir}
	if runtime.GOOS != "windows" {
		want = append(slices.Clone(mixed), want...)
	}
	if env := a.env(mixed); !slices.Equal(env, want) {
		t.Errorf("env with mixed-case names = %q, want %q", env, want)
	}
	if err := a.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.dir); !os.IsNotExist(err) {
		t.Errorf("the session directory still exists: %v", err)
	}
}

func TestSaveTokens(t *testing.T) {
	kubeconfig, api := testCluster(t)
	tokenFile := filepath.Join(t.TempDir(), "agent", "tokens.enc")
	f := proxyFlags{kubeconfig: kubeconfig, context: testContext, tokenize: true, saveTokens: tokenFile}

	t.Setenv(keyEnv, mustKey(t))
	var stderr bytes.Buffer
	a, err := startAgentSession(context.Background(), f, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	if !strings.Contains(stderr.String(), "stored a new key in the system keychain") {
		t.Errorf("stderr = %q", stderr.String())
	}

	locked := make(chan struct{})
	go func() {
		unlock, err := lockTokenFile(tokenFile, false)
		if err == nil {
			unlock()
		}
		close(locked)
	}()
	select {
	case <-locked:
		t.Fatal("the token file was not locked during the session")
	case <-time.After(200 * time.Millisecond):
	}

	_, body, err := agentRequest(a.kubeconfig, testContext, podsPath)
	if err != nil || strings.Contains(body, api.envValue) || !strings.Contains(body, "[AWS") {
		t.Fatalf("response %s, err %v, want a token for the value", body, err)
	}
	if err := a.close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-locked:
	case <-time.After(5 * time.Second):
		t.Fatal("the token file lock was not released when the session ended")
	}

	// The key is in the keychain, not WICK_KEY, which the agent can read.
	keyStr, err := storedKey(t, tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if keyStr == os.Getenv(keyEnv) {
		t.Error("the session used WICK_KEY")
	}
	key, err := wick.DecodeKey(keyStr)
	if err != nil {
		t.Fatal(err)
	}
	tm, err := wick.LoadTokenMap(key, tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range tm.Entries() {
		found = found || e.Original == api.envValue
	}
	if !found {
		t.Errorf("the saved token map has no entry for the value: %d entries", len(tm.Entries()))
	}
}

// A signal that arrives at the end of the start must stop the start, also
// when the watcher takes it after the start function has returned.
func TestSignalAtEndOfStartInterrupts(t *testing.T) {
	orig := startSession
	t.Cleanup(func() { startSession = orig })
	for i := range 200 {
		sigs := make(chan os.Signal, 1)
		cleaned := false
		startSession = func(context.Context, proxyFlags, io.Writer) (*agentSession, error) {
			sigs <- os.Interrupt
			return &agentSession{unlock: func() { cleaned = true }}, nil
		}
		a, err := startWithSignals(proxyFlags{}, sigs, io.Discard)
		if !errors.Is(err, errInterrupted) || a != nil || !cleaned {
			t.Fatalf("attempt %d: session %v, err %v, cleaned %t; want errInterrupted and a cleaned session", i, a, err, cleaned)
		}
	}
}

// With a token file that exists and no key in the keychain, the start fails
// with an error and does not panic.
func TestSaveTokensWithoutKeychainKey(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	tokenFile := filepath.Join(t.TempDir(), "tokens.enc")
	writeTestFile(t, tokenFile, "not a token map")
	_, err := startAgentSession(context.Background(), proxyFlags{kubeconfig: kubeconfig, context: testContext, tokenize: true, saveTokens: tokenFile}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "the system keychain has no key") {
		t.Errorf("err = %v", err)
	}
	unlock, err := lockTokenFile(tokenFile, false)
	if err != nil {
		t.Fatalf("the token file is still locked: %v", err)
	}
	unlock()
}

// The hash style gives an unkeyed placeholder, which would let the agent
// confirm a guess of a value. The proxy uses the standard placeholder.
func TestSessionIgnoresHashStyle(t *testing.T) {
	kubeconfig, api := testCluster(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(home, ".config", "wick", "config.yaml"), "style: hash\n")
	var stderr bytes.Buffer
	a, err := startAgentSession(context.Background(), proxyFlags{kubeconfig: kubeconfig, context: testContext}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	if !strings.Contains(stderr.String(), `wick: proxy mode ignores style "hash" and uses [REDACTED]`) {
		t.Errorf("stderr = %q", stderr.String())
	}
	_, body, err := agentRequest(a.kubeconfig, testContext, podsPath)
	if err != nil || strings.Contains(body, api.envValue) || !strings.Contains(body, `"value":"[REDACTED]"`) {
		t.Errorf("response %s, err %v, want the standard placeholder", body, err)
	}
}

// startWithin runs startAgentSession and fails the test when it does not
// return within limit.
func startWithin(ctx context.Context, t *testing.T, f proxyFlags, stderr io.Writer, limit time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		a, err := startAgentSession(ctx, f, stderr)
		if err == nil {
			_ = a.close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("the start did not return within %s", limit)
		return nil
	}
}

// Another session holds the token file. The end of the start context must
// end the wait for the lock.
func TestSaveTokensLockWaitStops(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	tokenFile := filepath.Join(t.TempDir(), "tokens.enc")
	unlock, err := lockTokenFile(tokenFile, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unlock)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var stderr syncBuffer
	err = startWithin(ctx, t, proxyFlags{kubeconfig: kubeconfig, context: testContext, tokenize: true, saveTokens: tokenFile}, &stderr, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "stopped waiting for "+tokenFile+".lock") {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(stderr.String(), "wick: waiting for "+tokenFile+".lock") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

// hangingPluginKubeconfig changes the user of the test kubeconfig to an exec
// plugin that waits for a long time, as a plugin that waits for a login does.
func hangingPluginKubeconfig(t *testing.T, kubeconfig string) {
	t.Helper()
	cfg, err := clientcmd.LoadFromFile(kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	release := filepath.Join(t.TempDir(), "release")
	// Cleanups run in reverse order, so this runs before the temporary
	// directories are removed. It ends the plugin and waits until its files
	// are free.
	t.Cleanup(func() {
		if err := os.WriteFile(release, nil, 0o600); err != nil {
			t.Error(err)
		}
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(release + ".done"); err == nil {
				// The plugin writes the marker just before it exits.
				time.Sleep(500 * time.Millisecond)
				return
			}
		}
		t.Error("the hanging plugin did not exit after its release")
	})
	cfg.AuthInfos["test-user"] = &clientcmdapi.AuthInfo{Exec: &clientcmdapi.ExecConfig{
		APIVersion: "client.authentication.k8s.io/v1",
		Command:    self,
		Env: []clientcmdapi.ExecEnvVar{
			{Name: helperPluginEnv, Value: "hang"},
			{Name: helperPluginReleaseEnv, Value: release},
		},
		InteractiveMode: clientcmdapi.NeverExecInteractiveMode,
	}}
	if err := clientcmd.WriteToFile(*cfg, kubeconfig); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityCheckStopsWithHangingPlugin(t *testing.T) {
	t.Run("interrupted", func(t *testing.T) {
		kubeconfig, _ := testCluster(t)
		hangingPluginKubeconfig(t, kubeconfig)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		err := startWithin(ctx, t, proxyFlags{kubeconfig: kubeconfig, context: testContext}, io.Discard, 3*time.Second)
		if !errors.Is(err, errInterrupted) || exitCode(err) != 2 {
			t.Errorf("err = %v, want errInterrupted", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		kubeconfig, _ := testCluster(t)
		hangingPluginKubeconfig(t, kubeconfig)
		orig := identityTimeout
		identityTimeout = 300 * time.Millisecond
		t.Cleanup(func() { identityTimeout = orig })
		err := startWithin(context.Background(), t, proxyFlags{kubeconfig: kubeconfig, context: testContext}, io.Discard, 3*time.Second)
		if err == nil || !strings.Contains(err.Error(), "wick: the identity check did not finish") || exitCode(err) != 2 {
			t.Errorf("err = %v", err)
		}
	})
}

// syncBuffer is a bytes.Buffer that a goroutine can write while the test
// reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSaveTokensNeedsTokenize(t *testing.T) {
	err := (&proxyFlags{saveTokens: "tokens.enc"}).validate()
	if err == nil || !strings.Contains(err.Error(), "--save-tokens needs --tokenize") {
		t.Errorf("err = %v", err)
	}
}

// After a 401, client-go logs the credential refresh error, which can quote
// the output of an exec plugin. The session must not print it.
func TestClientGoLogsAreSilenced(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = orig
		klog.ClearLogger()
	})
	value := randomString(t)
	klog.ClearLogger()
	klog.Errorf("control %s", value)
	klog.Flush()
	silenceClientGoLogs()
	klog.Errorf("refreshing credentials: %s", value)
	klog.Flush()
	os.Stderr = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if n := strings.Count(string(out), value); n != 1 {
		t.Errorf("klog wrote the value %d times, want only the control line:\n%s", n, out)
	}
}
