package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/go-logr/logr"
	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/klog/v2"

	"github.com/krypsis-io/wick"
	"github.com/krypsis-io/wick/internal/agentproxy"
	"github.com/krypsis-io/wick/internal/config"
	"github.com/krypsis-io/wick/redact"
)

// goos is runtime.GOOS. A test sets it to check the Windows refusal.
var goos = runtime.GOOS

// platformError returns the error of wick run and wick proxy on a platform
// that they do not support.
func platformError(goos string) error {
	if goos == "windows" {
		return errors.New("wick: wick run and wick proxy do not support Windows. Plain wick works on Windows")
	}
	return nil
}

var errProxyStopped = errors.New("wick: the proxy stopped")

// exitError ends wick with code. The command has already printed what the
// user needs, so Execute prints nothing.
type exitError struct{ code int }

func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// wickError adds the wick: prefix to an error of wick run or wick proxy.
func wickError(err error) error {
	if err == nil || strings.HasPrefix(err.Error(), "wick: ") {
		return err
	}
	return fmt.Errorf("wick: %w", err)
}

// proxyFlags are the flags of wick run and wick proxy.
type proxyFlags struct {
	kubeconfig string
	context    string
	cluster    string
	user       string
	audit      string
	tokenize   bool
	saveTokens string
}

func (f *proxyFlags) register(c *cobra.Command) {
	fs := c.Flags()
	fs.StringVar(&f.kubeconfig, "kubeconfig", "", "path to the kubeconfig file (default: $KUBECONFIG, then ~/.kube/config)")
	fs.StringVar(&f.context, "context", "", "kubeconfig context to use (default: the current context)")
	fs.StringVar(&f.cluster, "cluster", "", "kubeconfig cluster to use instead of the cluster of the context")
	fs.StringVar(&f.user, "user", "", "kubeconfig user to use instead of the user of the context")
	fs.StringVar(&f.audit, "audit", "", "append one JSON line for each request to this file, with no values")
	fs.BoolVar(&f.tokenize, "tokenize", false, "replace each value with a stable token instead of [REDACTED]")
	fs.StringVar(&f.saveTokens, "save-tokens", "", "with --tokenize, save the token map to this encrypted file when the session ends")
	c.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return wickError(err) })
}

func (f *proxyFlags) validate() error {
	if f.saveTokens != "" && !f.tokenize {
		return errors.New("wick: --save-tokens needs --tokenize")
	}
	return nil
}

// silenceClientGoLogs drops every log line of client-go. After a 401 from
// the API server, client-go logs the error of the credential refresh, and
// that error can quote the output of a kubeconfig exec plugin. The proxy
// reports upstream failures to the agent with fixed or redacted text, so the
// log lines add no information that is safe to print.
func silenceClientGoLogs() {
	klog.SetLogger(logr.Discard())
}

// agentSession is one proxy session with its derived kubeconfig, its token
// map and its audit file.
type agentSession struct {
	session  *agentproxy.Session
	upstream *agentproxy.Upstream
	// dir holds the derived kubeconfig and the kubectl cache directory.
	dir        string
	kubeconfig string
	cacheDir   string

	tokens *agentproxy.Tokens
	unlock func()
	audit  *auditLog

	requests atomic.Int64
	denied   atomic.Int64
	redacted atomic.Int64
}

// startSession is startAgentSession. A test replaces it.
var startSession = startAgentSession

// startWithSignals runs startAgentSession. A signal from sigs during the
// start stops the identity check and fails the start.
func startWithSignals(f proxyFlags, sigs <-chan os.Signal, stderr io.Writer) (*agentSession, error) {
	ctx, cancel := context.WithCancel(context.Background())
	// interrupted reports whether the watcher took a signal from sigs.
	interrupted := make(chan bool, 1)
	go func() {
		select {
		case <-sigs:
			cancel()
			interrupted <- true
		case <-ctx.Done():
			interrupted <- false
		}
	}()
	a, err := startSession(ctx, f, stderr)
	cancel()
	stopped := <-interrupted
	if !stopped {
		// The watcher can take ctx.Done when a signal is also waiting.
		select {
		case <-sigs:
			stopped = true
		default:
		}
	}
	if stopped {
		if err == nil {
			a.cleanup()
		}
		return nil, errInterrupted
	}
	return a, wickError(err)
}

var errInterrupted = errors.New("wick: interrupted")

// startAgentSession loads the policy, the configuration and the kubeconfig,
// checks the identity, starts the proxy and writes the derived kubeconfig.
// Notices go to stderr. ctx ends the identity check.
func startAgentSession(ctx context.Context, f proxyFlags, stderr io.Writer) (_ *agentSession, err error) {
	silenceClientGoLogs()

	policy, err := agentproxy.LoadPolicy()
	if err != nil {
		return nil, err
	}
	cfg, err := config.LoadProxy(config.ProxyOptions{RedactIPs: policy.RedactIPs}, stderr)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	detector, err := newDetector(cfg)
	if err != nil {
		return nil, err
	}

	a := &agentSession{unlock: func() {}}
	defer func() {
		if err != nil {
			a.cleanup()
		}
	}()

	var replacer redact.Replacer
	if f.tokenize {
		tokens, unlock, err := sessionTokens(ctx, f.saveTokens, stderr)
		if err != nil {
			return nil, err
		}
		a.tokens, a.unlock = tokens, unlock
		replacer = tokens
	} else {
		replacer = applyPerPatternReplacements(redact.Redacted, cfg.CustomPatterns)
	}

	a.upstream, err = agentproxy.NewUpstream(agentproxy.UpstreamOptions{
		Kubeconfig: f.kubeconfig,
		Context:    f.context,
		Cluster:    f.cluster,
		User:       f.user,
	})
	if err != nil {
		return nil, err
	}
	if f.context == "" {
		_, _ = fmt.Fprintf(stderr, "wick: using the current context %q, cluster %q\n", a.upstream.Context, a.upstream.Cluster)
	}
	if err := checkIdentity(ctx, a.upstream, stderr); err != nil {
		return nil, err
	}

	if f.audit != "" {
		if a.audit, err = openAudit(f.audit, policy, a.upstream); err != nil {
			return nil, err
		}
	}

	responder, err := agentproxy.NewResponder(agentproxy.ResponseOptions{Detector: detector, Replacer: replacer})
	if err != nil {
		return nil, err
	}
	a.session, err = agentproxy.New(agentproxy.Config{
		Upstream: a.upstream,
		Policy:   policy.Decide,
		Response: responder.Handle,
		Redact:   responder.Redact,
		Record:   a.record,
	})
	if err != nil {
		return nil, err
	}

	if a.dir, err = os.MkdirTemp("", "wick-session-"); err != nil {
		return nil, err
	}
	a.kubeconfig = filepath.Join(a.dir, "kubeconfig")
	a.cacheDir = filepath.Join(a.dir, "cache")
	if err := os.Mkdir(a.cacheDir, 0o700); err != nil {
		return nil, err
	}
	derived := derivedKubeconfig(a.upstream.Context, a.upstream.Namespace, a.session.Addr(), a.session.CAPEM(), a.session.Token())
	data, err := clientcmd.Write(*derived)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(a.kubeconfig, data, 0o600); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *agentSession) record(ev agentproxy.Event) {
	a.requests.Add(1)
	if ev.Decision == agentproxy.DecisionDeny {
		a.denied.Add(1)
	}
	a.redacted.Add(ev.Redacted)
	a.audit.request(ev)
}

// env returns base without KUBECONFIG and KUBECACHEDIR, plus these two
// variables for the session. It also removes WICK_KEY, the key of saved
// token maps, which the agent must not read.
func (a *agentSession) env(base []string) []string {
	env := slices.DeleteFunc(slices.Clone(base), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return envNameIs(name, "KUBECONFIG") || envNameIs(name, "KUBECACHEDIR") || envNameIs(name, keyEnv)
	})
	return append(env, "KUBECONFIG="+a.kubeconfig, "KUBECACHEDIR="+a.cacheDir)
}

// envNameIs reports whether the variable name is want. Windows reads
// environment names without regard to case, so Wick_Key is WICK_KEY there.
func envNameIs(name, want string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(name, want)
	}
	return name == want
}

// close stops the proxy, saves the token map, ends the audit file and
// removes the session directory. Every step runs, also after an error.
func (a *agentSession) close() error {
	var errs []error
	if a.session != nil {
		if err := a.session.Close(); err != nil {
			errs = append(errs, err)
		}
		a.session = nil
	}
	if a.tokens != nil {
		if err := a.tokens.Save(); err != nil {
			errs = append(errs, fmt.Errorf("cannot save the token map: %w", err))
		}
	}
	a.audit.end(a.requests.Load(), a.denied.Load(), a.redacted.Load())
	if err := a.audit.close(); err != nil {
		errs = append(errs, fmt.Errorf("cannot write the audit file: %w", err))
	}
	a.cleanup()
	return wickError(errors.Join(errs...))
}

// cleanup removes the session directory and releases the token file lock.
func (a *agentSession) cleanup() {
	if a.session != nil {
		_ = a.session.Close()
	}
	if a.dir != "" {
		_ = os.RemoveAll(a.dir)
	}
	_ = a.audit.close()
	a.unlock()
	a.unlock = func() {}
}

// summary prints the request counts. With no requests, it also prints that
// the agent may have used the real kubeconfig.
func (a *agentSession) summary(w io.Writer) {
	requests := a.requests.Load()
	_, _ = fmt.Fprintf(w, "wick: %s, %d denied, %s\n", plural(requests, "request"), a.denied.Load(), plural(a.redacted.Load(), "redaction"))
	if requests == 0 {
		_, _ = fmt.Fprintln(w, "wick: the agent sent no requests through the proxy. It may have used the real kubeconfig.")
	}
}

func plural(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// derivedKubeconfig returns the kubeconfig that the agent gets. It has one
// context, with the name and the namespace of the source context, so that
// --context with another name fails instead of reaching another cluster.
func derivedKubeconfig(contextName, namespace, addr string, caPEM []byte, token string) *clientcmdapi.Config {
	const name = "wick-proxy"
	if contextName == "" {
		contextName = name
	}
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[name] = &clientcmdapi.Cluster{Server: "https://" + addr, CertificateAuthorityData: caPEM}
	cfg.AuthInfos[name] = &clientcmdapi.AuthInfo{Token: token}
	cfg.Contexts[contextName] = &clientcmdapi.Context{Cluster: name, AuthInfo: name, Namespace: namespace}
	cfg.CurrentContext = contextName
	return cfg
}

// sessionTokens returns the token map of a --tokenize session. With a save
// file, it locks the file as plain wick --tokenize does and gets the key from
// the system keychain only. The agent can read the environment and the
// command line of wick, so --key and WICK_KEY do not apply.
func sessionTokens(ctx context.Context, saveFile string, stderr io.Writer) (*agentproxy.Tokens, func(), error) {
	if saveFile == "" {
		t, err := agentproxy.NewTokens(agentproxy.TokenOptions{})
		return t, func() {}, err
	}
	unlock, err := lockTokenFileContext(ctx, saveFile, stderr)
	if err != nil {
		return nil, nil, err
	}
	t, err := agentproxy.NewTokens(agentproxy.TokenOptions{
		SaveFile: saveFile,
		Key:      func() ([]byte, error) { return keychainTokenKey(saveFile, stderr) },
	})
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return t, unlock, nil
}

// keychainTokenKey returns the key of the token file at path from the system
// keychain. For a new file, it stores a new key there.
func keychainTokenKey(path string, stderr io.Writer) ([]byte, error) {
	account, err := keychainAccount(path)
	if err != nil {
		return nil, err
	}
	k, err := keyring.Get(keyringService, account)
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		exists, err := fileExists(path)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, fmt.Errorf("%s exists, but the system keychain has no key for it", path)
		}
		if k, err = wick.GenerateKey(); err != nil {
			return nil, err
		}
		if err := keyring.Set(keyringService, account, k); err != nil {
			return nil, fmt.Errorf("--save-tokens needs the system keychain: %w", err)
		}
		_, _ = fmt.Fprintln(stderr, "wick: stored a new key in the system keychain")
	case err != nil:
		return nil, fmt.Errorf("--save-tokens needs the system keychain: %w", err)
	}
	return wick.DecodeKey(k)
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
