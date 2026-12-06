//go:build e2e

// Package e2e runs real kubectl output from a kind cluster through the wick
// binary. The tests create the cluster and delete it. They never use the
// default kubeconfig.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	namespace  = "wick-e2e-payments"
	deployment = "ledger-api"
	secretName = "ledger-creds"
	image      = "busybox:1.36.1"

	startLine = "ledger-api starting"
	fatalLine = "FATAL ledger-api cannot reach the database, exiting with code 1"

	lower    = "abcdefghijklmnopqrstuvwxyz"
	upper    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits   = "0123456789"
	alnum    = lower + upper + digits
	base32   = upper + "234567"
	pollStep = 2 * time.Second
)

// The kubelet reports CrashLoopBackOff only when it syncs the pod during a
// back-off period. With the default interval of 1 minute, the pod status
// shows a terminated container for most of the first restarts.
const kindClusterConfig = `kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
kubeadmConfigPatches:
  - |
    kind: KubeletConfiguration
    syncFrequency: 5s
`

// env holds what TestMain sets up for every test.
var env struct {
	wick       string
	kubeconfig string
	context    string
	// home is an empty directory. wick runs with it as HOME and as the
	// working directory, so no config file on the machine changes the result.
	home string
}

// fixtures holds the generated values and the names of the cluster objects.
var fixtures struct {
	pod        string
	podSecrets []secret
	// The Secret values. kubectl prints them in base64 under data, and as
	// JSON text in the last-applied-configuration annotation.
	dsn, dsnPassword, notes string
}

// secret is one string that must be in the kubectl output and must not be in
// the wick output.
type secret struct {
	class string
	value string
}

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	for _, tool := range []string{"kind", "kubectl", "docker", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			fmt.Fprintf(os.Stderr, "e2e: %s is not on PATH: %v\n", tool, err)
			return 1
		}
	}
	keep := os.Getenv("E2E_KEEP_CLUSTER") == "1"
	tmp, err := os.MkdirTemp("", "wick-e2e-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		return 1
	}
	removeTmp := func() {
		if !keep {
			os.RemoveAll(tmp)
		}
	}
	defer removeTmp()

	env.home = filepath.Join(tmp, "home")
	if err := os.Mkdir(env.home, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		return 1
	}
	env.wick = filepath.Join(tmp, "wick")
	build := exec.Command("go", "build", "-o", env.wick, "./cmd/wick")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: build wick: %v\n%s", err, out)
		return 1
	}

	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		return 1
	}
	cluster := "wick-e2e-" + hex.EncodeToString(suffix)
	env.kubeconfig = filepath.Join(tmp, "kubeconfig")
	env.context = "kind-" + cluster

	// The signal handler and the watchdog stop an in-flight create and wait
	// for it to exit before they delete the cluster.
	createCtx, cancelCreate := context.WithCancel(context.Background())
	defer cancelCreate()
	createDone := make(chan struct{})
	endCreate := sync.OnceFunc(func() { close(createDone) })
	defer endCreate()
	stopCreate := func() {
		cancelCreate()
		<-createDone
	}

	var cleanup sync.Once
	deleteCluster := func() {
		cleanup.Do(func() {
			if keep {
				fmt.Fprintf(os.Stderr, "e2e: kept cluster %s\ne2e: kubectl --kubeconfig %s --context %s\ne2e: delete it with: kind delete cluster --name %s --kubeconfig %s\n",
					cluster, env.kubeconfig, env.context, cluster, env.kubeconfig)
				return
			}
			if out, err := kind("delete", "cluster", "--name", cluster, "--kubeconfig", env.kubeconfig); err != nil {
				fmt.Fprintf(os.Stderr, "e2e: delete cluster %s: %v\n%s", cluster, err, out)
			}
		})
	}
	defer deleteCluster()

	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-interrupted
		stopCreate()
		deleteCluster()
		removeTmp()
		os.Exit(1)
	}()

	// A go test timeout panics without running deferred calls, so delete the
	// cluster shortly before the timeout ends.
	if d := testTimeout(); d > 0 {
		margin := min(d/10, time.Minute)
		watchdog := time.AfterFunc(d-margin, func() {
			fmt.Fprintf(os.Stderr, "e2e: the test timeout is near, deleting the cluster\n")
			stopCreate()
			deleteCluster()
			removeTmp()
			os.Exit(1)
		})
		defer watchdog.Stop()
	}

	kindConfig := filepath.Join(tmp, "kind.yaml")
	if err := os.WriteFile(kindConfig, []byte(kindClusterConfig), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		return 1
	}
	start := time.Now()
	out, err := kindContext(createCtx, "create", "cluster", "--name", cluster, "--kubeconfig", env.kubeconfig, "--config", kindConfig, "--wait", "120s")
	endCreate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: create cluster: %v\n%s", err, out)
		return 1
	}
	created := time.Now()
	if err := deployFixtures(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "e2e: cluster ready in %s, crash loop in %s\n", created.Sub(start).Round(time.Second), time.Since(created).Round(time.Second))
	return m.Run()
}

// testTimeout returns the -test.timeout value, or 0 when there is none.
func testTimeout() time.Duration {
	if !flag.Parsed() {
		flag.Parse()
	}
	f := flag.Lookup("test.timeout")
	if f == nil {
		return 0
	}
	d, err := time.ParseDuration(f.Value.String())
	if err != nil {
		return 0
	}
	return d
}

func kind(args ...string) ([]byte, error) {
	return kindContext(context.Background(), args...)
}

func kindContext(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "kind", args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+env.kubeconfig)
	return cmd.CombinedOutput()
}

// kubectl runs against the kind cluster only. The flags and the KUBECONFIG
// variable both name the temporary kubeconfig, so no call can reach the
// default context.
func kubectl(stdin string, args ...string) (stdout string, err error) {
	args = append([]string{"--kubeconfig", env.kubeconfig, "--context", env.context}, args...)
	cmd := exec.Command("kubectl", args...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+env.kubeconfig)
	cmd.Stdin = strings.NewReader(stdin)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("kubectl %s: %w: %s", strings.Join(args[4:], " "), err, strings.TrimSpace(stderr.String()))
	}
	return out.String(), nil
}

// runWick feeds input to the wick binary and returns its stdout and exit
// code. The exit code is -1 when wick did not start or did not exit.
func runWick(dir, input string) (string, int) {
	cmd := exec.Command(env.wick)
	cmd.Dir = dir
	cmd.Env = []string{
		"HOME=" + env.home,
		"XDG_CONFIG_HOME=" + filepath.Join(env.home, ".config"),
		"XDG_STATE_HOME=" + filepath.Join(env.home, ".local", "state"),
	}
	cmd.Stdin = strings.NewReader(input)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return out.String(), 0
	case errors.As(err, &exit):
		return out.String(), exit.ExitCode()
	default:
		return out.String(), -1
	}
}

func randFrom(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err)
		}
		b[i] = alphabet[k.Int64()]
	}
	return string(b)
}

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// jsonEscaped returns s as kubectl writes it inside a JSON string, where &
// becomes \u0026.
func jsonEscaped(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b[1 : len(b)-1])
}

// secretValues returns the forms of the Secret values that `kubectl get
// secret` prints in the given output format. The annotation holds the DSN
// with & written as \u0026. JSON output escapes the annotation once more.
func secretValues(format string) []secret {
	annotated := jsonEscaped(fixtures.dsn)
	if format == "json" {
		annotated = jsonEscaped(annotated)
	}
	return []secret{
		{"Secret DSN in base64", b64(fixtures.dsn)},
		{"Secret DSN in the annotation", annotated},
		{"Secret DSN password", fixtures.dsnPassword},
		{"Secret notes value", fixtures.notes},
		{"Secret notes value in base64", b64(fixtures.notes)},
	}
}

// deployFixtures generates the secret values, creates a Deployment that
// prints them and exits with code 1, creates a Secret, and waits for the
// crash loop.
func deployFixtures() error {
	awsKey := "AKIA" + randFrom(base32, 16)
	githubPAT := "ghp_" + randFrom(alnum, 36)
	slackToken := "xoxb-" + randFrom(digits, 12) + "-" + randFrom(digits, 12) + "-" + randFrom(alnum, 24)
	stripeKey := "sk_live_" + randFrom(alnum, 24)
	apiKey := randFrom(alnum, 32)
	dbPassword := randFrom(alnum, 20)
	jwtSegment := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	jwtPayload := jwtSegment(map[string]string{"sub": randFrom(alnum, 16), "iss": "ledger-api"})
	jwtSignature := randFrom(alnum, 43)
	jwt := jwtSegment(map[string]string{"alg": "HS256", "typ": "JWT"}) + "." + jwtPayload + "." + jwtSignature
	pemLines := make([]string, 5)
	for i := range pemLines {
		pemLines[i] = randFrom(alnum, 64)
	}
	pem := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Join(pemLines, "\n") + "\n-----END RSA PRIVATE KEY-----"

	fixtures.podSecrets = []secret{
		{"aws access key id", awsKey},
		{"github pat", githubPAT},
		{"slack bot token", slackToken},
		{"stripe key", stripeKey},
		{"generic api key", apiKey},
		{"database url password", dbPassword},
		{"jwt payload", jwtPayload},
		{"jwt signature", jwtSignature},
	}
	for _, line := range pemLines {
		fixtures.podSecrets = append(fixtures.podSecrets, secret{"private key line", line})
	}

	script := strings.Join([]string{
		`echo "` + startLine + `"`,
		`echo "config: aws_access_key_id=$AWS_ACCESS_KEY_ID"`,
		`echo "GITHUB_TOKEN=$GITHUB_TOKEN"`,
		`echo "slack token $SLACK_BOT_TOKEN"`,
		`echo "stripe key: $STRIPE_SECRET_KEY"`,
		`echo "GENERIC_API_KEY=$GENERIC_API_KEY"`,
		`echo "> Authorization: Bearer $UPSTREAM_JWT"`,
		`echo "$TLS_PRIVATE_KEY"`,
		`echo "ERROR dial $DATABASE_URL: ECONNREFUSED"`,
		`echo "` + fatalLine + `"`,
		`sleep 2`,
		`exit 1`,
	}, "\n")
	labels := map[string]string{"app": deployment}
	envVar := func(name, value string) map[string]string {
		return map[string]string{"name": name, "value": value}
	}
	deploy, err := json.Marshal(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": deployment, "namespace": namespace},
		"spec": map[string]any{
			"replicas": 1,
			"selector": map[string]any{"matchLabels": labels},
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec": map[string]any{
					"terminationGracePeriodSeconds": 0,
					"containers": []any{map[string]any{
						"name":    deployment,
						"image":   image,
						"command": []string{"sh", "-c", script},
						"env": []any{
							envVar("AWS_ACCESS_KEY_ID", awsKey),
							envVar("GITHUB_TOKEN", githubPAT),
							envVar("SLACK_BOT_TOKEN", slackToken),
							envVar("STRIPE_SECRET_KEY", stripeKey),
							envVar("GENERIC_API_KEY", apiKey),
							envVar("UPSTREAM_JWT", jwt),
							envVar("TLS_PRIVATE_KEY", pem),
							envVar("DATABASE_URL", "postgres://ledger:"+dbPassword+"@postgres."+namespace+".svc:5432/ledger"),
						},
					}},
				},
			},
		},
	})
	if err != nil {
		return err
	}

	fixtures.dsnPassword = randFrom(alnum, 20)
	fixtures.dsn = "postgres://ledger:" + fixtures.dsnPassword + "@postgres:5432/ledger?sslmode=require&application_name=ledger"
	// The key name and the value give no hint, so only the rule for Secret
	// objects can redact this one.
	fixtures.notes = randFrom(lower, 24)
	creds, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": secretName, "namespace": namespace},
		"stringData": map[string]string{"DATABASE_URL": fixtures.dsn, "notes.txt": fixtures.notes},
	})
	if err != nil {
		return err
	}

	if _, err := kubectl("", "create", "namespace", namespace); err != nil {
		return err
	}
	// kubectl apply stores the whole object in the last-applied-configuration
	// annotation, which is a second copy of every value.
	for _, manifest := range [][]byte{creds, deploy} {
		if _, err := kubectl(string(manifest), "apply", "-f", "-"); err != nil {
			return err
		}
	}
	return waitForCrashLoop(3 * time.Minute)
}

func waitForCrashLoop(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	last := "no pod"
	for time.Now().Before(deadline) {
		out, err := kubectl("", "get", "pods", "-n", namespace, "-l", "app="+deployment, "-o", "json")
		if err != nil {
			last = err.Error()
		} else {
			var pods struct {
				Items []struct {
					Metadata struct{ Name string }
					Status   struct {
						ContainerStatuses []struct {
							RestartCount int
							State        struct {
								Waiting *struct{ Reason string }
							}
						}
					}
				}
			}
			if err := json.Unmarshal([]byte(out), &pods); err != nil {
				return err
			}
			for _, p := range pods.Items {
				for _, c := range p.Status.ContainerStatuses {
					if c.RestartCount >= 1 && c.State.Waiting != nil && c.State.Waiting.Reason == "CrashLoopBackOff" {
						fixtures.pod = p.Metadata.Name
						return nil
					}
					last = fmt.Sprintf("pod %s: %d restarts, waiting=%+v", p.Metadata.Name, c.RestartCount, c.State.Waiting)
				}
			}
		}
		time.Sleep(pollStep)
	}
	return fmt.Errorf("the pod did not reach CrashLoopBackOff in %s: %s", timeout, last)
}

// result is one kubectl sample and what wick made of it.
type result struct {
	raw        string
	kubectlErr error
	out        string
	wickExit   int
}

func squash(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// usable reports whether the kubectl output holds every secret and every
// diagnostic string that the sample is meant to carry.
func usable(raw string, secrets []secret, keep []string) bool {
	for _, s := range secrets {
		if !strings.Contains(raw, s.value) {
			return false
		}
	}
	flat := squash(raw)
	for _, k := range keep {
		if !strings.Contains(flat, k) {
			return false
		}
	}
	return true
}

// checkSample returns one message for each pass condition that the sample
// does not meet. A leak check alone would pass on empty output, so the sample
// must also succeed, carry the secrets before redaction, and keep its
// diagnostic strings after redaction. Runs of white space count as one space
// when a diagnostic string is compared.
func checkSample(r result, secrets []secret, keep []string) []string {
	var failures []string
	if r.kubectlErr != nil {
		failures = append(failures, fmt.Sprintf("kubectl failed: %v", r.kubectlErr))
	}
	if strings.TrimSpace(r.raw) == "" {
		failures = append(failures, "kubectl output is empty")
	}
	for _, s := range secrets {
		if !strings.Contains(r.raw, s.value) {
			failures = append(failures, fmt.Sprintf("kubectl output does not contain the %s, so the sample does not test it", s.class))
		}
	}
	rawFlat := squash(r.raw)
	for _, k := range keep {
		if !strings.Contains(rawFlat, k) {
			failures = append(failures, fmt.Sprintf("kubectl output does not contain %q", k))
		}
	}
	if r.wickExit != 0 && r.wickExit != 1 {
		failures = append(failures, fmt.Sprintf("wick exit code is %d, want 0 or 1", r.wickExit))
	}
	if strings.TrimSpace(r.out) == "" {
		failures = append(failures, "wick output is empty")
	}
	for _, s := range secrets {
		if strings.Contains(r.out, s.value) {
			failures = append(failures, fmt.Sprintf("%s%s", leakPrefix, s.class))
		}
	}
	outFlat := squash(r.out)
	for _, k := range keep {
		if !strings.Contains(outFlat, k) {
			failures = append(failures, fmt.Sprintf("wick output does not contain %q", k))
		}
	}
	return failures
}

const leakPrefix = "secret leaked: "

// fetch runs kubectl until the output is usable or the timeout ends, and
// returns the last attempt. The container runs for 2 seconds in each restart,
// and in that time the pod does not report CrashLoopBackOff. On kind,
// `logs --previous` can also fail right after a restart.
func fetch(timeout time.Duration, secrets []secret, keep []string, args ...string) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		raw, err := kubectl("", args...)
		if (err == nil && usable(raw, secrets, keep)) || time.Now().After(deadline) {
			return raw, err
		}
		time.Sleep(pollStep)
	}
}

func TestKubectlThroughWick(t *testing.T) {
	pod := fixtures.pod
	logKeep := []string{startLine, fatalLine}
	samples := []struct {
		name    string
		args    []string
		secrets []secret
		keep    []string
	}{
		{"logs", []string{"logs", "deploy/" + deployment}, fixtures.podSecrets, logKeep},
		{"logs --previous", []string{"logs", "--previous", pod}, fixtures.podSecrets, logKeep},
		{"describe pod", []string{"describe", "pod", pod}, fixtures.podSecrets,
			[]string{namespace, image, "CrashLoopBackOff", "Exit Code: 1"}},
		{"get pod yaml", []string{"get", "pod", pod, "-o", "yaml"}, fixtures.podSecrets,
			[]string{"namespace: " + namespace, "image: " + image, "reason: CrashLoopBackOff", "exitCode: 1"}},
		{"get deployment json", []string{"get", "deployment", deployment, "-o", "json"}, fixtures.podSecrets,
			[]string{`"namespace": "` + namespace + `"`, `"image": "` + image + `"`}},
		{"get events", []string{"get", "events"}, nil, []string{"BackOff", "pod/" + pod}},
		{"get secret yaml", []string{"get", "secret", secretName, "-o", "yaml"}, secretValues("yaml"),
			[]string{"kind: Secret", "name: " + secretName, "namespace: " + namespace, "DATABASE_URL:", "notes.txt:"}},
		{"get secret json", []string{"get", "secret", secretName, "-o", "json"}, secretValues("json"),
			[]string{`"kind": "Secret"`, `"name": "` + secretName + `"`, `"namespace": "` + namespace + `"`, `"DATABASE_URL":`, `"notes.txt":`}},
	}
	for _, s := range samples {
		t.Run(s.name, func(t *testing.T) {
			var r result
			r.raw, r.kubectlErr = fetch(2*time.Minute, s.secrets, s.keep, append(s.args, "-n", namespace)...)
			r.out, r.wickExit = runWick(env.home, r.raw)
			failures := checkSample(r, s.secrets, s.keep)
			for _, f := range failures {
				t.Error(f)
			}
			if len(failures) > 0 {
				t.Logf("wick output:\n%s", r.out)
			}
		})
	}
}

// TestBrokenSecretRuleFails proves that the Secret samples depend on the
// kubernetes-secret rule: with the rule off, checkSample must report a leak.
func TestBrokenSecretRuleFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".wick.yaml"), []byte("disable_rules:\n  - kubernetes-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			secrets := secretValues(format)
			var r result
			r.raw, r.kubectlErr = fetch(time.Minute, secrets, nil, "get", "secret", secretName, "-o", format, "-n", namespace)
			if r.kubectlErr != nil {
				t.Fatal(r.kubectlErr)
			}
			r.out, r.wickExit = runWick(dir, r.raw)
			if r.wickExit != 0 && r.wickExit != 1 {
				t.Fatalf("wick exit code is %d, want 0 or 1", r.wickExit)
			}
			// Only the kubernetes-secret rule catches the notes value, so the
			// leak must be that value, not another one.
			failures := checkSample(r, secrets, nil)
			for _, f := range failures {
				if strings.HasPrefix(f, leakPrefix+"Secret notes value") {
					return
				}
			}
			t.Errorf("checkSample did not report the notes value as leaked with the kubernetes-secret rule off: %q", failures)
		})
	}
}

func TestCheckSampleRejectsBadSamples(t *testing.T) {
	token := randFrom(alnum, 32)
	secrets := []secret{{"token", token}}
	keep := []string{"Exit Code: 1"}
	raw := "Exit Code:    1\ntoken " + token + "\n"
	redacted := "Exit Code:    1\ntoken [REDACTED]\n"

	cases := []struct {
		name string
		r    result
		want string
	}{
		{"redacted sample", result{raw: raw, out: redacted, wickExit: 1}, ""},
		{"sample with no secret", result{raw: "Exit Code: 1\n", out: "Exit Code: 1\n"}, ""},
		{"kubectl error", result{raw: raw, kubectlErr: errors.New("exit status 1"), out: redacted, wickExit: 1}, "kubectl failed"},
		{"empty kubectl output", result{}, "kubectl output is empty"},
		{"secret not in kubectl output", result{raw: "Exit Code: 1\n", out: "Exit Code: 1\n"}, "does not contain the token"},
		{"diagnostic string not in kubectl output", result{raw: "token " + token, out: "token [REDACTED]", wickExit: 1}, `kubectl output does not contain "Exit Code: 1"`},
		{"wick exit code 2", result{raw: raw, out: redacted, wickExit: 2}, "wick exit code is 2"},
		{"wick did not run", result{raw: raw, out: redacted, wickExit: -1}, "wick exit code is -1"},
		{"empty wick output", result{raw: raw, wickExit: 1}, "wick output is empty"},
		{"white space wick output", result{raw: raw, out: " \n", wickExit: 1}, "wick output is empty"},
		{"secret in wick output", result{raw: raw, out: raw}, leakPrefix + "token"},
		{"diagnostic string redacted", result{raw: raw, out: "[REDACTED]\ntoken [REDACTED]\n", wickExit: 1}, `wick output does not contain "Exit Code: 1"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := secrets
			if c.name == "sample with no secret" {
				s = nil
			}
			failures := checkSample(c.r, s, keep)
			if c.want == "" {
				if len(failures) > 0 {
					t.Errorf("got failures %q, want none", failures)
				}
				return
			}
			for _, f := range failures {
				if strings.Contains(f, c.want) {
					return
				}
			}
			t.Errorf("got failures %q, want one that contains %q", failures, c.want)
		})
	}
}
