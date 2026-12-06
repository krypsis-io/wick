//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// wickRun is one `wick run` session. The agent is a shell that writes its
// KUBECONFIG, KUBECACHEDIR and process ID to a file and then sleeps, so that
// the test can run kubectl with the environment of the agent.
type wickRun struct {
	cmd      *exec.Cmd
	stderr   bytes.Buffer
	audit    string
	proxy    *proxy
	agentPID int
	// done is closed when wick has exited and waitErr is set.
	done    chan struct{}
	waitErr error
}

// wickEnv is the environment of the wick binary in the tests. KUBECONFIG
// names the kubeconfig of the kind cluster.
func wickEnv() []string {
	return []string{
		"HOME=" + env.home,
		"PATH=" + os.Getenv("PATH"),
		"XDG_CONFIG_HOME=" + filepath.Join(env.home, ".config"),
		"XDG_STATE_HOME=" + filepath.Join(env.home, ".local", "state"),
		"KUBECONFIG=" + env.kubeconfig,
	}
}

func startWickRun(t *testing.T) *wickRun {
	t.Helper()
	dir := t.TempDir()
	handoff := filepath.Join(dir, "handoff")
	w := &wickRun{audit: filepath.Join(dir, "audit.jsonl")}
	script := `printf '%s\n%s\n%s\n' "$KUBECONFIG" "$KUBECACHEDIR" "$$" > "$0.tmp" && mv "$0.tmp" "$0" && exec sleep 600`
	w.cmd = exec.Command(env.wick, "run", "--kubeconfig", env.kubeconfig, "--context", env.context, "--audit", w.audit, "--", "sh", "-c", script, handoff)
	w.cmd.Dir = env.home
	w.cmd.Env = wickEnv()
	w.cmd.Stderr = &w.stderr
	if err := w.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.done = make(chan struct{})
	go func() {
		w.waitErr = w.cmd.Wait()
		close(w.done)
	}()
	// The agent holds the stderr pipe of wick, so Wait returns only after
	// the agent has exited too.
	t.Cleanup(func() {
		select {
		case <-w.done:
			return
		default:
		}
		_ = w.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-w.done:
		case <-time.After(10 * time.Second):
			if agent, err := os.FindProcess(w.agentPID); err == nil {
				_ = agent.Kill()
			}
			_ = w.cmd.Process.Kill()
			<-w.done
		}
	})

	deadline := time.Now().Add(time.Minute)
	for {
		data, err := os.ReadFile(handoff)
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			pid := 0
			if len(lines) == 3 {
				pid, _ = strconv.Atoi(lines[2])
			}
			if pid <= 0 {
				t.Fatalf("the agent wrote %q", data)
			}
			w.agentPID = pid
			w.proxy = &proxy{kubeconfig: lines[0], cacheDir: lines[1], fromEnv: true}
			return w
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent of wick run did not start in 1 minute")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// stop sends SIGTERM to wick, which forwards it to the agent. It returns the
// exit code of wick and its stderr.
func (w *wickRun) stop(t *testing.T) (int, string) {
	t.Helper()
	if err := w.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.done:
		err := w.waitErr
		var exit *exec.ExitError
		switch {
		case err == nil:
			return 0, w.stderr.String()
		case errors.As(err, &exit):
			return exit.ExitCode(), w.stderr.String()
		default:
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("wick run did not exit 30 seconds after SIGTERM")
	}
	return -1, ""
}

// streamOutput collects the stdout of a running kubectl command.
type streamOutput struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (o *streamOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *streamOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// stream is a kubectl command that keeps running, such as a watch or a log
// follow.
type stream struct {
	cmd    *exec.Cmd
	args   string
	out    streamOutput
	stderr streamOutput
	exited chan struct{}
}

// startStream starts a stream through the proxy. The cleanup stops it.
func startStream(t *testing.T, p *proxy, args ...string) *stream {
	t.Helper()
	cmd := p.command(args...)
	s := &stream{cmd: cmd, args: strings.Join(args, " "), exited: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = &s.out, &s.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = cmd.Wait()
		close(s.exited)
	}()
	t.Cleanup(s.stop)
	return s
}

// stop ends the stream and returns when kubectl has exited and all its
// output is collected.
func (s *stream) stop() {
	_ = s.cmd.Process.Kill()
	<-s.exited
}

// waitFor waits until match returns true for the output of the stream. The
// stream must still run at that time, so the proxy delivered the data while
// the stream was open.
func (s *stream) waitFor(t *testing.T, what string, match func(string) bool) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		// Read the output before the exit check, so that the matched output
		// arrived while the stream was open.
		out := s.out.String()
		select {
		case <-s.exited:
			t.Fatalf("kubectl %s exited before %s: %s\n%s", s.args, what, s.stderr.String(), s.out.String())
		default:
		}
		if match(out) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("kubectl %s did not show %s:\n%s", s.args, what, s.out.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func checkNoSecret(t *testing.T, where, text string, secrets []secret) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s.value) {
			t.Errorf("%s: %s%s", where, leakPrefix, s.class)
		}
	}
}

func TestWickRun(t *testing.T) {
	w := startWickRun(t)
	p := w.proxy
	pod := fixtures.pod
	masked := b64("[REDACTED]")
	allSecrets := append(append(secretValues("json"), secretValues("yaml")...), fixtures.podSecrets...)

	t.Run("get secret json", func(t *testing.T) {
		checkProxySample(t, p, allSecrets,
			[]string{`"kind": "Secret"`, `"name": "` + secretName + `"`, `"DATABASE_URL": "` + masked + `"`, `"notes.txt": "` + masked + `"`},
			"get", "secret", secretName, "-n", namespace, "-o", "json")
	})
	t.Run("get pods table", func(t *testing.T) {
		checkProxySampleUntil(t, 2*time.Minute, p, fixtures.podSecrets, []string{"NAME", "STATUS", pod, "CrashLoopBackOff"},
			"get", "pods", "-n", namespace)
	})
	t.Run("describe pod", func(t *testing.T) {
		checkProxySample(t, p, fixtures.podSecrets, []string{namespace, image, "Exit Code: 1"}, "describe", "pod", pod, "-n", namespace)
	})
	t.Run("logs", func(t *testing.T) {
		checkProxySampleUntil(t, 2*time.Minute, p, fixtures.podSecrets, []string{startLine, fatalLine},
			"logs", "--previous", pod, "-n", namespace)
	})
	t.Run("another context fails", func(t *testing.T) {
		_, stderr, err := p.kubectl("--context", "other", "get", "pods", "-n", namespace)
		if err == nil || !strings.Contains(stderr, "context") || !strings.Contains(stderr, "other") {
			t.Errorf("kubectl --context other: err %v, stderr %s", err, stderr)
		}
	})

	watchValue := awsKeyID(t)
	t.Run("watch delivers events", func(t *testing.T) {
		name := "wick-e2e-watch-" + randFrom(lower, 6)
		watch := startStream(t, p, "get", "configmaps", "-n", namespace, "--watch", "--output-watch-events", "-o", "json")
		// Every namespace has this ConfigMap, so its event shows that the
		// watch is open.
		watch.waitFor(t, "the initial ConfigMap", func(s string) bool { return strings.Contains(s, "kube-root-ca.crt") })

		cm, err := json.Marshal(map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": name, "namespace": namespace},
			"data":     map[string]string{"settings": "aws_access_key_id=" + watchValue},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kubectl(string(cm), "create", "-f", "-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = kubectl("", "delete", "configmap", name, "-n", namespace, "--wait=false") })

		watch.waitFor(t, "the ADDED event of the new ConfigMap", func(s string) bool {
			flat := strings.ReplaceAll(s, " ", "")
			return strings.Contains(flat, `"name":"`+name+`"`) && strings.Contains(flat, `"type":"ADDED"`)
		})
		watch.stop()
		checkNoSecret(t, "watch output", watch.out.String()+watch.stderr.String(), []secret{{"ConfigMap value", watchValue}})
		if !strings.Contains(watch.out.String(), "aws_access_key_id=[REDACTED]") {
			t.Errorf("the watch output does not hold the redacted value:\n%s", watch.out.String())
		}
	})

	tickerValue := awsKeyID(t)
	// logsBefore is the number of pod log records in the audit file before
	// the log follow starts.
	logsBefore := -1
	t.Run("log follow delivers lines", func(t *testing.T) {
		name := "wick-e2e-ticker-" + randFrom(lower, 6)
		podSpec, err := json.Marshal(map[string]any{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": name, "namespace": namespace},
			"spec": map[string]any{
				"terminationGracePeriodSeconds": 0,
				"containers": []any{map[string]any{
					"name": "ticker", "image": image,
					"command": []string{"sh", "-c", `i=0; while true; do i=$((i+1)); echo "tick $i aws_access_key_id=$KEY"; sleep 1; done`},
					"env":     []any{map[string]string{"name": "KEY", "value": tickerValue}},
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kubectl(string(podSpec), "create", "-f", "-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = kubectl("", "delete", "pod", name, "-n", namespace, "--wait=false") })
		if _, err := kubectl("", "wait", "--for=condition=Ready", "pod/"+name, "-n", namespace, "--timeout=120s"); err != nil {
			t.Fatal(err)
		}

		logsBefore = len(podLogRecords(readAudit(t, w.audit)))
		follow := startStream(t, p, "logs", "-f", name, "-n", namespace)
		ticks := regexp.MustCompile(`tick (\d+) aws_access_key_id=\[REDACTED\]`)
		last := func(s string) int {
			m := ticks.FindAllStringSubmatch(s, -1)
			if len(m) == 0 {
				return 0
			}
			n, _ := strconv.Atoi(m[len(m)-1][1])
			return n
		}
		follow.waitFor(t, "a redacted tick line", func(s string) bool { return last(s) > 0 })
		first := last(follow.out.String())
		// The pod prints one line each second. Two more lines while kubectl
		// still follows show that the proxy flushes each line.
		follow.waitFor(t, "two more tick lines", func(s string) bool { return last(s) >= first+2 })
		follow.stop()
		checkNoSecret(t, "log follow output", follow.out.String()+follow.stderr.String(), []secret{{"ticker key", tickerValue}})
	})

	code, stderr := w.stop(t)
	if code != 128+int(syscall.SIGTERM) {
		t.Errorf("wick run exit code = %d, want %d from the agent\n%s", code, 128+int(syscall.SIGTERM), stderr)
	}
	allSecrets = append(allSecrets, secret{"ConfigMap value", watchValue}, secret{"ticker key", tickerValue})
	checkNoSecret(t, "wick stderr", stderr, allSecrets)
	summary := regexp.MustCompile(`wick: (\d+) requests, (\d+) denied, (\d+) redactions`).FindStringSubmatch(stderr)
	if summary == nil || summary[1] == "0" || summary[3] == "0" {
		t.Errorf("stderr has no summary with requests and redactions:\n%s", stderr)
	}
	if strings.Contains(stderr, "no requests") {
		t.Errorf("stderr has the 0-request notice:\n%s", stderr)
	}
	if !strings.Contains(stderr, "has cluster-admin access") {
		t.Errorf("stderr has no warning about the cluster-admin identity:\n%s", stderr)
	}
	if _, err := os.Stat(filepath.Dir(p.kubeconfig)); !os.IsNotExist(err) {
		t.Errorf("the session directory still exists after wick run: %v", err)
	}
	checkAudit(t, w.audit, allSecrets, logsBefore)
}

// readAudit returns the lines of the audit file as JSON objects.
func readAudit(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var ev map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatalf("audit line is not JSON: %s", scanner.Text())
		}
		events = append(events, ev)
	}
	return events
}

func podLogRecords(events []map[string]any) []map[string]any {
	var out []map[string]any
	for _, ev := range events {
		if ev["resource"] == "pods" && ev["subresource"] == "log" {
			out = append(out, ev)
		}
	}
	return out
}

// checkAudit checks that the audit file starts with the session line, holds
// the watch and the log follow, and holds no secret value. The log follow is
// a pod log record after the first logsBefore ones, and it ran for at least a
// second.
func checkAudit(t *testing.T, path string, secrets []secret, logsBefore int) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	checkNoSecret(t, "audit file", string(data), secrets)
	events := readAudit(t, path)
	if len(events) < 3 || events[0]["event"] != "session" || events[0]["policy_file"] != "built-in" || events[0]["context"] != env.context {
		t.Fatalf("the audit file does not start with the session line:\n%s", data)
	}
	var watch, follow bool
	for _, ev := range events {
		watch = watch || (ev["verb"] == "watch" && ev["resource"] == "configmaps")
	}
	if logs := podLogRecords(events); logsBefore >= 0 && len(logs) > logsBefore {
		for _, ev := range logs[logsBefore:] {
			d, _ := ev["duration_ms"].(float64)
			follow = follow || d >= 1000
		}
	}
	if !watch || !follow {
		t.Errorf("the audit file has watch %t and log %t, want both:\n%s", watch, follow, data)
	}
	if last := events[len(events)-1]; last["event"] != "end" {
		t.Errorf("the last audit line = %v, want the end line", last)
	}
}

// The agent runs kubectl itself. wick prints the context that it uses and
// exits with the exit code of the agent.
func TestWickRunAgentRunsKubectl(t *testing.T) {
	script := `kubectl get secret ` + secretName + ` -n ` + namespace + ` -o json || exit 8
if kubectl --context other get pods -n ` + namespace + ` >/dev/null 2>&1; then exit 9; fi
exit 3`
	cmd := exec.Command(env.wick, "run", "--kubeconfig", env.kubeconfig, "--", "sh", "-c", script)
	cmd.Dir = env.home
	cmd.Env = wickEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("wick run: %v, want exit code 3\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	secrets := secretValues("json")
	checkNoSecret(t, "agent output", stdout.String()+stderr.String(), secrets)
	if !strings.Contains(stdout.String(), `"DATABASE_URL": "`+b64("[REDACTED]")+`"`) {
		t.Errorf("the agent output has no masked Secret:\n%s", stdout.String())
	}
	if want := `wick: using the current context "` + env.context + `", cluster "` + env.context + `"`; !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr does not contain %q:\n%s", want, stderr.String())
	}
	if strings.Contains(stderr.String(), "no requests") || !strings.Contains(stderr.String(), " denied, ") {
		t.Errorf("stderr has no summary of the requests:\n%s", stderr.String())
	}
}
