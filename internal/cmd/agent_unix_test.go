//go:build unix

package cmd

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testBinary returns the path of the test binary, which can run as an agent
// or as wick.
func testBinary(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunAgentExitCode(t *testing.T) {
	never := make(chan struct{})
	for _, tt := range []struct {
		script string
		want   int
	}{
		{"exit 0", 0},
		{"exit 3", 3},
		{"kill -KILL $$", 128 + int(syscall.SIGKILL)},
	} {
		code, err := runAgent(exec.Command("sh", "-c", tt.script), nil, never)
		if err != nil || code != tt.want {
			t.Errorf("%s: code %d, err %v, want %d", tt.script, code, err, tt.want)
		}
	}
}

func TestRunAgentForwardsSignals(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			sigs := make(chan os.Signal, 2)
			// wick ignores SIGINT: the terminal sends it to the agent directly.
			sigs <- syscall.SIGINT
			sigs <- sig
			code, err := runAgent(exec.Command("sleep", "30"), sigs, make(chan struct{}))
			if err != nil || code != 128+int(sig) {
				t.Errorf("code %d, err %v, want %d", code, err, 128+int(sig))
			}
		})
	}
}

func TestProxyStopEndsAgent(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	tests := []struct {
		name   string
		script string
	}{
		{"agent exits on SIGTERM", "exec sleep 30"},
		{"agent ignores SIGTERM", "trap '' TERM; exec sleep 30"},
	}
	orig := agentStopWait
	agentStopWait = 500 * time.Millisecond
	t.Cleanup(func() { agentStopWait = orig })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := startTestSession(t, proxyFlags{kubeconfig: kubeconfig, context: testContext})
			cmd := exec.Command("sh", "-c", tt.script)
			time.AfterFunc(300*time.Millisecond, func() { _ = a.session.Close() })
			start := time.Now()
			_, err := runAgent(cmd, nil, a.session.Done())
			if !errors.Is(err, errAgentEnded) || exitCode(err) != 2 {
				t.Errorf("err = %v, want errAgentEnded with exit code 2", err)
			}
			if cmd.ProcessState == nil || !cmd.ProcessState.Exited() && !cmd.ProcessState.Sys().(syscall.WaitStatus).Signaled() {
				t.Errorf("the agent is still running: %v", cmd.ProcessState)
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("runAgent returned after %s", d)
			}
		})
	}
}

func TestRunCommand(t *testing.T) {
	kubeconfig, api := testCluster(t)
	t.Setenv(helperAgentEnv, "request")
	var stdout, stderr bytes.Buffer
	err := runAgentCommand(proxyFlags{kubeconfig: kubeconfig, context: testContext}, []string{testBinary(t)}, nil, &stdout, &stderr)

	if exitCode(err) != 4 {
		t.Fatalf("exit code %d, err %v, want the agent exit code 4\nstdout: %s\nstderr: %s", exitCode(err), err, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "agent: 200 ") || !strings.Contains(stdout.String(), "ledger-api") {
		t.Errorf("agent output = %s", stdout.String())
	}
	if strings.Contains(stdout.String(), api.envValue) {
		t.Errorf("the agent received the generated value: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "wick: 1 request, 0 denied,") || strings.Contains(stderr.String(), "no requests") {
		t.Errorf("stderr = %q, want the summary of one request", stderr.String())
	}
}

func TestRunCommandZeroRequests(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	t.Setenv(helperAgentEnv, "print")
	var stdout, stderr bytes.Buffer
	err := runAgentCommand(proxyFlags{kubeconfig: kubeconfig, context: testContext}, []string{testBinary(t)}, nil, &stdout, &stderr)
	if exitCode(err) != 5 {
		t.Fatalf("exit code %d, err %v\nstdout: %s\nstderr: %s", exitCode(err), err, stdout.String(), stderr.String())
	}
	if want := "wick: the agent sent no requests through the proxy. It may have used the real kubeconfig.\n"; !strings.HasSuffix(stderr.String(), want) {
		t.Errorf("stderr = %q, want the notice %q", stderr.String(), want)
	}
	path := strings.TrimSpace(strings.TrimPrefix(stdout.String(), "agent: kubeconfig "))
	if !strings.HasSuffix(path, "kubeconfig") {
		t.Fatalf("agent output = %q", stdout.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the derived kubeconfig still exists after the session: %v", err)
	}
}

func TestProxyCommand(t *testing.T) {
	kubeconfig, api := testCluster(t)
	cmd := exec.Command(testBinary(t), "proxy", "--kubeconfig", kubeconfig, "--context", testContext)
	cmd.Env = append(os.Environ(), helperWickEnv+"=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	vars := map[string]string{}
	scanner := bufio.NewScanner(stdout)
	for len(vars) < 2 && scanner.Scan() {
		name, value, ok := strings.Cut(strings.TrimPrefix(scanner.Text(), "export "), "=")
		if !ok {
			t.Fatalf("stdout line %q is not an export line", scanner.Text())
		}
		vars[name] = strings.Trim(value, "'")
	}
	derived := vars["KUBECONFIG"]
	if derived == "" || vars["KUBECACHEDIR"] == "" {
		t.Fatalf("stdout gave %v", vars)
	}
	code, body, err := agentRequest(derived, testContext, podsPath)
	if err != nil || code != 200 || strings.Contains(body, api.envValue) {
		t.Fatalf("request through the proxy: %d %v %s", code, err, body)
	}

	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wick proxy exit: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "wick: 1 request, 0 denied,") {
		t.Errorf("stderr = %q", stderr.String())
	}
	if _, err := os.Stat(derived); !os.IsNotExist(err) {
		t.Errorf("the derived kubeconfig still exists: %v", err)
	}
}

func TestProxyExplain(t *testing.T) {
	testCluster(t)
	var stdout, stderr bytes.Buffer
	if err := runProxyCommand(proxyFlags{}, true, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stdout.String(), "wick agent policy\nsource: built-in") || !strings.Contains(stdout.String(), "pods/exec") {
		t.Errorf("stdout = %s", stdout.String())
	}
}

func TestRunCommandAgentNotFound(t *testing.T) {
	kubeconfig, api := testCluster(t)
	var stderr bytes.Buffer
	err := runAgentCommand(proxyFlags{kubeconfig: kubeconfig}, []string{"wick-test-no-such-agent"}, nil, &stderr, &stderr)
	if err == nil || !strings.HasPrefix(err.Error(), "wick: cannot find the agent") || exitCode(err) != 2 {
		t.Errorf("err = %v", err)
	}
	if got := api.received(); len(got) > 0 {
		t.Errorf("the API server received %q", got)
	}
}
