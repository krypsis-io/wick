//go:build linux || darwin

package cmd

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// terminalOutput collects what the programs in a pseudo-terminal print.
type terminalOutput struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (o *terminalOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *terminalOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

func (o *terminalOutput) waitFor(t *testing.T, text string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(o.String(), text) {
		if time.Now().After(deadline) {
			t.Fatalf("the terminal did not show %q:\n%s", text, o.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// wick run in a real terminal: the agent reads keyboard input, and Ctrl-C
// reaches the agent while wick waits for it and exits with its code.
func TestRunInTerminal(t *testing.T) {
	kubeconfig, _ := testCluster(t)
	master, tty, err := openPTY()
	if err != nil {
		t.Skipf("cannot open a pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })

	script := `trap 'echo agent-interrupted; exit 7' INT; echo agent-ready; read line; echo "agent-read:$line"; while :; do sleep 0.1; done`
	cmd := exec.Command(testBinary(t), "run", "--kubeconfig", kubeconfig, "--context", testContext, "--", "sh", "-c", script)
	cmd.Env = append(os.Environ(), helperWickEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	// wick leads a new session with the terminal as its controlling
	// terminal, as a login shell would start it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = tty.Close()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	out := &terminalOutput{}
	go func() { _, _ = io.Copy(out, master) }()

	out.waitFor(t, "agent-ready")
	if _, err := master.Write([]byte("hello\r")); err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, "agent-read:hello")
	if _, err := master.Write([]byte{0x03}); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("wick did not exit after Ctrl-C:\n%s", out.String())
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("wick exit: %v, want exit code 7 from the agent\n%s", err, out.String())
	}
	out.waitFor(t, "wick: 0 requests")
	text := out.String()
	if strings.Index(text, "agent-interrupted") > strings.Index(text, "wick: 0 requests") {
		t.Errorf("wick printed its summary before the agent handled Ctrl-C:\n%s", text)
	}
}
