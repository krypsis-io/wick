//go:build unix

package cmd

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// agentStopWait is how long wick waits for the agent to exit after SIGTERM,
// before it sends SIGKILL.
var agentStopWait = 5 * time.Second

var errAgentEnded = errors.New("wick: the proxy stopped, so wick ended the agent")

// notifySignals catches the signals that wick handles while a session runs.
func notifySignals() (<-chan os.Signal, func()) {
	c := make(chan os.Signal, 8)
	signal.Notify(c, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	return c, func() { signal.Stop(c) }
}

// runAgent starts cmd and waits for it. It returns the exit code of the
// agent, or 128 plus the signal number when a signal ended it.
//
// The agent stays in the process group of wick. In its own group, it would
// stop with SIGTTIN when it reads from the terminal. So Ctrl-C and Ctrl-\
// reach the agent from the terminal directly, and wick ignores them and
// waits. wick forwards SIGTERM and SIGHUP, which are sent to wick alone.
//
// When proxyDone closes first, runAgent ends the agent and returns
// errAgentEnded.
func runAgent(cmd *exec.Cmd, sigs <-chan os.Signal, proxyDone <-chan struct{}) (int, error) {
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	waited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(waited)
	}()
	for {
		select {
		case <-waited:
			return exitStatus(cmd.ProcessState), nil
		case sig := <-sigs:
			if sig == syscall.SIGTERM || sig == syscall.SIGHUP {
				_ = cmd.Process.Signal(sig)
			}
		case <-proxyDone:
			stopAgent(cmd, waited)
			return 0, errAgentEnded
		}
	}
}

// stopAgent sends SIGTERM to the agent, then SIGKILL after agentStopWait.
func stopAgent(cmd *exec.Cmd, waited <-chan struct{}) {
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-waited:
	case <-time.After(agentStopWait):
		_ = cmd.Process.Kill()
		<-waited
	}
}

func exitStatus(state *os.ProcessState) int {
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return state.ExitCode()
}
