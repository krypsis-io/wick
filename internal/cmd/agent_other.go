//go:build !unix

package cmd

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
)

func notifySignals() (<-chan os.Signal, func()) {
	c := make(chan os.Signal, 8)
	signal.Notify(c, os.Interrupt)
	return c, func() { signal.Stop(c) }
}

// runAgent is not supported here. platformError stops wick run first on
// Windows.
func runAgent(*exec.Cmd, <-chan os.Signal, <-chan struct{}) (int, error) {
	return 0, errors.New("wick: wick run is not supported on this platform")
}
