package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The wick binary may use only the rest and clientcmd parts of client-go. The
// typed clients, discovery and the REST mapper more than double the binary
// size. The check is in this package so that a change to the imports of the
// binary changes this test binary, and the go test cache cannot skip it.
func TestDependencyGuard(t *testing.T) {
	forbidden := []string{
		"k8s.io/client-go/kubernetes",
		"k8s.io/client-go/discovery",
		"k8s.io/client-go/restmapper",
	}
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) == 0 {
		t.Fatal("go list -deps returned no packages")
	}
	for _, dep := range deps {
		for _, f := range forbidden {
			if dep == f || strings.HasPrefix(dep, f+"/") {
				t.Errorf("cmd/wick depends on %s", dep)
			}
		}
	}
}
