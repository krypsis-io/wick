package agentproxy

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// The proxy may use only the rest and clientcmd parts of client-go. The typed
// clients, discovery and the REST mapper more than double the binary size.
func TestDependencyGuard(t *testing.T) {
	forbidden := []string{
		"k8s.io/client-go/kubernetes",
		"k8s.io/client-go/discovery",
		"k8s.io/client-go/restmapper",
		// A session keeps its token map in memory. Only the CLI uses the
		// system keychain.
		"github.com/zalando/go-keyring",
	}
	listDeps := func(pkg string) []string {
		cmd := exec.Command("go", "list", "-deps", pkg)
		cmd.Dir = "../.."
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		return strings.Fields(string(out))
	}
	// cmd/wick has its own guard, so that the go test cache cannot skip it.
	for _, pkg := range []string{"./internal/agentproxy"} {
		deps := listDeps(pkg)
		if len(deps) == 0 {
			t.Fatalf("go list -deps %s returned no packages", pkg)
		}
		for _, dep := range deps {
			for _, f := range forbidden {
				if dep == f || strings.HasPrefix(dep, f+"/") {
					t.Errorf("%s depends on %s", pkg, dep)
				}
			}
		}
		if pkg == "./internal/agentproxy" && !slices.Contains(deps, "k8s.io/client-go/rest") {
			t.Errorf("%s does not depend on k8s.io/client-go/rest; the dependency list is not the one this test expects", pkg)
		}
	}
}
