//go:build unix

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/krypsis-io/wick/internal/agentproxy"
)

func openTestAudit(path string) error {
	l, err := openAudit(path, agentproxy.BuiltinPolicy(), &agentproxy.Upstream{Context: "ctx", Cluster: "cluster"})
	if err != nil {
		return err
	}
	return l.close()
}

func TestAuditFileRejectsUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := openTestAudit(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("openAudit(symbolic link) = %v, want a symbolic link error", err)
	}
	if data, _ := os.ReadFile(target); string(data) != "kept\n" {
		t.Errorf("the link target changed: %q", data)
	}

	writable := filepath.Join(dir, "writable.jsonl")
	if err := os.WriteFile(writable, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := openTestAudit(writable); err == nil || !strings.Contains(err.Error(), "written by other users") {
		t.Errorf("openAudit(mode 0666) = %v, want a mode error", err)
	}
	if data, _ := os.ReadFile(writable); len(data) != 0 {
		t.Errorf("openAudit wrote to a file that other users can write: %q", data)
	}

	if err := openTestAudit(filepath.Join(dir, "missing", "audit.jsonl")); err == nil {
		t.Error("openAudit in a missing directory did not fail")
	}
}

func TestAuditFileAppendsToTheUsersFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for range 2 {
		if err := openTestAudit(path); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), `"event":"session"`); n != 2 {
		t.Errorf("the file has %d session lines, want 2:\n%s", n, data)
	}
}
