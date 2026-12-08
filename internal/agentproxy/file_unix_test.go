//go:build unix

package agentproxy

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func setCurrentUID(t *testing.T, uid int) {
	t.Helper()
	old := currentUID
	currentUID = func() int { return uid }
	t.Cleanup(func() { currentUID = old })
}

func TestLoadPolicyChecksTheOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-policy.yaml")
	writeFile(t, path, "redact_ips: true\n")
	owner := os.Geteuid()
	if owner == 0 {
		t.Skip("a file of root is accepted for every user")
	}

	// The file belongs to the test user. Seen from another user, it belongs
	// to someone else.
	setCurrentUID(t, owner+1)
	if p, err := loadPolicyFile(path); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("loadPolicyFile(file of another user) = %+v, %v; want an owner error", p, err)
	}

	setCurrentUID(t, owner)
	if p, err := loadPolicyFile(path); err != nil || !p.RedactIPs {
		t.Errorf("loadPolicyFile(file of the user) = %+v, %v", p, err)
	}
}

func TestLoadPolicyFIFODoesNotBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-policy.yaml")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot make a FIFO: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := loadPolicyFile(path)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("loadPolicyFile(FIFO) = %v, want a regular file error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loadPolicyFile waits on a FIFO")
	}
}

func TestOpenPrivateFileDoesNotFollowALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	writeFile(t, target, "kept\n")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenPrivateFile(link, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err == nil {
		_ = f.Close()
		t.Fatal("OpenPrivateFile opened a symbolic link")
	} else if err != errFileSymlink {
		t.Errorf("error = %v, want %v", err, errFileSymlink)
	}
	// A link to a missing file must not create the file.
	missing := filepath.Join(dir, "missing-link")
	if err := os.Symlink(filepath.Join(dir, "created"), missing); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenPrivateFile(missing, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err == nil {
		_ = f.Close()
		t.Error("OpenPrivateFile opened a link to a missing file")
	}
	if _, err := os.Stat(filepath.Join(dir, "created")); err == nil {
		t.Error("OpenPrivateFile created the target of a symbolic link")
	}
}

func TestOpenPrivateFileTruncatesOnlyAPrivateFile(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared")
	writeFile(t, shared, "kept\n")
	if err := os.Chmod(shared, 0o666); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenPrivateFile(shared, os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
		_ = f.Close()
		t.Fatal("OpenPrivateFile opened a file that other users can write")
	}
	if got, err := os.ReadFile(shared); err != nil || string(got) != "kept\n" {
		t.Errorf("rejected file = %q, %v; want the contents kept", got, err)
	}

	private := filepath.Join(dir, "private")
	writeFile(t, private, "old\n")
	if err := os.Chmod(private, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenPrivateFile(private, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if got, err := os.ReadFile(private); err != nil || len(got) != 0 {
		t.Errorf("private file = %q, %v; want it truncated", got, err)
	}
}
