package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/krypsis-io/wick/internal/agentproxy"
)

// auditLog writes one JSON line for each request of a session. A nil
// auditLog writes nothing.
type auditLog struct {
	mu  sync.Mutex
	f   *os.File
	err error
}

type auditSessionLine struct {
	Time         string `json:"time"`
	Event        string `json:"event"`
	PolicyFile   string `json:"policy_file"`
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	Context      string `json:"context"`
	Cluster      string `json:"cluster"`
}

type auditRequestLine struct {
	Time        string `json:"time"`
	Event       string `json:"event"`
	Method      string `json:"method"`
	Decision    string `json:"decision"`
	Status      int    `json:"status"`
	Verb        string `json:"verb,omitempty"`
	Group       string `json:"group,omitempty"`
	Version     string `json:"version,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Subresource string `json:"subresource,omitempty"`
	Path        string `json:"path,omitempty"`
	Redacted    int64  `json:"redacted"`
	DurationMS  int64  `json:"duration_ms"`
}

type auditEndLine struct {
	Time     string `json:"time"`
	Event    string `json:"event"`
	Requests int64  `json:"requests"`
	Denied   int64  `json:"denied"`
	Redacted int64  `json:"redacted"`
}

// openAudit opens the audit file for appending and writes the session line,
// which records the policy file and its SHA-256 hash. The file must not be a
// symbolic link, must be a regular file of the user and must not be
// writable by other users.
func openAudit(path string, policy *agentproxy.Policy, up *agentproxy.Upstream) (*auditLog, error) {
	f, err := agentproxy.OpenPrivateFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		if pathErr := (*fs.PathError)(nil); errors.As(err, &pathErr) {
			return nil, err
		}
		return nil, fmt.Errorf("cannot use the audit file %s: %w", path, err)
	}
	l := &auditLog{f: f}
	line := auditSessionLine{
		Time:         timestamp(time.Now()),
		Event:        "session",
		PolicyFile:   policy.Source(),
		PolicySHA256: policy.Hash(),
		Context:      up.Context,
		Cluster:      up.Cluster,
	}
	if line.PolicyFile == "" {
		line.PolicyFile = "built-in"
	}
	l.write(line)
	if l.err != nil {
		_ = f.Close()
		return nil, l.err
	}
	return l, nil
}

func (l *auditLog) request(ev agentproxy.Event) {
	if l == nil {
		return
	}
	l.write(auditRequestLine{
		Time:        timestamp(ev.Time),
		Event:       "request",
		Method:      ev.Method,
		Decision:    ev.Decision,
		Status:      ev.Status,
		Verb:        ev.Verb,
		Group:       ev.Group,
		Version:     ev.Version,
		Namespace:   ev.Namespace,
		Resource:    ev.Resource,
		Subresource: ev.Subresource,
		Path:        ev.Path,
		Redacted:    ev.Redacted,
		DurationMS:  ev.Duration.Milliseconds(),
	})
}

func (l *auditLog) end(requests, denied, redacted int64) {
	if l == nil {
		return
	}
	l.write(auditEndLine{Time: timestamp(time.Now()), Event: "end", Requests: requests, Denied: denied, Redacted: redacted})
}

// write appends one line. After the first error, it writes nothing more and
// close returns that error.
func (l *auditLog) write(v any) {
	b, err := json.Marshal(v)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil || l.f == nil {
		return
	}
	if err == nil {
		_, err = l.f.Write(append(b, '\n'))
	}
	l.err = err
}

func (l *auditLog) close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return l.err
	}
	err := errors.Join(l.err, l.f.Close())
	l.f = nil
	return err
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
