//go:build e2e

package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/format"
	"github.com/krypsis-io/wick/internal/agentproxy"
	"github.com/krypsis-io/wick/redact"
)

const (
	crdGroup = "wick-e2e.example.com"
	crdName  = "widgets." + crdGroup
	// crdFieldText is the description of the CRD field with the credential.
	crdFieldText = "The access token of the widget."
)

// readOnly stands for the agent policy, which is a later part of the proxy.
// It allows get, list and watch of resources, and GET of other paths.
func readOnly(r *agentproxy.Request) agentproxy.Decision {
	switch {
	case r.DryRun:
	case !r.IsResource:
		return agentproxy.Decision{Allow: r.Verb == "get"}
	case r.Subresource == "" || r.Subresource == "status":
		return agentproxy.Decision{Allow: r.Verb == "get" || r.Verb == "list" || r.Verb == "watch"}
	}
	return agentproxy.Decision{}
}

// proxy is one agent proxy session in front of the kind cluster, with the
// kubeconfig that an agent would get.
type proxy struct {
	kubeconfig string
	cacheDir   string
	context    string
	// fromEnv makes kubectl read the kubeconfig and the cache directory from
	// KUBECONFIG and KUBECACHEDIR only, as an agent under wick run does.
	fromEnv bool
}

func startProxy(t *testing.T) *proxy {
	t.Helper()
	upstream, err := agentproxy.NewUpstream(agentproxy.UpstreamOptions{Kubeconfig: env.kubeconfig, Context: env.context})
	if err != nil {
		t.Fatal(err)
	}
	detector, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	// The proxy configuration turns the IP address rules off by default.
	detector.DisableRules([]string{"ipv4", "ipv6"})
	responder, err := agentproxy.NewResponder(agentproxy.ResponseOptions{Detector: detector, Replacer: redact.Redacted})
	if err != nil {
		t.Fatal(err)
	}
	session, err := agentproxy.New(agentproxy.Config{
		Upstream: upstream,
		Policy:   readOnly,
		Response: responder.Handle,
		Redact:   responder.Redact,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	// JSON is valid YAML, so kubectl reads this file as a kubeconfig.
	derived, err := json.Marshal(map[string]any{
		"apiVersion":      "v1",
		"kind":            "Config",
		"current-context": "wick-proxy",
		"clusters": []any{map[string]any{"name": "wick-proxy", "cluster": map[string]any{
			"server":                     "https://" + session.Addr(),
			"certificate-authority-data": base64.StdEncoding.EncodeToString(session.CAPEM()),
		}}},
		"users":    []any{map[string]any{"name": "wick-proxy", "user": map[string]any{"token": session.Token()}}},
		"contexts": []any{map[string]any{"name": "wick-proxy", "context": map[string]any{"cluster": "wick-proxy", "user": "wick-proxy"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := &proxy{kubeconfig: filepath.Join(dir, "kubeconfig"), cacheDir: filepath.Join(dir, "cache"), context: "wick-proxy"}
	if err := os.WriteFile(p.kubeconfig, derived, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// command returns a kubectl command that reaches the cluster through the
// proxy only.
func (p *proxy) command(args ...string) *exec.Cmd {
	if !p.fromEnv {
		args = append([]string{"--kubeconfig", p.kubeconfig, "--context", p.context, "--cache-dir", p.cacheDir}, args...)
	}
	cmd := exec.Command("kubectl", args...)
	cmd.Env = append(os.Environ(), "HOME="+env.home, "KUBECONFIG="+p.kubeconfig, "KUBECACHEDIR="+p.cacheDir)
	return cmd
}

// kubectl runs through the proxy only. It returns stdout and stderr.
func (p *proxy) kubectl(args ...string) (stdout, stderr string, err error) {
	cmd := p.command(args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

// checkProxySample runs kubectl through the proxy. The command must succeed,
// print every string in keep, and print no secret on stdout or stderr.
func checkProxySample(t *testing.T, p *proxy, secrets []secret, keep []string, args ...string) string {
	t.Helper()
	stdout := runProxySample(t, p, secrets, args...)
	for _, k := range missing(stdout, keep) {
		t.Errorf("the output does not contain %q:\n%s", k, stdout)
	}
	return stdout
}

// checkProxySampleUntil is checkProxySample for a state that the cluster
// shows only some of the time. It runs kubectl until the output has every
// string in keep, or until the timeout ends. Every attempt must succeed and
// print no secret.
func checkProxySampleUntil(t *testing.T, timeout time.Duration, p *proxy, secrets []secret, keep []string, args ...string) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		stdout := runProxySample(t, p, secrets, args...)
		lost := missing(stdout, keep)
		if t.Failed() || len(lost) == 0 {
			return stdout
		}
		if time.Now().After(deadline) {
			for _, k := range lost {
				t.Errorf("the output does not contain %q in %s:\n%s", k, timeout, stdout)
			}
			return stdout
		}
		time.Sleep(pollStep)
	}
}

// runProxySample runs kubectl through the proxy once. The command must
// succeed, print something, and print no secret on stdout or stderr.
func runProxySample(t *testing.T, p *proxy, secrets []secret, args ...string) string {
	t.Helper()
	stdout, stderr, err := p.kubectl(args...)
	if err != nil {
		t.Fatalf("kubectl %s: %v: %s", strings.Join(args, " "), err, stderr)
	}
	if strings.TrimSpace(stdout) == "" {
		t.Errorf("kubectl %s printed nothing", strings.Join(args, " "))
	}
	for _, s := range secrets {
		if strings.Contains(stdout, s.value) || strings.Contains(stderr, s.value) {
			t.Errorf("%s%s", leakPrefix, s.class)
		}
	}
	return stdout
}

// missing returns the strings in keep that the output does not contain. Runs
// of white space count as one space.
func missing(stdout string, keep []string) []string {
	flat := squash(stdout)
	var out []string
	for _, k := range keep {
		if !strings.Contains(flat, k) {
			out = append(out, k)
		}
	}
	return out
}

// awsKeyID returns an AWS access key ID that the detector of the proxy
// reports. The rule rejects some random values, such as values with low
// entropy.
func awsKeyID(t *testing.T) string {
	t.Helper()
	detector, err := detect.New()
	if err != nil {
		t.Fatal(err)
	}
	detector.DisableRules([]string{"ipv4", "ipv6"})
	for range 100 {
		key := "AKIA" + randFrom(base32, 16)
		if out, _ := format.ProcessPlain(key, detector, redact.Redacted); !strings.Contains(out, key) {
			return key
		}
	}
	t.Fatal("the detector reported none of 100 generated AWS key IDs")
	return ""
}

func TestKubectlThroughProxy(t *testing.T) {
	p := startProxy(t)
	pod := fixtures.pod
	masked := b64("[REDACTED]")
	allSecretForms := append(secretValues("json"), secretValues("yaml")...)

	t.Run("get secret json", func(t *testing.T) {
		// The direct output must hold the values, or the sample tests nothing.
		raw, err := kubectl("", "get", "secret", secretName, "-n", namespace, "-o", "json")
		if err != nil || !usable(raw, secretValues("json"), nil) {
			t.Fatalf("the direct kubectl output does not hold the Secret values: %v", err)
		}
		checkProxySample(t, p, allSecretForms,
			[]string{`"kind": "Secret"`, `"name": "` + secretName + `"`, `"namespace": "` + namespace + `"`,
				`"DATABASE_URL": "` + masked + `"`, `"notes.txt": "` + masked + `"`},
			"get", "secret", secretName, "-n", namespace, "-o", "json")
	})
	t.Run("get secret yaml", func(t *testing.T) {
		checkProxySample(t, p, allSecretForms,
			[]string{"kind: Secret", "name: " + secretName, "DATABASE_URL: " + masked},
			"get", "secret", secretName, "-n", namespace, "-o", "yaml")
	})
	t.Run("get secrets table", func(t *testing.T) {
		checkProxySample(t, p, allSecretForms, []string{"NAME", secretName, "Opaque"}, "get", "secrets", "-n", namespace)
	})
	t.Run("get secrets list", func(t *testing.T) {
		checkProxySample(t, p, allSecretForms, []string{`"name": "` + secretName + `"`, masked}, "get", "secrets", "-n", namespace, "-o", "json")
	})
	t.Run("watch secrets", func(t *testing.T) {
		out := checkProxySample(t, p, allSecretForms, []string{secretName},
			"get", "--raw", "/api/v1/namespaces/"+namespace+"/secrets?watch=true&timeoutSeconds=2")
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			var event struct{ Type string }
			if err := json.Unmarshal([]byte(line), &event); err != nil || event.Type == "" || event.Type == "ERROR" {
				t.Errorf("watch line is not an event: %.200s", line)
			}
		}
	})
	t.Run("get pods table", func(t *testing.T) {
		// The pod shows CrashLoopBackOff only between its restarts.
		checkProxySampleUntil(t, 2*time.Minute, p, fixtures.podSecrets, []string{"NAME", "STATUS", pod, "CrashLoopBackOff"},
			"get", "pods", "-n", namespace, "-o", "wide")
	})
	t.Run("get pod json", func(t *testing.T) {
		checkProxySample(t, p, fixtures.podSecrets,
			[]string{`"name": "` + pod + `"`, `"namespace": "` + namespace + `"`, `"image": "` + image + `"`},
			"get", "pod", pod, "-n", namespace, "-o", "json")
	})
	t.Run("describe pod", func(t *testing.T) {
		checkProxySample(t, p, fixtures.podSecrets, []string{namespace, image, "Exit Code: 1"}, "describe", "pod", pod, "-n", namespace)
	})
	t.Run("get deployment json", func(t *testing.T) {
		checkProxySample(t, p, fixtures.podSecrets,
			[]string{`"name": "` + deployment + `"`, `"image": "` + image + `"`},
			"get", "deployment", deployment, "-n", namespace, "-o", "json")
	})
	t.Run("a write is denied", func(t *testing.T) {
		_, stderr, err := p.kubectl("delete", "secret", secretName, "-n", namespace)
		if err == nil || !strings.Contains(stderr, "denied by agent policy") {
			t.Errorf("delete through the proxy: err %v, stderr %s", err, stderr)
		}
	})
}

// A CRD schema can hold a credential in a default. The proxy must redact it
// in the OpenAPI document, and kubectl explain must still work.
func TestProxyExplain(t *testing.T) {
	credential := awsKeyID(t)
	crd, err := json.Marshal(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": crdName},
		"spec": map[string]any{
			"group": crdGroup,
			"scope": "Namespaced",
			"names": map[string]any{"plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList"},
			"versions": []any{map[string]any{
				"name": "v1", "served": true, "storage": true,
				"schema": map[string]any{"openAPIV3Schema": map[string]any{
					"type": "object",
					"properties": map[string]any{"spec": map[string]any{
						"type":        "object",
						"description": "The wanted state of the widget.",
						"properties": map[string]any{"token": map[string]any{
							"type": "string", "default": credential, "description": crdFieldText,
						}},
					}},
				}},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kubectl(string(crd), "apply", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = kubectl("", "delete", "crd", crdName, "--wait=false") })
	if _, err := kubectl("", "wait", "--for=condition=Established", "crd/"+crdName, "--timeout=60s"); err != nil {
		t.Fatal(err)
	}

	// The API server publishes the schema a short time after the CRD is
	// established.
	docPath := "/openapi/v3/apis/" + crdGroup + "/v1"
	deadline := time.Now().Add(time.Minute)
	for {
		raw, err := kubectl("", "get", "--raw", docPath)
		if err == nil && strings.Contains(raw, credential) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the direct OpenAPI document does not hold the credential, so the sample does not test it: %v", err)
		}
		time.Sleep(pollStep)
	}

	p := startProxy(t)
	secrets := []secret{{"credential in the CRD schema", credential}}
	t.Run("openapi document", func(t *testing.T) {
		checkProxySample(t, p, secrets, []string{crdFieldText, `"default":"[REDACTED]"`}, "get", "--raw", docPath)
	})
	t.Run("openapi index", func(t *testing.T) {
		checkProxySample(t, p, secrets, []string{"apis/" + crdGroup + "/v1", "?hash="}, "get", "--raw", "/openapi/v3")
	})
	t.Run("explain the custom resource", func(t *testing.T) {
		checkProxySample(t, p, secrets, []string{"KIND: Widget", "token", crdFieldText}, "explain", "widgets.spec")
	})
	t.Run("explain pods", func(t *testing.T) {
		checkProxySample(t, p, secrets, []string{"KIND: Pod", "containers", "nodeName"}, "explain", "pods.spec")
	})
	t.Run("get the custom resource list", func(t *testing.T) {
		out := checkProxySample(t, p, secrets, []string{`"kind": "List"`}, "get", "widgets", "-A", "-o", "json")
		if strings.Contains(out, "error") {
			t.Errorf("unexpected output: %s", out)
		}
	})
}
