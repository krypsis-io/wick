package agentproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Policy is the read-only policy of a session. Decide is the function for
// Config.Policy. The built-in rules apply with or without a policy file.
type Policy struct {
	// RedactIPs is the redact_ips key of the policy file. The command layer
	// passes it to the detector configuration.
	RedactIPs bool

	allow  []string
	deny   []string
	source string
	hash   string
}

const (
	policyFileName = "agent-policy.yaml"
	maxPolicyFile  = 1 << 20
)

// BuiltinPolicy returns the policy of a session with no policy file.
func BuiltinPolicy() *Policy { return &Policy{} }

// DefaultPolicyPath returns the path of the policy file in the user config
// directory, which is the directory of the global wick config file.
func DefaultPolicyPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("agentproxy: cannot find the user config directory: %w", err)
	}
	return filepath.Join(home, ".config", "wick", policyFileName), nil
}

// LoadPolicy reads the policy file from the user config directory. It never
// reads from the working directory, because an agent can edit files in the
// repository that it works in. A missing file gives the built-in policy. Any
// other failure is an error, so that a session cannot start with a policy
// that is weaker than the file asks for.
func LoadPolicy() (*Policy, error) {
	path, err := DefaultPolicyPath()
	if err != nil {
		return nil, err
	}
	return loadPolicyFile(path)
}

func loadPolicyFile(path string) (*Policy, error) {
	// A relative home directory would make the path depend on the working
	// directory.
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("agentproxy: the policy file path %q is not absolute", path)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return BuiltinPolicy(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("agentproxy: cannot read the policy file: %w", err)
	}
	// A symbolic link or a file that other users can write would let someone
	// other than the owner change the policy.
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("agentproxy: the policy file %s is a symbolic link", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("agentproxy: the policy file %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("agentproxy: the policy file %s can be written by other users (mode %v)", path, info.Mode().Perm())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("agentproxy: cannot read the policy file: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyFile+1))
	if err != nil {
		return nil, fmt.Errorf("agentproxy: cannot read the policy file: %w", err)
	}
	if len(data) > maxPolicyFile {
		return nil, fmt.Errorf("agentproxy: the policy file %s is larger than %d bytes", path, maxPolicyFile)
	}
	p, err := parsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("agentproxy: policy file %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	p.source = path
	p.hash = hex.EncodeToString(sum[:])
	return p, nil
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// parsePolicy reads the YAML nodes directly. A decode into a struct cannot
// tell a key with no value from a key that is not in the file, and a key
// with no value must not turn a limit off without notice: a list where every
// entry is a comment has no value.
func parsePolicy(data []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return &Policy{}, nil
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file has more than one YAML document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("the file is not a YAML document")
	}

	p := &Policy{}
	err := eachKey(doc.Content[0], "the file", func(key string, value *yaml.Node) error {
		switch key {
		case "namespaces":
			return eachKey(value, "namespaces", func(key string, value *yaml.Node) error {
				var err error
				switch key {
				case "allow":
					p.allow, err = namespaceList(value, "namespaces.allow")
				case "deny":
					p.deny, err = namespaceList(value, "namespaces.deny")
				default:
					err = fmt.Errorf("namespaces.%s is not a policy key", key)
				}
				return err
			})
		case "redact_ips":
			if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!bool" {
				return errors.New("redact_ips is not true or false")
			}
			return value.Decode(&p.RedactIPs)
		}
		return fmt.Errorf("%s is not a policy key", key)
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// eachKey calls fn for each key of a mapping that has one key or more. It
// returns an error for a duplicate key and for a key that is not plain text.
func eachKey(node *yaml.Node, what string, fn func(key string, value *yaml.Node) error) error {
	if node.Kind != yaml.MappingNode || len(node.Content) == 0 {
		return fmt.Errorf("%s has no keys; remove it or give it a value", what)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			return fmt.Errorf("%s has a key that is not a name", what)
		}
		if seen[key.Value] {
			return fmt.Errorf("the key %s is in %s more than once", key.Value, what)
		}
		seen[key.Value] = true
		if err := fn(key.Value, node.Content[i+1]); err != nil {
			return err
		}
	}
	return nil
}

// namespaceList reads a list of namespace names. A list with no names could
// mean all namespaces or none, so it is an error, with or without brackets.
func namespaceList(node *yaml.Node, what string) ([]string, error) {
	if node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return nil, fmt.Errorf("%s is not a list with one name or more; remove the key to set no limit", what)
	}
	names := make([]string, 0, len(node.Content))
	for _, item := range node.Content {
		if item.Kind != yaml.ScalarNode || item.ShortTag() == "!!null" || !dnsLabel.MatchString(item.Value) {
			return nil, fmt.Errorf("%s: %q is not a namespace name", what, item.Value)
		}
		names = append(names, item.Value)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// Source returns the path of the policy file, or an empty string for the
// built-in policy.
func (p *Policy) Source() string { return p.source }

// Hash returns the SHA-256 hash of the policy file in hex, or an empty string
// for the built-in policy.
func (p *Policy) Hash() string { return p.hash }

// Decide returns the decision of the first rule that matches the request.
// A request that matches no rule is denied.
func (p *Policy) Decide(r *Request) Decision {
	if r == nil {
		return Decision{}
	}
	for _, rule := range policyRules {
		message, ok := rule.match(p, r)
		if !ok {
			continue
		}
		if rule.allow {
			return Decision{Allow: true}
		}
		return Decision{Message: message}
	}
	return Decision{}
}

// Explain prints the rules that Decide uses, in the same order, and the
// settings from the policy file.
func (p *Policy) Explain(w io.Writer) error {
	var b strings.Builder
	b.WriteString("wick agent policy\n")
	if p.source == "" {
		b.WriteString("source: built-in, no policy file\n")
	} else {
		fmt.Fprintf(&b, "source: %s\nsha256: %s\n", p.source, p.hash)
	}
	b.WriteString("\nRules, in order. The first rule that matches a request decides.\nA request that matches no rule is denied.\n\n")
	for i, rule := range policyRules {
		effect := "deny "
		if rule.allow {
			effect = "allow"
		}
		fmt.Fprintf(&b, "%3d. %s  %s\n", i+1, effect, rule.desc)
	}
	b.WriteString("\nnamespaces:\n")
	fmt.Fprintf(&b, "  allow: %s\n", listOr(p.allow, "all namespaces"))
	fmt.Fprintf(&b, "  deny: %s\n", listOr(p.deny, "none"))
	if !p.limitsNamespaces() {
		b.WriteString("  The policy does not limit namespaces, so the namespace rules match no request.\n")
	}
	fmt.Fprintf(&b, "redact_ips: %t\n", p.RedactIPs)
	_, err := io.WriteString(w, b.String())
	return err
}

func listOr(names []string, empty string) string {
	if len(names) == 0 {
		return empty
	}
	return strings.Join(names, ", ")
}

func (p *Policy) limitsNamespaces() bool { return len(p.allow) > 0 || len(p.deny) > 0 }

func (p *Policy) namespacePermitted(ns string) bool {
	if slices.Contains(p.deny, ns) {
		return false
	}
	return len(p.allow) == 0 || slices.Contains(p.allow, ns)
}

// rule is one row of the policy table. match reports whether the row applies
// to the request. For a deny row it also returns the text of the 403 response.
type rule struct {
	allow bool
	desc  string
	match func(p *Policy, r *Request) (message string, ok bool)
}

// policyRules is the one table that Decide enforces and Explain prints.
var policyRules = buildRules()

const (
	helmMessage       = "wick: Helm is not supported through the agent proxy: releases are stored in Secrets, and the proxy masks Secret data"
	dryRunMessage     = "wick: dry-run requests are denied by agent policy: the proxy is read-only"
	clusterWideMsg    = "wick: a request across all namespaces is denied by agent policy: the policy limits namespaces"
	helmReleasePrefix = "sh.helm.release.v1."
)

// builtinDeny is a request shape that can create a credential or carry data
// that the response stage cannot redact. The names are compared without case,
// in every API group and version, and for every verb: kubectl starts exec
// with a GET.
type builtinDeny struct {
	label       string
	resource    string
	subresource string
}

var builtinDenies = []builtinDeny{
	{"pods/exec", "pods", "exec"},
	{"pods/attach", "pods", "attach"},
	{"pods/portforward", "pods", "portforward"},
	{"*/proxy", "", "proxy"},
	{"serviceaccounts/token", "serviceaccounts", "token"},
	{"certificatesigningrequests", "certificatesigningrequests", ""},
}

func (b builtinDeny) matches(r *Request) bool {
	if !r.IsResource {
		return false
	}
	if b.resource != "" && !strings.EqualFold(r.Resource, b.resource) {
		return false
	}
	if b.subresource == "" {
		return true
	}
	if strings.EqualFold(r.Subresource, b.subresource) {
		return true
	}
	// /api/v1/proxy/... is the removed proxy path form.
	return b.subresource == "proxy" && r.Verb == "proxy"
}

// selfReviews are the requests that kubectl auth can-i and kubectl auth
// whoami send. They are POST requests that save nothing.
var selfReviews = map[string]bool{
	"authorization.k8s.io/selfsubjectaccessreviews": true,
	"authorization.k8s.io/selfsubjectrulesreviews":  true,
	"authentication.k8s.io/selfsubjectreviews":      true,
}

// clusterScoped lists the built-in resources that have no namespace, as
// group/resource. The proxy has no discovery client, and a discovery answer
// is not a safe policy input. A resource that is not in this list counts as
// namespaced, so a cluster-scoped custom resource is denied while the policy
// limits namespaces.
//
// The namespaces resource is not in the list. A list of namespaces returns
// the objects of namespaces outside the limit, and a request for one
// namespace carries that namespace in its path.
var clusterScoped = map[string]bool{
	"/nodes":                                                         true,
	"/persistentvolumes":                                             true,
	"/componentstatuses":                                             true,
	"rbac.authorization.k8s.io/clusterroles":                         true,
	"rbac.authorization.k8s.io/clusterrolebindings":                  true,
	"storage.k8s.io/storageclasses":                                  true,
	"storage.k8s.io/csidrivers":                                      true,
	"storage.k8s.io/csinodes":                                        true,
	"storage.k8s.io/volumeattachments":                               true,
	"storage.k8s.io/volumeattributesclasses":                         true,
	"apiextensions.k8s.io/customresourcedefinitions":                 true,
	"apiregistration.k8s.io/apiservices":                             true,
	"scheduling.k8s.io/priorityclasses":                              true,
	"node.k8s.io/runtimeclasses":                                     true,
	"networking.k8s.io/ingressclasses":                               true,
	"networking.k8s.io/ipaddresses":                                  true,
	"networking.k8s.io/servicecidrs":                                 true,
	"admissionregistration.k8s.io/mutatingwebhookconfigurations":     true,
	"admissionregistration.k8s.io/validatingwebhookconfigurations":   true,
	"admissionregistration.k8s.io/validatingadmissionpolicies":       true,
	"admissionregistration.k8s.io/validatingadmissionpolicybindings": true,
	"admissionregistration.k8s.io/mutatingadmissionpolicies":         true,
	"admissionregistration.k8s.io/mutatingadmissionpolicybindings":   true,
	"flowcontrol.apiserver.k8s.io/flowschemas":                       true,
	"flowcontrol.apiserver.k8s.io/prioritylevelconfigurations":       true,
	"resource.k8s.io/deviceclasses":                                  true,
	"resource.k8s.io/devicetaintrules":                               true,
	"resource.k8s.io/resourceslices":                                 true,
	"certificates.k8s.io/clustertrustbundles":                        true,
	"metrics.k8s.io/nodes":                                           true,
	"storagemigration.k8s.io/storageversionmigrations":               true,
	"internal.apiserver.k8s.io/storageversions":                      true,
}

func isReadVerb(verb string) bool { return verb == "get" || verb == "list" || verb == "watch" }

func isReadMethod(method string) bool { return method == http.MethodGet || method == http.MethodHead }

func buildRules() []rule {
	rules := []rule{{
		desc: "dry-run: a request with a dryRun query parameter",
		match: func(_ *Policy, r *Request) (string, bool) {
			return dryRunMessage, r.DryRun
		},
	}}
	for _, b := range builtinDenies {
		rules = append(rules, rule{
			desc: "built-in: " + b.label + ", for every verb",
			match: func(_ *Policy, r *Request) (string, bool) {
				return "wick: " + b.label + " is denied by agent policy", b.matches(r)
			},
		})
	}
	return append(rules,
		rule{
			desc: "Helm: Secrets and ConfigMaps with a name that starts with " + helmReleasePrefix + " or a label selector with owner=helm",
			match: func(_ *Policy, r *Request) (string, bool) {
				return helmMessage, isHelm(r)
			},
		},
		rule{
			allow: true,
			desc:  "GET or HEAD of discovery (/api, /apis and their group and version paths), /version, /healthz, /openapi/v2 and /openapi/v3",
			match: func(_ *Policy, r *Request) (string, bool) {
				return "", !r.IsResource && isReadMethod(r.Method) && allowedNonResource(r.Path)
			},
		},
		rule{
			desc: "every other path that is not a resource path, such as /metrics",
			match: func(_ *Policy, r *Request) (string, bool) {
				if r.IsResource {
					return "", false
				}
				if !isReadMethod(r.Method) {
					return "wick: " + methodName(r.Method) + " requests are denied by agent policy: the proxy is read-only", true
				}
				return "wick: " + pathClass(r.Path) + " is denied by agent policy", true
			},
		},
		rule{
			allow: true,
			desc:  "POST to selfsubjectaccessreviews, selfsubjectrulesreviews and selfsubjectreviews (kubectl auth can-i, kubectl auth whoami)",
			match: func(_ *Policy, r *Request) (string, bool) {
				return "", r.Method == http.MethodPost && r.Verb == "create" &&
					r.Namespace == "" && r.Name == "" && r.Subresource == "" &&
					selfReviews[r.Group+"/"+r.Resource]
			},
		},
		rule{
			desc: "every verb other than get, list and watch, and every method other than GET and HEAD",
			match: func(_ *Policy, r *Request) (string, bool) {
				if !isReadVerb(r.Verb) {
					return "wick: " + verbName(r.Verb) + " is denied by agent policy: the proxy is read-only", true
				}
				// The API server gives a path with the watch prefix the watch
				// verb for every method, and an aggregated API server then
				// receives the request with its method.
				if !isReadMethod(r.Method) {
					return "wick: " + methodName(r.Method) + " requests are denied by agent policy: the proxy is read-only", true
				}
				return "", false
			},
		},
		rule{
			desc: "a request in a namespace that the policy does not permit, when the policy limits namespaces",
			match: func(p *Policy, r *Request) (string, bool) {
				if !p.limitsNamespaces() || r.Namespace == "" || p.namespacePermitted(r.Namespace) {
					return "", false
				}
				if !dnsLabel.MatchString(r.Namespace) {
					return "wick: the namespace is denied by agent policy", true
				}
				return "wick: namespace " + r.Namespace + " is denied by agent policy", true
			},
		},
		rule{
			desc: "a request across all namespaces for a namespaced resource or for the list of namespaces, when the policy limits namespaces",
			match: func(p *Policy, r *Request) (string, bool) {
				return clusterWideMsg, p.limitsNamespaces() && r.Namespace == "" && !clusterScoped[r.Group+"/"+r.Resource]
			},
		},
		rule{
			allow: true,
			desc:  "get, list and watch of resources",
			match: func(_ *Policy, r *Request) (string, bool) {
				return "", r.IsResource && isReadVerb(r.Verb) && isReadMethod(r.Method)
			},
		},
	)
}

var knownVerbs = []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "proxy"}

// verbName and methodName return text for a deny message. A value that the
// parser cannot produce is not copied into the message.
func verbName(verb string) string {
	if slices.Contains(knownVerbs, verb) {
		return verb
	}
	return "the request verb"
}

func methodName(method string) string {
	if _, ok := methodVerbs[method]; ok {
		return method
	}
	return "these"
}

var discoverySegment = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

// isDiscoveryShape reports whether the segments are api, api/VERSION, apis,
// apis/GROUP or apis/GROUP/VERSION.
func isDiscoveryShape(parts []string) bool {
	if len(parts) == 0 {
		return false
	}
	limit := 0
	switch parts[0] {
	case "api":
		limit = 2
	case "apis":
		limit = 3
	}
	if len(parts) > limit {
		return false
	}
	for _, p := range parts[1:] {
		if !discoverySegment.MatchString(p) {
			return false
		}
	}
	return true
}

// allowedNonResource matches whole paths. A prefix match would also allow
// paths such as /healthz/etcd or /openapi/v3/logs.
func allowedNonResource(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch parts[0] {
	case "api", "apis":
		return isDiscoveryShape(parts)
	case "version", "healthz":
		return len(parts) == 1
	case "openapi":
		if len(parts) == 2 {
			return parts[1] == "v2" || parts[1] == "v3"
		}
		if len(parts) < 3 || parts[1] != "v3" {
			return false
		}
		rest := parts[2:]
		return isDiscoveryShape(rest) || (len(rest) == 1 && rest[0] == "version")
	}
	return false
}

// pathClass names a denied path with fixed text, so that the message does
// not repeat text from the request.
func pathClass(path string) string {
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	switch first {
	case "":
		return "the API root path"
	case "metrics":
		return "/metrics"
	case "logs":
		return "/logs"
	case "livez", "readyz", "healthz":
		return "this health check path"
	case "openid", ".well-known":
		return "the OpenID discovery path"
	case "openapi":
		return "this OpenAPI path"
	case "api", "apis", "version":
		return "this discovery path"
	}
	return "this non-resource path"
}

// isHelm reports whether the request reads or writes Helm release storage.
// Helm keeps releases in Secrets, or in ConfigMaps with the older driver. It
// lists them with the label selector owner=helm and gets them by name.
func isHelm(r *Request) bool {
	if !r.IsResource || r.Group != "" || (r.Resource != "secrets" && r.Resource != "configmaps") {
		return false
	}
	if strings.HasPrefix(r.Name, helmReleasePrefix) {
		return true
	}
	// The API server also takes the object name of a list or watch from a
	// metadata.name field selector.
	for _, selector := range r.FieldSelector {
		for _, name := range fieldSelectorNames(selector) {
			if strings.HasPrefix(name, helmReleasePrefix) {
				return true
			}
		}
	}
	return slices.ContainsFunc(r.LabelSelector, selectsHelmOwner)
}

// fieldSelectorNames returns the value of each metadata.name=VALUE or
// metadata.name==VALUE term. It follows the field selector syntax of the API
// server: a comma separates terms, and a backslash escapes the next
// character.
func fieldSelectorNames(selector string) []string {
	var names []string
	for _, term := range splitUnescaped(selector, ',') {
		if field, value, ok := cutFieldTerm(term); ok && field == "metadata.name" {
			names = append(names, value)
		}
	}
	return names
}

func splitUnescaped(s string, sep byte) []string {
	var terms []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case sep:
			terms = append(terms, s[start:i])
			start = i + 1
		}
	}
	return append(terms, s[start:])
}

// cutFieldTerm splits FIELD=VALUE or FIELD==VALUE. It returns false for a
// term with != or with no operator.
func cutFieldTerm(term string) (field, value string, ok bool) {
	for i := 0; i < len(term); i++ {
		switch term[i] {
		case '\\':
			i++
		case '!':
			if i+1 < len(term) && term[i+1] == '=' {
				return "", "", false
			}
		case '=':
			rest := strings.TrimPrefix(term[i+1:], "=")
			return term[:i], unescapeFieldValue(rest), true
		}
	}
	return "", "", false
}

func unescapeFieldValue(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// selectsHelmOwner reports whether a label selector has the requirement
// owner=helm, owner==helm or owner in (..., helm, ...).
func selectsHelmOwner(selector string) bool {
	depth, start := 0, 0
	var terms []string
	for i := 0; i < len(selector); i++ {
		switch selector[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth <= 0 {
				terms = append(terms, selector[start:i])
				start = i + 1
			}
		}
	}
	terms = append(terms, selector[start:])
	for _, term := range terms {
		rest, ok := strings.CutPrefix(strings.TrimSpace(term), "owner")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		switch {
		case strings.HasPrefix(rest, "="):
			value := strings.TrimPrefix(strings.TrimPrefix(rest, "="), "=")
			if strings.TrimSpace(value) == "helm" {
				return true
			}
		case strings.HasPrefix(rest, "in"):
			set := strings.TrimSpace(strings.TrimPrefix(rest, "in"))
			if !strings.HasPrefix(set, "(") || !strings.HasSuffix(set, ")") {
				continue
			}
			for value := range strings.SplitSeq(set[1:len(set)-1], ",") {
				if strings.TrimSpace(value) == "helm" {
					return true
				}
			}
		}
	}
	return false
}
