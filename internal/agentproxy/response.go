package agentproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/krypsis-io/wick/detect"
	"github.com/krypsis-io/wick/redact"
)

var (
	errBodyTooLarge    = errors.New("the body is larger than the 64 MiB limit of the agent proxy")
	errInFlightBytes   = errors.New("the responses in progress hold too many bytes")
	errStatus          = errors.New("the status code is not one that the agent proxy forwards")
	errRedirect        = errors.New("the agent proxy does not forward redirects")
	errPartialContent  = errors.New("the agent proxy does not forward partial content")
	errContentEncoding = errors.New("the body has a content encoding")
	errContentType     = errors.New("the content type is not application/json")
	errHealthz         = errors.New("the /healthz body is larger than 256 bytes")
)

// ResponseOptions holds the parts of the response stage.
type ResponseOptions struct {
	// Detector is the detector of the session. The agent policy decides
	// whether its IP address rules are on.
	Detector *detect.Detector
	// Replacer gives the text for each sensitive value. A *Tokens gives
	// stable tokens. The response stage uses the same Replacer for JSON
	// bodies, watch streams, pod logs and proxy errors.
	Replacer redact.Replacer
}

// Responder is the response stage of one session. It builds every header and
// every body byte that the agent receives from an upstream response.
type Responder struct {
	red     redactor
	limits  limits
	limiter *limiter
}

// NewResponder returns a response stage with the limits of the design.
func NewResponder(opts ResponseOptions) (*Responder, error) {
	return newResponder(opts, defaultLimits())
}

func newResponder(opts ResponseOptions, l limits) (*Responder, error) {
	if opts.Detector == nil {
		return nil, errors.New("agentproxy: a detector is required")
	}
	if opts.Replacer == nil {
		return nil, errors.New("agentproxy: a replacer is required")
	}
	return &Responder{
		red:     redactor{detector: opts.Detector, replacer: opts.Replacer},
		limits:  l,
		limiter: newLimiter(l),
	}, nil
}

// Redact removes sensitive values from plain text. It has the signature of
// Config.Redact.
func (r *Responder) Redact(text string) string {
	return r.red.text(text)
}

// Handle checks and rewrites one upstream response. It has the signature of
// Config.Response. The path and the verb of the request select the handling,
// not the content type of the response. A response that no rule covers gives
// an error, and the session then returns 502.
func (r *Responder) Handle(req *Request, resp *http.Response) error {
	upstream := resp.Body
	from := resp.Header
	resp.Header = allowedHeaders(from)
	head := resp.Request != nil && resp.Request.Method == http.MethodHead

	fail := func(err error) error {
		_ = upstream.Close()
		return err
	}
	switch {
	case resp.StatusCode < 200:
		return fail(errStatus)
	case resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified:
		return fail(errRedirect)
	// The proxy sends a new encoding of each body, so a byte range of the
	// upstream body does not match the bytes that the agent receives.
	case resp.StatusCode == http.StatusPartialContent || len(from.Values("Content-Range")) > 0:
		return fail(errPartialContent)
	}

	s := r.limiter.acquire(isStream(req, resp))
	if s == nil {
		_ = upstream.Close()
		tooManyRequests(resp, head)
		return nil
	}
	if r.limiter.busy() {
		_ = upstream.Close()
		s.release()
		tooManyRequests(resp, head)
		return nil
	}
	fail = func(err error) error {
		_ = upstream.Close()
		s.release()
		return err
	}

	if head || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		_ = upstream.Close()
		s.release()
		resp.Body = http.NoBody
		resp.Header.Set("X-Content-Type-Options", "nosniff")
		return nil
	}
	if len(from.Values("Content-Encoding")) > 0 {
		return fail(errContentEncoding)
	}

	red := r.red.forResponse()
	if resp.Request != nil {
		if f := flowFrom(resp.Request.Context()); f != nil {
			red.replacer = countingReplacer{next: red.replacer, n: &f.redacted}
		}
	}
	if IsPodLog(req) {
		return r.podLog(resp, from, upstream, s, fail, func(text string) (string, error) {
			var out string
			if err := r.limiter.redact(s, len(text), func() error {
				out = red.text(text)
				return nil
			}); err != nil {
				return "", err
			}
			return out, nil
		})
	}

	secret := req.IsResource && req.Resource == "secrets"
	switch {
	case !req.IsResource && req.Path == "/healthz":
		return r.healthz(resp, from, upstream, s, fail, red.text)
	case !req.IsResource && req.Path == "/openapi/v3":
		return r.buffered(resp, upstream, s, fail, "application/json", decoded(red.openAPIIndex))
	case !req.IsResource && strings.HasPrefix(req.Path, "/openapi/"):
		return r.buffered(resp, upstream, s, fail, "application/json", decoded(func(v any) (any, error) {
			return red.unit(v, nil)
		}))
	}

	contentType, ok := jsonContentType(from)
	if !ok {
		return fail(errContentType)
	}
	if req.Verb == "watch" && resp.StatusCode == http.StatusOK {
		resp.Body = newWatchBody(upstream, red, secret, s, r.limits.event, r.limiter)
		resp.ContentLength = -1
		setBodyHeaders(resp.Header, contentType)
		return nil
	}
	// A request with a resource name returns one object. Without a name, or
	// for a path outside the resource paths, the body can be a list.
	collection := !req.IsResource || req.Name == ""
	return r.buffered(resp, upstream, s, fail, contentType, func(src io.Reader) ([]byte, error) {
		raw, err := decodeRawObject(src)
		if err != nil {
			return nil, err
		}
		return red.body(raw, secret, collection)
	})
}

// decoded returns a body function that decodes the whole body as one JSON
// object, applies redactTree and encodes the result.
func decoded(redactTree func(any) (any, error)) func(io.Reader) ([]byte, error) {
	return func(src io.Reader) ([]byte, error) {
		v, err := decodeStrict(src)
		if err != nil {
			return nil, err
		}
		if _, ok := v.(map[string]any); !ok {
			return nil, errNotJSON
		}
		out, err := redactTree(v)
		if err != nil {
			return nil, err
		}
		return encodeJSON(out)
	}
}

// isStream reports whether the response holds its slot for an open-ended
// time: a watch, or a pod log that follows.
func isStream(req *Request, resp *http.Response) bool {
	if req.Verb == "watch" {
		return true
	}
	if !req.IsResource || req.Group != "" || req.Resource != "pods" || req.Subresource != "log" || resp.Request == nil {
		return false
	}
	values, ok := resp.Request.URL.Query()["follow"]
	if !ok || len(values) == 0 {
		return false
	}
	switch strings.ToLower(values[0]) {
	case "false", "0":
		return false
	}
	return true
}

// forwardedHeaders are the upstream headers that the agent receives. All
// other headers are dropped. Warning is not in the list, because an
// admission webhook writes free text into it.
var forwardedHeaders = []string{
	"Audit-Id",
	"Cache-Control",
	"Date",
	"Etag",
	"Expires",
	"Last-Modified",
	"Retry-After",
	"Vary",
	"X-Kubernetes-Pf-Flowschema-Uid",
	"X-Kubernetes-Pf-Prioritylevel-Uid",
}

var headerValue = regexp.MustCompile(`^[\x20-\x7e]{0,256}$`)

func allowedHeaders(from http.Header) http.Header {
	out := make(http.Header)
	for _, name := range forwardedHeaders {
		for _, value := range from.Values(name) {
			if headerValue.MatchString(value) {
				out.Add(name, value)
			}
		}
	}
	return out
}

func setBodyHeaders(h http.Header, contentType string) {
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Del("Content-Length")
}

// The parameters of a JSON content type that the agent receives. client-go
// reads g, v and as to recognise an aggregated discovery document.
var (
	contentTypeParams = []string{"as", "charset", "g", "stream", "v"}
	contentTypeValue  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// jsonContentType returns the content type for the agent when the upstream
// content type is application/json.
func jsonContentType(from http.Header) (string, bool) {
	values := from.Values("Content-Type")
	if len(values) != 1 {
		return "", false
	}
	mediaType, params, err := mime.ParseMediaType(values[0])
	if err != nil || mediaType != "application/json" {
		return "", false
	}
	if charset, ok := params["charset"]; ok && !strings.EqualFold(charset, "utf-8") {
		return "", false
	}
	kept := make(map[string]string)
	for _, name := range contentTypeParams {
		if value, ok := params[name]; ok && contentTypeValue.MatchString(value) {
			kept[name] = value
		}
	}
	return mime.FormatMediaType(mediaType, kept), true
}

// meteredReader reads an upstream body up to the body limit and adds the
// bytes to the slot.
type meteredReader struct {
	src   io.Reader
	slot  *slot
	limit int64
	read  int64
}

func (m *meteredReader) Read(p []byte) (int, error) {
	n, err := m.src.Read(p)
	m.read += int64(n)
	if m.read > m.limit {
		return 0, errBodyTooLarge
	}
	if n > 0 && !m.slot.hold(int64(n)) {
		return 0, errInFlightBytes
	}
	return n, err
}

// slotBody is a body for the agent that holds a slot until it is closed.
type slotBody struct {
	io.Reader
	slot *slot
}

func (b *slotBody) Close() error {
	b.slot.release()
	return nil
}

// buffered reads the whole body as one JSON object and gives the agent the
// new encoding that redactBody returns.
func (r *Responder) buffered(resp *http.Response, upstream io.ReadCloser, s *slot, fail func(error) error, contentType string, redactBody func(io.Reader) ([]byte, error)) error {
	if resp.ContentLength > r.limits.body {
		return fail(errBodyTooLarge)
	}
	// The deadline of the redaction starts when the whole body is here, so
	// a slow upstream does not count toward it.
	raw, err := io.ReadAll(&meteredReader{src: upstream, slot: s, limit: r.limits.body})
	_ = upstream.Close()
	var body []byte
	if err != nil {
		// A read error can quote upstream bytes.
		err = decodeError(err)
	} else {
		err = r.limiter.redact(s, len(raw), func() error {
			var redactErr error
			body, redactErr = redactBody(bytes.NewReader(raw))
			return redactErr
		})
	}
	if errors.Is(err, errInFlightBytes) || errors.Is(err, errRedactBusy) {
		s.release()
		tooManyRequests(resp, false)
		return nil
	}
	if err != nil {
		return fail(err)
	}
	setBody(resp, body, s, contentType)
	return nil
}

// healthz handles the one plain-text path. The body is at most 256 bytes and
// goes through the detector as text.
func (r *Responder) healthz(resp *http.Response, from http.Header, upstream io.ReadCloser, s *slot, fail func(error) error, redactText func(string) string) error {
	mediaType, _, err := mime.ParseMediaType(from.Get("Content-Type"))
	if err != nil || len(from.Values("Content-Type")) != 1 || (mediaType != "text/plain" && mediaType != "application/json") {
		return fail(errContentType)
	}
	raw, err := io.ReadAll(io.LimitReader(upstream, maxHealthzBytes+1))
	_ = upstream.Close()
	if err != nil {
		return fail(errNotJSON)
	}
	if len(raw) > maxHealthzBytes {
		return fail(errHealthz)
	}
	text := redactText(strings.ToValidUTF8(string(raw), "�"))
	setBody(resp, []byte(text), s, "text/plain; charset=utf-8")
	return nil
}

// podLog gives the agent the pod log through RedactLogStream. An error on a
// log request is a one-line JSON Status, and keeps its JSON content type.
func (r *Responder) podLog(resp *http.Response, from http.Header, upstream io.ReadCloser, s *slot, fail func(error) error, redactText func(string) (string, error)) error {
	contentType := "text/plain"
	if _, ok := jsonContentType(from); ok {
		contentType = "application/json"
	} else if mediaType, _, err := mime.ParseMediaType(from.Get("Content-Type")); err != nil || len(from.Values("Content-Type")) != 1 || mediaType != "text/plain" {
		return fail(errContentType)
	}
	if resp.Request == nil || resp.Request.URL == nil {
		return fail(errors.New("the pod log response has no request"))
	}
	resp.Body = &slotCloser{ReadCloser: upstream, slot: s}
	if err := redactLogStream(resp, resp.Request.URL.Query(), redactText); err != nil {
		return fail(err)
	}
	setBodyHeaders(resp.Header, contentType)
	return nil
}

// slotCloser is an upstream body that frees its slot when it is closed.
type slotCloser struct {
	io.ReadCloser
	slot *slot
}

func (c *slotCloser) Close() error {
	err := c.ReadCloser.Close()
	c.slot.release()
	return err
}

func setBody(resp *http.Response, body []byte, s *slot, contentType string) {
	resp.Body = &slotBody{Reader: bytes.NewReader(body), slot: s}
	resp.ContentLength = int64(len(body))
	setBodyHeaders(resp.Header, contentType)
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
}

// tooManyRequests rewrites resp to a 429 Status. The response seam can only
// signal 502 with an error, so the stage replaces the response in place.
func tooManyRequests(resp *http.Response, head bool) {
	body, _ := json.Marshal(status{
		Kind:       "Status",
		APIVersion: "v1",
		Status:     "Failure",
		Message:    "wick: too many responses are in progress in the agent proxy",
		Reason:     "TooManyRequests",
		Code:       http.StatusTooManyRequests,
	})
	body = append(body, '\n')
	resp.StatusCode = http.StatusTooManyRequests
	resp.Status = "429 Too Many Requests"
	resp.Header = http.Header{}
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("Retry-After", "1")
	setBodyHeaders(resp.Header, "application/json")
	if head {
		resp.Body = http.NoBody
		return
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
}
