// Package sdk instruments JSON APIs. Callers select routes and explicitly map
// safe request fields. The SDK never forwards raw bodies, URLs or credentials.
package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const Mask = "[redacted]"

type HTTP struct {
	Method  string      `json:"method"`
	Headers http.Header `json:"headers,omitempty"`
	Body    any         `json:"body,omitempty"`
}
type Event struct {
	Kind      string   `json:"kind"`
	At        int64    `json:"at"`
	Duration  int64    `json:"durationMs,omitempty"`
	Screen    string   `json:"screen,omitempty"`
	Action    string   `json:"action,omitempty"`
	Route     string   `json:"route,omitempty"`
	Status    int      `json:"status,omitempty"`
	Request   string   `json:"requestId,omitempty"`
	Error     string   `json:"error,omitempty"`
	Frames    []string `json:"frames,omitempty"`
	HTTP      *HTTP    `json:"http,omitempty"`
	Level     string   `json:"level,omitempty"`
	Component string   `json:"component,omitempty"`
	Message   string   `json:"message,omitempty"`
}
type Batch struct {
	Session  string  `json:"session"`
	Platform string  `json:"platform"`
	Version  string  `json:"version"`
	Events   []Event `json:"events"`
}

var safeHeader = regexp.MustCompile(`(?i)^(accept|accept-encoding|content-type|content-length|content-encoding|cache-control|host|x-app-platform|x-app-version|x-request-id|x-session-id|x-views|x-tab|sec-fetch-(mode|site|dest)|x-replay)$`)
var privateKey = regexp.MustCompile(`(?i)pass|auth|cookie|secret|token|api.?key|credential|invite|otp|session|device|email|phone|address|signature|(^|_)(key|code|pin|cpf|name|value|login|user|subscription)($|_)`)
var unsafe = regexp.MustCompile(`(?i)bearer\s|basic\s|[[:cntrl:]]|@|[a-z0-9_-]{12,}\.[a-z0-9_-]{12,}\.|[a-f0-9]{32,}|[a-z2-7]{20,}`)
var keyName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

func scrub(value any, depth int) any {
	if depth > 8 {
		return Mask
	}
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			if !keyName.MatchString(k) || unsafe.MatchString(k) {
				out["hidden"] = Mask
				continue
			}
			if privateKey.MatchString(k) && x != "" {
				out[k] = Mask
			} else {
				out[k] = scrub(x, depth+1)
			}
		}
		return out
	case []any:
		for i, x := range v {
			v[i] = scrub(x, depth+1)
		}
		return v
	case string:
		if len(v) > 512 || unsafe.MatchString(v) {
			return Mask
		}
	}
	return value
}

// Sanitize is also applied independently at ingestion. Only allowlisted header
// values survive. Additional header names are retained for debugging.
func (h *HTTP) Sanitize() { h.sanitize(nil) }

func (h *HTTP) sanitize(key []byte) {
	clean := make(http.Header)
	for k, vs := range h.Headers {
		if len(clean) >= 64 {
			break
		}
		if !keyName.MatchString(k) || unsafe.MatchString(k) {
			continue
		}
		if len(vs) > 8 {
			clean.Set(k, Mask)
			continue
		}
		for _, v := range vs {
			clean.Add(k, headerValue(k, v, h.Headers.Get("Host"), key))
		}
	}
	h.Headers = clean
	h.Body = scrub(h.Body, 0)
}

type response struct {
	http.ResponseWriter
	status int
}

func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *response) WriteHeader(code int) {
	if code >= 200 && w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *response) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(p)
}

type limited struct {
	io.ReadCloser
	buf bytes.Buffer
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.ReadCloser.Read(p)
	if left := 8193 - l.buf.Len(); left > 0 {
		l.buf.Write(p[:min(n, left)])
	}
	return n, err
}

type traceKey struct{}
type trace struct{ events []Event }

// Log records a stable message identifier, never a formatted error or user input.
// Call synchronously from a handler before returning.
func Log(ctx context.Context, level, component, message string) {
	t, _ := ctx.Value(traceKey{}).(*trace)
	if t != nil && len(t.events) < 12 {
		t.events = append(t.events, Event{Kind: "log", At: time.Now().UnixMilli(), Level: level, Component: component, Message: message})
	}
}

// Middleware observes only requests accepted by Select. Emit should enqueue
// promptly. Select must supply validated IDs, a version and a route template.
type Middleware struct {
	// ReferenceKey is an optional server secret of at least 32 random bytes.
	// Without it, forwarded IP addresses are masked.
	ReferenceKey []byte
	Select       func(*http.Request) (session, requestID, version, route string)
	Body         func(route string, fields map[string]any) map[string]any
	Emit         func(Batch)
}

func (m Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, id, version, route := m.Select(r)
		if session == "" || id == "" || route == "" {
			next.ServeHTTP(w, r)
			return
		}
		started := time.Now()
		h := &HTTP{Method: r.Method, Headers: r.Header.Clone()}
		if h.Headers == nil {
			h.Headers = make(http.Header)
		}
		if r.Host != "" {
			h.Headers.Set("Host", r.Host)
		}
		body := &limited{ReadCloser: r.Body}
		if r.Body != nil {
			r.Body = body
		}
		rec := &response{ResponseWriter: w}
		tr := &trace{}
		ctx := context.WithValue(r.Context(), traceKey{}, tr)
		done := false
		defer func() {
			now := time.Now()
			if !done {
				rec.status = 500
			} else if rec.status == 0 {
				rec.status = 200
			}
			if body.buf.Len() > 0 || r.ContentLength > 0 {
				h.Body = Mask
				var fields map[string]any
				d := json.NewDecoder(&body.buf)
				d.UseNumber()
				if m.Body != nil && body.buf.Len() <= 8192 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") && d.Decode(&fields) == nil && fields != nil && d.Decode(new(any)) == io.EOF {
					h.Body = m.Body(route, fields)
				}
			}
			h.sanitize(m.ReferenceKey)
			level, msg := "info", "request.completed"
			if rec.status >= 500 {
				level, msg = "error", "request.failed"
			} else if rec.status >= 400 {
				level, msg = "warn", "request.rejected"
			}
			Log(ctx, level, "http", msg)
			for i := range tr.events {
				tr.events[i].Request = id
				tr.events[i].Route = route
			}
			tr.events = append(tr.events, Event{Kind: "server", Request: id, Route: route, HTTP: h, Status: rec.status, At: now.UnixMilli(), Duration: now.Sub(started).Milliseconds()})
			m.Emit(Batch{Platform: "backend", Version: version, Session: session, Events: tr.events})
		}()
		next.ServeHTTP(rec, r.WithContext(ctx))
		done = true
	})
}
