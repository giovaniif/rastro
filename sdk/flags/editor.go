package flags

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

//go:embed editor.html
var editor []byte

type Hints struct {
	Groups     []string `json:"groups,omitempty"`
	Properties []string `json:"properties,omitempty"`
	Example    *Flag    `json:"example,omitempty"`
	Sample     *Subject `json:"sample,omitempty"`
}

func Editor(demo bool, h Hints) http.HandlerFunc {
	raw, _ := json.Marshal(map[string]any{"demo": demo, "hints": h})
	page := bytes.Replace(editor, []byte("__SETTINGS__"), raw, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		w.Write(page)
	}
}

// Preview only evaluates the draft in the request. It has no access to stored flags.
func Preview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("X-Rastro-Flags") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		w.WriteHeader(403)
		return
	}
	var in struct {
		Flag    Flag    `json:"flag"`
		Subject Subject `json:"subject"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF || !in.Subject.Valid() || (Config{Flags: []Flag{in.Flag}}).Validate() != nil {
		w.WriteHeader(422)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(in.Flag.Decide(in.Subject))
}
