package sdk

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTrace(t *testing.T) {
	const raw = `{"cmd":"pick:2","value":"free text","extra":[{"secret":"hidden"}]}`
	var batch Batch
	h := Middleware{
		Select: func(*http.Request) (string, string, string, string) { return "session", "request", "1", "/api" },
		Body:   func(_ string, f map[string]any) map[string]any { return f },
		Emit:   func(b Batch) { batch = b },
	}.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if string(b) != raw || r.Header.Get("Authorization") != "Bearer abc" {
			t.Fatal("request changed")
		}
		Log(r.Context(), "info", "service", "started")
		w.WriteHeader(400)
	}))
	req := httptest.NewRequest("POST", "/api?token=private", strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer abc")
	req.Header.Add("Accept", "text/plain")
	req.Header.Add("Accept", "application/json")
	req.Header.Set("X-Device", "sensitive")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if len(batch.Events) != 3 || batch.Events[2].Status != 400 || batch.Events[0].Request != "request" || len(batch.Events[2].HTTP.Headers.Values("Accept")) != 2 {
		t.Fatal("missing trace")
	}
	out, _ := json.Marshal(batch)
	for _, v := range []string{"free text", "hidden", "sensitive", "Bearer abc", "private"} {
		if strings.Contains(string(out), v) {
			t.Fatal("leak", v)
		}
	}
	if !strings.Contains(string(out), "pick:2") {
		t.Fatal("missing safe body")
	}
}
