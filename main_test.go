package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"github.com/giovaniif/rastro/sdk"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture() Batch {
	return Batch{Session: "e7b0ec4d-4737-4d42-b18c-3616ed3b70a1", Platform: "ios", Version: "1.0.0", Events: []Event{{At: time.Now().UnixMilli(), Kind: "network", Status: 500, Route: "/feed"}}}
}
func call(h http.Handler, method, path, token string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestAccess(t *testing.T) {
	s := service{write: "ingest", read: "admin"}
	h := s.routes()
	if call(h, "GET", "/", "ingest", nil).Code != 401 || call(h, "POST", "/v1/batches", "admin", nil).Code != 401 {
		t.Fatal("scopes")
	}
	for _, raw := range []string{`{"user":"private"}`, `{}{}`, strings.Repeat("x", 70000)} {
		if call(h, "POST", "/v1/batches", "ingest", []byte(raw)).Code != 400 {
			t.Fatal("invalid batch accepted")
		}
	}
	b := fixture()
	b.Events[0].Route = "/secret?token=bad"
	if b.valid(time.Now()) {
		t.Fatal("query string accepted")
	}
	w := call(h, "GET", "/demo", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"demo":true`) || strings.Contains(w.Body.String(), "__DATA__") {
		t.Fatal("no demo")
	}
}
func TestDatabase(t *testing.T) {
	url := os.Getenv("RASTRO_TEST_URL")
	if url == "" {
		t.Skip("requires empty test database")
	}
	s := service{write: "ingest", read: "admin"}
	block, _ := aes.NewCipher(make([]byte, 32))
	s.box, _ = cipher.NewGCMWithRandomNonce(block)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.init(ctx, url); err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	b := fixture()
	payload, _ := json.Marshal(b)
	h := s.routes()
	for i := 0; i < 2; i++ {
		if w := call(h, "POST", "/v1/batches", "ingest", payload); w.Code != 204 {
			t.Fatal(w.Code)
		}
	}
	rows, err := s.data(ctx)
	if err != nil || len(rows) != 1 || rows[0].Session != b.Session {
		t.Fatal("deduplication or roundtrip")
	}
	if strings.Contains(call(h, "GET", "/demo", "admin", nil).Body.String(), b.Session) || !strings.Contains(call(h, "GET", "/", "admin", nil).Body.String(), b.Session) {
		t.Fatal("data isolation")
	}
	if _, err = s.db.Exec(ctx, "UPDATE batches SET payload=set_byte(payload,0,get_byte(payload,0)#1)"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.data(ctx); err == nil {
		t.Fatal("tamper accepted")
	}
}

func TestFullStack(t *testing.T) {
	for _, p := range []string{"ios", "android", "backend", "web"} {
		b := fixture()
		b.Platform = p
		b.Events[0].Kind = "log"
		b.Events[0].Level = "warn"
		b.Events[0].Component = "api"
		b.Events[0].Message = "cache.miss"
		if !b.valid(time.Now()) {
			t.Fatal(p)
		}
		b.Events[0].Message = "raw message with username"
		if b.valid(time.Now()) {
			t.Fatal("accepted free text")
		}
	}
	b := fixture()
	b.Events[0].Request = b.Session
	b.Events[0].HTTP = &sdk.HTTP{Method: "POST", Headers: http.Header{"Cookie": {"abc"}, "X-Device": {"raw"}}, Body: map[string]any{"access_token": "secret", "revision": 2}}
	if !b.valid(time.Now()) || b.Events[0].HTTP.Headers.Get("Cookie") != sdk.Mask || b.Events[0].HTTP.Body.(map[string]any)["access_token"] != sdk.Mask {
		t.Fatal("unfiltered HTTP")
	}
}
