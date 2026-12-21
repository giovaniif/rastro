package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func flagPost(h http.Handler, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, bytes.NewBufferString(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-Rastro-Flags", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const sampleConfig = `{"revision":0,"flags":[{"key":"new_panel","enabled":true,"rules":[{"group":"beta","conditions":[{"property":"points","op":"gte","value":10}],"percent":100}]}]}`

func TestAdminBoundaries(t *testing.T) {
	s := service{admin: "manager", read: "reader", write: "writer"}
	h := s.routes()
	for _, key := range []string{"reader", "writer", ""} {
		if flagPost(h, "/flags/state", key, sampleConfig).Code != 401 || call(h, "GET", "/flags", key, nil).Code != 401 {
			t.Fatal("unauthorized editor")
		}
	}
	if call(h, "POST", "/flags/state", "manager", []byte(sampleConfig)).Code != 403 {
		t.Fatal("missing csrf guard")
	}
	if flagPost(h, "/demo/flags/state", "manager", sampleConfig).Code == 200 {
		t.Fatal("demo modified state")
	}
	if flagPost(h, "/flags/state", "manager", strings.Replace(sampleConfig, "100", "101", 1)).Code != 422 {
		t.Fatal("bad rollout")
	}
	if call(h, "GET", "/demo/flags", "", nil).Code != 200 {
		t.Fatal("demo")
	}
}
func TestFlagsDatabase(t *testing.T) {
	url := os.Getenv("RASTRO_TEST_URL")
	if url == "" {
		t.Skip("needs disposable PG")
	}
	s := service{write: "writer", read: "reader", admin: "manager"}
	block, _ := aes.NewCipher(make([]byte, 32))
	s.box, _ = cipher.NewGCMWithRandomNonce(block)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.init(ctx, url); err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	h := s.routes()
	if w := flagPost(h, "/flags/state", "manager", sampleConfig); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if flagPost(h, "/flags/state", "manager", sampleConfig).Code != 409 {
		t.Fatal("stale overwrite")
	}
	if !strings.Contains(call(h, "GET", "/v1/flags", "reader", nil).Body.String(), "new_panel") {
		t.Fatal("read")
	}
	for _, p := range []string{"beta", "other"} {
		w := flagPost(h, "/v1/flags/evaluate", "reader", `{"id":"23","groups":["`+p+`"],"properties":{"points":12}}`)
		if w.Code != 200 || strings.Contains(w.Body.String(), "true") != (p == "beta") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if w := flagPost(h, "/flags/undo", "manager", `{"revision":1,"flags":[]}`); w.Code != 200 || strings.Contains(w.Body.String(), "new_panel") {
		t.Fatal("rollback")
	}
	if _, err := s.db.Exec(ctx, "UPDATE flag_versions SET payload=set_byte(payload,0,get_byte(payload,0)#1)"); err != nil {
		t.Fatal(err)
	}
	if call(h, "GET", "/v1/flags", "reader", nil).Code != 503 {
		t.Fatal("corrupt data accepted")
	}
}
