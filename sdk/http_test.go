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

func TestTechnicalHeaders(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	req := httptest.NewRequest("POST", "https://api.example.org/game", nil)
	for k, v := range map[string]string{
		"X-Forwarded-For":  "192.0.2.4:8000, [2001:db8::2]:443",
		"CF-Connecting-IP": "::ffff:192.0.2.4",
		"User-Agent":       "Mozilla/5.0 (Linux; Android 16; private-device) Chrome/143.0.0.0 Mobile Safari/537.36",
		"Sec-Ch-Ua":        "\"Not:A-Brand\";v=\"8\", \"Chromium\";v=\"143\"",
		"Origin":           "https://api.example.org", "Referer": "https://api.example.org/invite/private?login=hidden",
		"Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8",
		"CF-Ray":          "12cd3456789abcde-GRU", "CF-IPCountry": "BR", "Cf-Visitor": "{\"scheme\":\"https\"}",
		"X-Forwarded-Proto": "https", "Cookie": "private", "Authorization": "Bearer private", "X-Device": "private",
		"Cf-Warp-Tag-Id": "private", "Connection": "keep-alive", "Cdn-Loop": "cloudflare; loops=1",
		"Priority": "u=1, i", "Sec-Ch-Ua-Platform": "\"Android\"", "Sec-Ch-Ua-Mobile": "?1",
	} {
		req.Header.Set(k, v)
	}
	var h *HTTP
	Middleware{
		ReferenceKey: key,
		Select:       func(*http.Request) (string, string, string, string) { return "session", "request", "1", "/game" },
		Emit:         func(b Batch) { h = b.Events[len(b.Events)-1].HTTP },
	}.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cf-Connecting-Ip") != "::ffff:192.0.2.4" {
			t.Fatal("handler received a modified IP")
		}
	})).ServeHTTP(httptest.NewRecorder(), req)
	before, _ := json.Marshal(h)
	for _, v := range []string{"private", "hidden", "192.0.2", "2001:db8", "Mozilla", "Not:A-Brand"} {
		if strings.Contains(string(before), v) {
			t.Fatal("leak", v)
		}
	}
	h.Sanitize()
	after, _ := json.Marshal(h)
	if string(after) != string(before) {
		t.Fatal("ingestion changed sanitized fields")
	}
	ip := Reference(key, "ipv4", "192.0.2.4")
	if !strings.HasPrefix(ip, "ipv4#") || ip == Reference(key, "ipv4", "192.0.2.5") || ip == Reference([]byte(strings.Repeat("z", 32)), "ipv4", "192.0.2.4") {
		t.Fatal("reference not scoped")
	}
	for k, vs := range req.Header {
		want := vs[0]
		switch k {
		case "User-Agent":
			want = "Android 16 Chrome/143.0.0.0 Safari/537.36"
		case "Sec-Ch-Ua":
			want = "\"Chromium\";v=\"143\""
		case "Cf-Connecting-Ip":
			want = ip
		case "X-Forwarded-For":
			want = ip + ", " + Reference(key, "ipv6", "2001:db8::2")
		case "Referer":
			want = "https://api.example.org"
		case "X-Device", "Authorization", "Cookie", "Cf-Warp-Tag-Id":
			want = Mask
		}
		if got := h.Headers.Get(k); got != want {
			t.Errorf("%s got %q want %q", k, got, want)
		}
	}
}

func TestUntrustedHeaders(t *testing.T) {
	for k, v := range map[string]string{
		"User-Agent": "Private device ID", "Origin": "https://alice@api.example.org",
		"Referer": "https://other.example.org/code", "X-Forwarded-For": "192.0.2.1",
		"CF-Connecting-IP": "unknown", "CF-Ray": "credential", "Accept-Language": "Bearer secret",
		"Sec-Ch-Ua": "\"private\";v=\"2\"", "Priority": "unexpected",
	} {
		h := HTTP{Headers: make(http.Header)}
		h.Headers.Set("Host", "api.example.org")
		h.Headers.Set(k, v)
		h.Sanitize()
		if h.Headers.Get(k) != Mask {
			t.Error(k, "not protected")
		}
	}
	for _, ua := range []string{"okhttp/4.12.0", "CFNetwork/1474.0 Darwin/23.0.0", "CPU iPhone OS 18_3 Version/18.3 Safari/604.1"} {
		if headerValue("User-Agent", ua, "", nil) != ua {
			t.Error(ua)
		}
	}
	for _, v := range []string{"ip#123", "192.0.2.1, invalid", "fe80::1%zone", "ipv4#123456789abc"} {
		if addresses(v, []byte(strings.Repeat("x", 32))) != Mask {
			t.Error("invalid address accepted", v)
		}
	}
}
