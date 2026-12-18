package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testOrigin = "https://example.org"
	testID     = "abcdefghijklmnop0123"
	testEmail  = "hello@example.org"
	goodToken  = "good:token"
)

// fakeCap emulates Cap's siteverify endpoint. Tokens are single-use.
func fakeCap(t *testing.T, behave func(w http.ResponseWriter) bool) *httptest.Server {
	t.Helper()
	used := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if behave != nil && behave(w) {
			return
		}
		var body struct{ Secret, Response string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		ok := body.Secret == "s3cret" && body.Response == goodToken && !used[body.Response]
		if ok {
			used[body.Response] = true
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"success": ok})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestServer(t *testing.T, capURL string) *server {
	t.Helper()
	s := &server{
		origins: map[string]struct{}{testOrigin: {}},
		verify:  capVerifier(&http.Client{Timeout: 500 * time.Millisecond}, capURL, "s3cret"),
		limiter: newLimiter(100),
	}
	m := map[string]string{testID: testEmail}
	s.addresses.Store(&m)
	return s
}

func post(h http.Handler, origin, ctype, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/email", strings.NewReader(body))
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func reqBody(token, id string) string {
	b, _ := json.Marshal(map[string]string{"token": token, "id": id})
	return string(b)
}

func TestSuccessAndReplay(t *testing.T) {
	h := newTestServer(t, fakeCap(t, nil).URL).routes()

	rec := post(h, testOrigin, "application/json", reqBody(goodToken, testID))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), testEmail) {
		t.Fatalf("want 200 with email, got %d %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != testOrigin {
		t.Errorf("ACAO = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}

	rec = post(h, testOrigin, "application/json", reqBody(goodToken, testID))
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), testEmail) {
		t.Fatalf("replay: want 403, got %d %s", rec.Code, rec.Body)
	}
}

func TestRejections(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		ctype  string
		body   string
		capFn  func(w http.ResponseWriter) bool
		want   int
	}{
		{"unknown id", testOrigin, "application/json", reqBody(goodToken, "zzzzzzzzzzzzzzzzzzzz"), nil, 403},
		{"bad token", testOrigin, "application/json", reqBody("wrong", testID), nil, 403},
		{"cap 500", testOrigin, "application/json", reqBody(goodToken, testID), func(w http.ResponseWriter) bool {
			w.WriteHeader(500)
			return true
		}, 403},
		{"cap timeout", testOrigin, "application/json", reqBody(goodToken, testID), func(w http.ResponseWriter) bool {
			time.Sleep(time.Second)
			return false
		}, 403},
		{"cap garbage", testOrigin, "application/json", reqBody(goodToken, testID), func(w http.ResponseWriter) bool {
			_, _ = w.Write([]byte("not json"))
			return true
		}, 403},
		{"no origin", "", "application/json", reqBody(goodToken, testID), nil, 403},
		{"evil origin", "https://evil.example", "application/json", reqBody(goodToken, testID), nil, 403},
		{"wrong content type", testOrigin, "text/plain", reqBody(goodToken, testID), nil, 415},
		{"malformed json", testOrigin, "application/json", `{"token":`, nil, 400},
		{"unknown field", testOrigin, "application/json", `{"token":"good:token","id":"abcdefghijklmnop0123","x":1}`, nil, 400},
		{"trailing data", testOrigin, "application/json", reqBody(goodToken, testID) + `{}`, nil, 400},
		{"oversized body", testOrigin, "application/json", `{"token":"` + strings.Repeat("a", 4096) + `","id":"abcdefghijklmnop0123"}`, nil, 400},
		{"bad token charset", testOrigin, "application/json", reqBody("tok<script>", testID), nil, 400},
		{"short id", testOrigin, "application/json", reqBody(goodToken, "short"), nil, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestServer(t, fakeCap(t, tc.capFn).URL).routes()
			rec := post(h, tc.origin, tc.ctype, tc.body)
			if rec.Code != tc.want {
				t.Fatalf("want %d, got %d %s", tc.want, rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), testEmail) {
				t.Fatal("email leaked")
			}
			if tc.origin != testOrigin && rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("ACAO set for disallowed origin")
			}
		})
	}
}

func TestMethodsAndPreflight(t *testing.T) {
	h := newTestServer(t, fakeCap(t, nil).URL).routes()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/email", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: want 405, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/other", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("other path: want 404, got %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodOptions, "/email", nil)
	req.Header.Set("Origin", testOrigin)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Methods") != "POST" {
		t.Errorf("preflight: got %d %v", rec.Code, rec.Header())
	}

	req = httptest.NewRequest(http.MethodOptions, "/email", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("evil preflight: got %d %v", rec.Code, rec.Header())
	}
}

func TestRateLimit(t *testing.T) {
	s := newTestServer(t, fakeCap(t, nil).URL)
	s.limiter = newLimiter(3)
	h := s.routes()
	for i := 0; i < 3; i++ {
		if rec := post(h, testOrigin, "application/json", reqBody("x", testID)); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d limited too early", i)
		}
	}
	if rec := post(h, testOrigin, "application/json", reqBody("x", testID)); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d", rec.Code)
	}
}

func TestLimiterRefillAndEvict(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(60) // 1 token/s
	l.now = func() time.Time { return now }
	for i := 0; i < 60; i++ {
		l.allow("a")
	}
	if l.allow("a") {
		t.Fatal("bucket should be empty")
	}
	now = now.Add(time.Second)
	if !l.allow("a") {
		t.Fatal("bucket should have refilled one token")
	}
	now = now.Add(time.Hour)
	l.evict()
	if len(l.buckets) != 0 {
		t.Fatal("idle bucket not evicted")
	}
}

func TestClientIP(t *testing.T) {
	cases := []struct{ remote, xff, want string }{
		// Public peer: X-Forwarded-For is ignored.
		{"203.0.113.7:1234", "1.2.3.4", "203.0.113.7"},
		// Proxy on the docker network: trust its header.
		{"172.18.0.5:1234", "1.2.3.4", "1.2.3.4"},
		// Right-most entry (appended by the proxy) wins.
		{"172.18.0.5:1234", "6.6.6.6, 1.2.3.4", "1.2.3.4"},
		{"127.0.0.1:1234", "", "127.0.0.1"},
		{"172.18.0.5:1234", "garbage", "172.18.0.5"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodPost, "/email", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := clientIP(r); got != tc.want {
			t.Errorf("clientIP(%s, %q) = %s, want %s", tc.remote, tc.xff, got, tc.want)
		}
	}
}

func TestLoadAddresses(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) string {
		p := filepath.Join(dir, "a.json")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if m, err := loadAddresses(write(`{"abcdefghijklmnop0123":"a@b.org"}`)); err != nil || m["abcdefghijklmnop0123"] != "a@b.org" {
		t.Fatalf("valid file: %v %v", m, err)
	}
	for _, bad := range []string{
		`{"short":"a@b.org"}`,
		`{"abcdefghijklmnop0123":"not an address"}`,
		`{"abcdefghijklmnop0123":"Name <a@b.org>"}`,
		`[]`,
		`{`,
	} {
		if _, err := loadAddresses(write(bad)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{
		"CAP_VERIFY_URL":  "http://cap:3000/key/siteverify",
		"CAP_SECRET":      "s",
		"ALLOWED_ORIGINS": "https://a.org, https://b.org",
	}
	get := func(k string) string { return env[k] }
	c, err := configFromEnv(get)
	if err != nil || len(c.origins) != 2 || c.listen != ":8080" || c.addressesFile != "/config/addresses.json" {
		t.Fatalf("got %+v, %v", c, err)
	}
	for _, k := range []string{"CAP_VERIFY_URL", "CAP_SECRET", "ALLOWED_ORIGINS"} {
		saved := env[k]
		env[k] = ""
		if _, err := configFromEnv(get); err == nil {
			t.Errorf("missing %s accepted", k)
		}
		env[k] = saved
	}
}
