// Command mailgate reveals email addresses only to clients that solved a Cap
// (https://capjs.js.org) proof-of-work challenge.
//
// A static website embeds an opaque address ID. The browser solves a Cap
// challenge and sends {"token": <cap token>, "id": <address id>} to POST /email.
// mailgate redeems the token at Cap's siteverify endpoint and, on success,
// returns the address mapped to the ID in a mounted JSON config file.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	idRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9:_\-.]{1,512}$`)
)

const (
	maxBodyBytes       = 2 << 10  // request body limit
	maxVerifyRespBytes = 64 << 10 // siteverify response limit
	maxConfigBytes     = 1 << 20  // address file limit
)

// ---------------------------------------------------------------------------
// Configuration

type config struct {
	verifyURL     string
	secret        string
	origins       map[string]struct{}
	addressesFile string
	listen        string
	ratePerMin    int
}

func configFromEnv(getenv func(string) string) (config, error) {
	c := config{
		verifyURL:     getenv("CAP_VERIFY_URL"),
		secret:        getenv("CAP_SECRET"),
		addressesFile: getenv("ADDRESSES_FILE"),
		listen:        getenv("LISTEN"),
		origins:       map[string]struct{}{},
		ratePerMin:    5,
	}
	if c.addressesFile == "" {
		c.addressesFile = "/config/addresses.json"
	}
	if c.listen == "" {
		c.listen = ":8080"
	}
	if c.verifyURL == "" {
		return c, errors.New("CAP_VERIFY_URL is required")
	}
	if !strings.HasPrefix(c.verifyURL, "http://") && !strings.HasPrefix(c.verifyURL, "https://") {
		return c, errors.New("CAP_VERIFY_URL must be an http(s) URL")
	}
	if c.secret == "" {
		return c, errors.New("CAP_SECRET is required")
	}
	for _, o := range strings.Split(getenv("ALLOWED_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			c.origins[o] = struct{}{}
		}
	}
	if len(c.origins) == 0 {
		return c, errors.New("ALLOWED_ORIGINS is required")
	}
	if v := getenv("RATE_PER_MIN"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return c, errors.New("RATE_PER_MIN must be a positive integer")
		}
		c.ratePerMin = n
	}
	return c, nil
}

// loadAddresses reads and validates the {"<id>": "<email>"} mapping file.
func loadAddresses(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, errors.New("address file too large")
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse address file: %w", err)
	}
	for id, addr := range m {
		if !idRe.MatchString(id) {
			return nil, fmt.Errorf("invalid id %q: must match %s", id, idRe)
		}
		parsed, err := mail.ParseAddress(addr)
		if err != nil || parsed.Address != addr || parsed.Name != "" {
			return nil, fmt.Errorf("invalid address for id %q: must be a bare address like user@example.org", id)
		}
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Cap verification

type verifyFunc func(ctx context.Context, token string) bool

func capVerifier(client *http.Client, url, secret string) verifyFunc {
	return func(ctx context.Context, token string) bool {
		body, _ := json.Marshal(map[string]string{"secret": secret, "response": token})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			slog.Warn("siteverify request failed", "err", err)
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			slog.Warn("siteverify non-200", "status", resp.StatusCode)
			return false
		}
		var out struct {
			Success bool `json:"success"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxVerifyRespBytes)).Decode(&out); err != nil {
			return false
		}
		return out.Success
	}
}

// ---------------------------------------------------------------------------
// Per-IP token bucket rate limiter

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64 // tokens per second
	burst   float64
	maxKeys int
	now     func() time.Time
}

func newLimiter(perMin int) *limiter {
	return &limiter{
		buckets: map[string]*bucket{},
		rate:    float64(perMin) / 60,
		burst:   float64(perMin),
		maxKeys: 100_000,
		now:     time.Now,
	}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			// Bound memory under a flood of distinct IPs.
			l.buckets = map[string]*bucket{}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evict drops buckets that have been idle long enough to be full again.
func (l *limiter) evict() {
	l.mu.Lock()
	defer l.mu.Unlock()
	full := time.Duration(l.burst/l.rate*float64(time.Second)) + time.Minute
	cutoff := l.now().Add(-full)
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}

// clientIP returns the peer address, or the right-most X-Forwarded-For entry
// when the peer is a loopback/private address (i.e. the reverse proxy on the
// same host / docker network). The right-most entry is the one appended by
// that proxy, so clients cannot spoof it.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer != nil && (peer.IsLoopback() || peer.IsPrivate()) {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	return host
}

// ---------------------------------------------------------------------------
// HTTP handler

type server struct {
	origins   map[string]struct{}
	addresses atomic.Pointer[map[string]string]
	verify    verifyFunc
	limiter   *limiter
}

type emailRequest struct {
	Token string `json:"token"`
	ID    string `json:"id"`
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/email", s.handleEmail)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})
	return mux
}

func (s *server) handleEmail(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	id := ""
	status := http.StatusOK
	defer func() {
		slog.Info("request", "method", r.Method, "status", status, "ip", ip, "id", id)
	}()
	fail := func(code int, msg string) {
		status = code
		writeJSON(w, code, map[string]string{"error": msg})
	}

	w.Header().Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	_, originOK := s.origins[origin]
	if originOK {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}

	switch r.Method {
	case http.MethodOptions:
		if !originOK {
			fail(http.StatusForbidden, "origin not allowed")
			return
		}
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Max-Age", "600")
		status = http.StatusNoContent
		w.WriteHeader(status)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, OPTIONS")
		fail(http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if !originOK {
		fail(http.StatusForbidden, "origin not allowed")
		return
	}
	if !s.limiter.allow(ip) {
		w.Header().Set("Retry-After", "60")
		fail(http.StatusTooManyRequests, "too many requests")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		fail(http.StatusUnsupportedMediaType, "expected application/json")
		return
	}

	var req emailRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		fail(http.StatusBadRequest, "bad request")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		fail(http.StatusBadRequest, "bad request")
		return
	}
	if !tokenRe.MatchString(req.Token) || !idRe.MatchString(req.ID) {
		fail(http.StatusBadRequest, "bad request")
		return
	}
	id = req.ID

	// Verify first, then look up: probing IDs always costs a solved challenge,
	// and unknown IDs are indistinguishable from failed verification.
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	if !s.verify(ctx, req.Token) {
		fail(http.StatusForbidden, "verification failed")
		return
	}
	email, ok := (*s.addresses.Load())[req.ID]
	if !ok {
		fail(http.StatusForbidden, "verification failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"email": email})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ---------------------------------------------------------------------------
// main

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := configFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	addrs, err := loadAddresses(cfg.addressesFile)
	if err != nil {
		return err
	}

	s := &server{
		origins: cfg.origins,
		verify:  capVerifier(&http.Client{Timeout: 5 * time.Second}, cfg.verifyURL, cfg.secret),
		limiter: newLimiter(cfg.ratePerMin),
	}
	s.addresses.Store(&addrs)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// SIGHUP reloads the address file; on error the old mapping is kept.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			m, err := loadAddresses(cfg.addressesFile)
			if err != nil {
				slog.Error("reload failed, keeping previous addresses", "err", err)
				continue
			}
			s.addresses.Store(&m)
			slog.Info("addresses reloaded", "count", len(m))
		}
	}()

	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.limiter.evict()
			}
		}
	}()

	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("listening", "addr", cfg.listen, "addresses", len(addrs), "origins", len(cfg.origins))

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
