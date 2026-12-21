// Rastro stores a small, structured application event stream for one project.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/giovaniif/rastro/sdk"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed dashboard.html
var page []byte

//go:embed assets/manrope.woff2
var font []byte

type Event = sdk.Event
type Batch sdk.Batch

var (
	id        = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	version   = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,5}){0,3}$`)
	name      = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9._$]{0,159}(:[0-9]{1,8})?$`)
	route     = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,100}$`)
	kind      = regexp.MustCompile(`^(startup|splash|tap|navigation|network|screen|error|crash|server|log)$`)
	sensitive = regexp.MustCompile(`[A-Z2-7]{13}|(?i:[0-9a-f]{32})`)
)

func (b Batch) valid(now time.Time) bool {
	if !id.MatchString(b.Session) || !version.MatchString(b.Version) || (b.Platform != "ios" && b.Platform != "android" && b.Platform != "web" && b.Platform != "backend") || len(b.Events) < 1 || len(b.Events) > 40 {
		return false
	}
	for _, e := range b.Events {
		if e.Kind == "log" {
			if e.Level != "info" && e.Level != "warn" && e.Level != "debug" && e.Level != "error" || e.Message == "" || e.Component == "" {
				return false
			}
		} else if e.Message != "" || e.Component != "" || e.Level != "" {
			return false
		}
		if e.HTTP != nil {
			if (e.Kind != "server" && e.Kind != "network") || e.Request == "" || e.Route == "" {
				return false
			}
			switch e.HTTP.Method {
			case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
			default:
				return false
			}
			e.HTTP.Sanitize()
		}
		if !kind.MatchString(e.Kind) || e.At < now.Add(-7*24*time.Hour).UnixMilli() || e.At > now.Add(time.Hour).UnixMilli() || e.Duration < 0 || e.Duration > 86400000 || len(e.Frames) > 24 || e.Status != 0 && (e.Status < 100 || e.Status > 599) {
			return false
		}
		if e.Request != "" && !id.MatchString(e.Request) || e.Route != "" && (!route.MatchString(e.Route) || sensitive.MatchString(e.Route)) {
			return false
		}
		for _, s := range append([]string{e.Screen, e.Action, e.Error, e.Component, e.Message}, e.Frames...) {
			if s != "" && (!name.MatchString(s) || sensitive.MatchString(s)) {
				return false
			}
		}
	}
	return true
}

type service struct {
	db                 *pgxpool.Pool
	box                cipher.AEAD
	write, read, admin string
}

func equal(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return b != "" && subtle.ConstantTimeCompare(x[:], y[:]) == 1
}
func (s *service) ingest(w http.ResponseWriter, r *http.Request) {
	if !equal(r.Header.Get("Authorization"), "Bearer "+s.write) || s.write == "" {
		w.WriteHeader(401)
		return
	}
	if strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]) != "application/json" {
		w.WriteHeader(415)
		return
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	var b Batch
	if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF || !b.valid(time.Now()) {
		w.WriteHeader(400)
		return
	}
	raw, _ := json.Marshal(b)
	key := sha256.Sum256(raw)
	sealed := s.box.Seal(nil, nil, raw, key[:])
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	// One transaction per batch. Retries never consume the daily quota twice.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(872162)")
	var usage int64
	if err == nil {
		err = tx.QueryRow(ctx, "SELECT coalesce(sum(length(payload)),0) FROM batches WHERE received >= now()-interval '24 hours'").Scan(&usage)
	}
	if err != nil {
		w.WriteHeader(503)
		return
	}
	if usage+int64(len(sealed)) > 32<<20 {
		var exists bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM batches WHERE id=$1)", key[:]).Scan(&exists); err == nil && exists {
			w.WriteHeader(204)
			return
		}
		w.WriteHeader(429)
		return
	}
	_, err = tx.Exec(ctx, "INSERT INTO batches(id,payload) VALUES ($1,$2) ON CONFLICT DO NOTHING", key[:], sealed)
	if err != nil || tx.Commit(ctx) != nil {
		w.WriteHeader(503)
		return
	}
	w.WriteHeader(204)
}
func (s *service) data(ctx context.Context) ([]Batch, error) {
	rows, err := s.db.Query(ctx, "SELECT id,payload FROM batches WHERE received>now()-interval '7 days' ORDER BY received DESC LIMIT 6000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Batch{}
	total := 0
	for rows.Next() {
		var key, payload []byte
		if err := rows.Scan(&key, &payload); err != nil {
			return nil, err
		}
		total += len(payload)
		if total > 16<<20 {
			break
		}
		raw, err := s.box.Open(nil, nil, payload, key)
		var b Batch
		if err != nil || json.Unmarshal(raw, &b) != nil {
			return nil, errors.New("invalid stored record")
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
func (s *service) routes() http.Handler {
	mux := http.NewServeMux()
	s.flagsRoutes(mux)
	mux.HandleFunc("POST /v1/batches", s.ingest)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if s.db != nil && s.db.Ping(r.Context()) != nil {
			w.WriteHeader(503)
			return
		}
		w.Write([]byte("ok\n"))
	})
	ui := bytes.Replace(page, []byte("__FONT__"), []byte(base64.StdEncoding.EncodeToString(font)), 1)
	render := func(w http.ResponseWriter, r *http.Request) {
		demo := r.URL.Path == "/demo"
		var data []Batch
		if !demo {
			user, password, basic := r.BasicAuth()
			if s.read == "" || !(basic && user == "admin" && equal(password, s.read) || equal(r.Header.Get("Authorization"), "Bearer "+s.read)) {
				w.Header().Set("WWW-Authenticate", `Basic realm="Rastro"`)
				w.WriteHeader(401)
				return
			}
			var err error
			data, err = s.data(r.Context())
			if err != nil {
				http.Error(w, "storage unavailable", 503)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		payload, _ := json.Marshal(map[string]any{"demo": demo, "batches": data})
		w.Write(bytes.Replace(ui, []byte("__DATA__"), payload, 1))
	}
	mux.HandleFunc("GET /{$}", render)
	mux.HandleFunc("GET /demo", render)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}
func (s *service) init(ctx context.Context, url string) error {
	var err error
	s.db, err = pgxpool.New(ctx, url)
	if err != nil {
		return errors.New("invalid database configuration")
	}
	_, err = s.db.Exec(ctx, `CREATE TABLE IF NOT EXISTS batches (id bytea PRIMARY KEY, received timestamptz NOT NULL DEFAULT now(), payload bytea NOT NULL);
 CREATE INDEX IF NOT EXISTS batches_received ON batches(received)`)
	if err != nil {
		return errors.New("database unavailable")
	}
	if _, err = s.db.Exec(ctx, flagsSchema); err != nil {
		return errors.New("flag store unavailable")
	}
	purge := func() {
		if _, err := s.db.Exec(ctx, "DELETE FROM batches WHERE received<now()-interval '7 days'"); err != nil {
			log.Print("retention job failed")
		}
	}
	purge()
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				purge()
			}
		}
	}()
	return nil
}
func main() {
	listen := os.Getenv("RASTRO_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	s := &service{}
	if os.Getenv("RASTRO_DEMO_ONLY") != "1" {
		s.write = os.Getenv("RASTRO_WRITE_TOKEN")
		s.read = os.Getenv("RASTRO_READ_TOKEN")
		s.admin = os.Getenv("RASTRO_ADMIN_TOKEN")
		if s.admin != "" && (len(s.admin) < 32 || s.admin == s.read || s.admin == s.write) {
			log.Fatal("set a separate flag administration token")
		}
		key, err := hex.DecodeString(os.Getenv("RASTRO_DATA_KEY"))
		if len(s.read) < 32 || len(s.write) < 32 || s.write == s.read || err != nil || len(key) != 32 {
			log.Fatal("set independent read/write tokens and a 32-byte hex data key")
		}
		block, _ := aes.NewCipher(key)
		s.box, err = cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			log.Fatal(err)
		}
		if err = s.init(context.Background(), os.Getenv("DATABASE_URL")); err != nil {
			log.Fatal(err)
		}
		defer s.db.Close()
	}
	var l net.Listener
	var err error
	if strings.HasPrefix(listen, "/") {
		if f, e := os.Lstat(listen); e == nil && f.Mode()&os.ModeSocket != 0 {
			if e = os.Remove(listen); e != nil {
				log.Fatal(e)
			}
		}
		l, err = net.Listen("unix", listen)
		if err == nil {
			err = os.Chmod(listen, 0600)
		}
	} else {
		l, err = net.Listen("tcp", listen)
	}
	if err != nil {
		log.Fatal(err)
	}
	h := http.Server{Handler: s.routes(), ReadTimeout: 8 * time.Second, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Fatal(h.Serve(l))
}
