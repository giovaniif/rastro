package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/giovaniif/rastro/sdk/flags"
	"github.com/jackc/pgx/v5"
)

const flagsSchema = `CREATE TABLE IF NOT EXISTS flag_versions(revision bigint PRIMARY KEY, saved_at timestamptz NOT NULL DEFAULT now(), payload bytea NOT NULL)`

type flagReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *service) loadFlags(ctx context.Context, db flagReader, previous bool) (flags.Config, error) {
	c := flags.Config{Flags: []flags.Flag{}}
	var rev int64
	var payload []byte
	offset := 0
	if previous {
		offset = 1
	}
	err := db.QueryRow(ctx, "SELECT revision,payload FROM flag_versions ORDER BY revision DESC LIMIT 1 OFFSET $1", offset).Scan(&rev, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if len(payload) < s.box.Overhead() {
		return c, errors.New("short config")
	}
	raw, err := s.box.Open(nil, nil, payload, []byte(fmt.Sprintf("flags:%d", rev)))
	if err != nil || json.Unmarshal(raw, &c) != nil || c.Revision != rev || c.Validate() != nil {
		return c, errors.New("invalid stored flags")
	}
	return c, nil
}
func (s *service) flagAdmin(r *http.Request) bool {
	user, token, basic := r.BasicAuth()
	return s.admin != "" && (basic && user == "admin" && equal(token, s.admin) || equal(r.Header.Get("Authorization"), "Bearer "+s.admin))
}
func flagsJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func acceptJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Header.Get("X-Rastro-Flags") != "1" || r.Header.Get("Sec-Fetch-Site") == "cross-site" || strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]) != "application/json" {
		w.WriteHeader(403)
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(400)
		return false
	}
	return true
}
func (s *service) flagsRoutes(mux *http.ServeMux) {
	admin := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.flagAdmin(r) {
				w.Header().Set("WWW-Authenticate", `Basic realm="Rastro flags"`)
				w.WriteHeader(401)
				return
			}
			fn(w, r)
		}
	}
	read := func(w http.ResponseWriter, r *http.Request) {
		if !s.flagAdmin(r) && (s.read == "" || !equal(r.Header.Get("Authorization"), "Bearer "+s.read)) {
			w.WriteHeader(401)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		c, err := s.loadFlags(ctx, s.db, false)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		flagsJSON(w, c)
	}
	mux.HandleFunc("GET /v1/flags", read)
	mux.HandleFunc("GET /flags", admin(flags.Editor(false, flags.Hints{})))
	mux.HandleFunc("GET /demo/flags", flags.Editor(true, flags.Hints{}))
	mux.HandleFunc("POST /demo/flags/preview", flags.Preview)
	mux.HandleFunc("GET /flags/state", admin(read))
	mux.HandleFunc("POST /flags/preview", admin(flags.Preview))
	mux.HandleFunc("POST /v1/flags/evaluate", func(w http.ResponseWriter, r *http.Request) {
		if s.read == "" || !equal(r.Header.Get("Authorization"), "Bearer "+s.read) {
			w.WriteHeader(401)
			return
		}
		var sub flags.Subject
		if !acceptJSON(w, r, &sub) {
			return
		}
		if !sub.Valid() {
			w.WriteHeader(400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		c, err := s.loadFlags(ctx, s.db, false)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		flagsJSON(w, c.Evaluate(sub))
	})
	save := admin(func(w http.ResponseWriter, r *http.Request) {
		var c flags.Config
		if !acceptJSON(w, r, &c) {
			return
		}
		if c.Validate() != nil || c.Flags == nil {
			w.WriteHeader(422)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		tx, err := s.db.Begin(ctx)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(872163)"); err != nil {
			w.WriteHeader(503)
			return
		}
		current, err := s.loadFlags(ctx, tx, false)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if c.Revision != current.Revision {
			w.WriteHeader(409)
			return
		}
		if r.URL.Path == "/flags/undo" {
			if current.Revision == 0 {
				w.WriteHeader(409)
				return
			}
			old, err := s.loadFlags(ctx, tx, true)
			if err != nil {
				w.WriteHeader(503)
				return
			}
			c.Flags = old.Flags
		}
		c.Revision++
		data, err := json.Marshal(c)
		if err != nil || len(data) > 120<<10 {
			w.WriteHeader(413)
			return
		}
		payload := s.box.Seal(nil, nil, data, []byte(fmt.Sprintf("flags:%d", c.Revision)))
		_, err = tx.Exec(ctx, "INSERT INTO flag_versions(revision,payload) VALUES ($1,$2)", c.Revision, payload)
		if err == nil {
			_, err = tx.Exec(ctx, "DELETE FROM flag_versions WHERE revision <= $1", c.Revision-25)
		}
		if err != nil || tx.Commit(ctx) != nil {
			w.WriteHeader(503)
			return
		}
		flagsJSON(w, c)
	})
	mux.HandleFunc("POST /flags/state", save)
	mux.HandleFunc("POST /flags/undo", save)
}
