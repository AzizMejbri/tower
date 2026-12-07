package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"tower/internal/model"
)

const maxBody = 2 << 20

// ownerKey holds the agent name an agent token belongs to, "" for the main token.
type ownerKey struct{}

// authenticate matches a bearer token against the config.
func authenticate(c *config, header string) (owner string, ok bool) {
	got, found := strings.CutPrefix(header, "Bearer ")
	if !found {
		return "", false
	}
	equal := func(want string) bool { return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 }
	if equal(c.Token) {
		return "", true
	}
	for agent, t := range c.AgentTokens {
		if equal(t) {
			return agent, true
		}
	}
	return "", false
}

func router(db store, live *atomic.Pointer[config]) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/ingest/metrics", ingest(db, live,
		func(b model.IngestMetrics) (string, bool) { return b.AgentID, b.Timestamp != 0 && b.Stats != nil },
		func(b model.IngestMetrics) error { return db.insertMetrics(b.AgentID, b.Timestamp, b.Stats) }))
	mux.HandleFunc("POST /api/v1/ingest/events", ingest(db, live,
		func(b model.IngestEvents) (string, bool) { return b.AgentID, b.Events != nil },
		func(b model.IngestEvents) error { return db.insertEvents(b.AgentID, time.Now().Unix(), b.Events) }))
	mux.HandleFunc("POST /api/v1/ingest/syscalls", ingest(db, live,
		func(b model.IngestSyscalls) (string, bool) { return b.AgentID, b.Process != "" && b.Events != nil },
		func(b model.IngestSyscalls) error { return db.insertSyscalls(b.AgentID, b.Process, b.Events) }))

	// GET /api/v1/metrics?agent=&path=&from=&to= -> [{"time","value"}, ...],
	// the shape Grafana's Infinity datasource reads directly.
	get(mux, "/api/v1/metrics", func(p *params) (any, error) {
		agent, path, from, to := p.str("agent"), p.str("path"), p.int("from"), p.int("to")
		if p.err != nil {
			return nil, p.err
		}
		return db.queryMetrics(agent, path, from, to)
	})
	get(mux, "/api/v1/events", func(p *params) (any, error) {
		agent, from, to := p.str("agent"), p.int("from"), p.int("to")
		if p.err != nil {
			return nil, p.err
		}
		return db.queryEvents(agent, from, to)
	})
	// from/to are epoch seconds like everywhere else, though stored as ns.
	get(mux, "/api/v1/syscalls", func(p *params) (any, error) {
		agent, process, from, to := p.str("agent"), p.str("process"), p.int("from"), p.int("to")
		if p.err != nil {
			return nil, p.err
		}
		var name *string
		if p.q.Has("name") {
			n := p.q.Get("name")
			name = &n
		}
		rows, err := db.querySyscalls(agent, process, name, toNs(from), toNs(to))
		if err != nil {
			return nil, err
		}
		out := make([]syscallOut, len(rows))
		for i, r := range rows {
			out[i] = syscallOut{r.TsEnterNs / 1_000_000, r.Name, r.DurationNs, formatRetval(r.Retval)}
		}
		return out, nil
	})
	// Online is judged by the server's clock, not the agent's.
	get(mux, "/api/v1/agents", func(p *params) (any, error) {
		within := p.optInt("active_within")
		if p.err != nil {
			return nil, p.err
		}
		return db.listAgents(time.Now().Unix(), within)
	})
	// Default window 300s, so a Grafana variable refresh never flickers a
	// still-traced process out.
	get(mux, "/api/v1/processes", func(p *params) (any, error) {
		agent, within := p.str("agent"), p.optInt("active_within")
		if p.err != nil {
			return nil, p.err
		}
		window := int64(300)
		if within != nil {
			window = *within
		}
		return db.listProcesses(agent, time.Now().Unix()-window)
	})

	// Per-syscall counts, error rate and latency; slowest in total first.
	get(mux, "/api/v1/syscalls/summary", func(p *params) (any, error) {
		agent, process, from, to := p.str("agent"), p.str("process"), p.int("from"), p.int("to")
		if p.err != nil {
			return nil, p.err
		}
		return db.syscallSummary(agent, process, toNs(from), toNs(to))
	})
	// One row per recently seen agent, the shape alert rules need.
	get(mux, "/api/v1/status", func(p *params) (any, error) {
		return db.status(time.Now().Unix())
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := live.Load()
		owner, ok := authenticate(cfg, r.Header.Get("Authorization"))
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if owner != "" && !strings.HasPrefix(r.URL.Path, "/api/v1/ingest/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ownerKey{}, owner)))
	})
}

// ingest decodes a body, checks its required fields, records the agent as
// seen, and stores it.
func ingest[T any](db store, live *atomic.Pointer[config], check func(T) (agent string, ok bool), insert func(T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body T
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
			status := http.StatusBadRequest
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, err.Error(), status)
			return
		}
		agent, ok := check(body)
		if agent == "" || !ok {
			http.Error(w, "missing field", http.StatusUnprocessableEntity)
			return
		}
		// An agent token speaks only for itself; an agent that has one can't
		// be impersonated with the main token.
		owner, _ := r.Context().Value(ownerKey{}).(string)
		_, hasOwn := live.Load().AgentTokens[agent]
		if (owner != "" && owner != agent) || (owner == "" && hasOwn) {
			http.Error(w, "token not valid for agent "+agent, http.StatusForbidden)
			return
		}
		err := db.upsertSeen(agent, time.Now().Unix())
		if err == nil {
			err = insert(body)
		}
		if err != nil {
			log.Printf("%s: %v", r.URL.Path, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// params reads query parameters, remembering the first bad one.
type params struct {
	q   url.Values
	err error
}

type badParam string

func (b badParam) Error() string { return "missing or invalid query parameter: " + string(b) }

func (p *params) str(k string) string {
	if !p.q.Has(k) && p.err == nil {
		p.err = badParam(k)
	}
	return p.q.Get(k)
}

func (p *params) int(k string) int64 {
	n, err := strconv.ParseInt(p.str(k), 10, 64)
	if err != nil && p.err == nil {
		p.err = badParam(k)
	}
	return n
}

func (p *params) optInt(k string) *int64 {
	if !p.q.Has(k) {
		return nil
	}
	n := p.int(k)
	return &n
}

func get(mux *http.ServeMux, path string, h func(*params) (any, error)) {
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		out, err := h(&params{q: r.URL.Query()})
		var bad badParam
		switch {
		case errors.As(err, &bad):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case err != nil:
			log.Printf("%s: %v", path, err)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(out)
		}
	})
}

type syscallOut struct {
	TimeMs     int64  `json:"time_ms"`
	Name       string `json:"name"`
	DurationNs int64  `json:"duration_ns"`
	Retval     string `json:"retval"`
}

// toNs converts seconds to nanoseconds, saturating instead of overflowing.
func toNs(s int64) int64 {
	const e9 = 1_000_000_000
	switch {
	case s > math.MaxInt64/e9:
		return math.MaxInt64
	case s < math.MinInt64/e9:
		return math.MinInt64
	}
	return s * e9
}

// formatRetval shows a failed syscall's errno by name; other values as is.
func formatRetval(v int64) string {
	if v < 0 {
		if name, ok := errnoNames[-v]; ok {
			return "-" + name
		}
	}
	return strconv.FormatInt(v, 10)
}
