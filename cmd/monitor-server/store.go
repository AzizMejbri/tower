package main

import (
	"database/sql"
	"encoding/json"

	_ "modernc.org/sqlite"

	"tower/internal/model"
)

const schema = `
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, ts);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_agent_ts ON events(agent_id, ts);
CREATE TABLE IF NOT EXISTS syscalls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    process TEXT NOT NULL,
    ts_enter_ns INTEGER NOT NULL,
    name TEXT NOT NULL,
    duration_ns INTEGER NOT NULL,
    retval INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_syscalls_agent_process_ts ON syscalls(agent_id, process, ts_enter_ns);
`

type store struct{ *sql.DB }

func openStore(path string) (store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return store{}, err
	}
	// One connection: write volume is low, and it serializes writers.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return store{}, err
	}
	return store{db}, nil
}

// query runs q and scans each row with scan. The result is never nil, so it
// encodes as [] rather than null.
func query[T any](db store, scan func(*sql.Rows) (T, error), q string, args ...any) ([]T, error) {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// insertBatch runs q once per argument list inside one transaction.
func (db store) insertBatch(q string, rows [][]any) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(q)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, args := range rows {
		if _, err := stmt.Exec(args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (db store) upsertSeen(agent string, ts int64) error {
	_, err := db.Exec(`INSERT INTO agents (id, last_seen) VALUES (?1, ?2)
		ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen`, agent, ts)
	return err
}

type agentOut struct {
	ID       string `json:"id"`
	LastSeen int64  `json:"last_seen"`
	Online   bool   `json:"online"`
}

// listAgents returns agents newest first; with activeWithin, only those seen
// within that many seconds of now.
func (db store) listAgents(now int64, activeWithin *int64) ([]agentOut, error) {
	var cutoff any
	window := int64(60)
	if activeWithin != nil {
		window = *activeWithin
		cutoff = now - window
	}
	return query(db, func(r *sql.Rows) (a agentOut, err error) {
		err = r.Scan(&a.ID, &a.LastSeen)
		a.Online = now-a.LastSeen <= window
		return
	}, "SELECT id, last_seen FROM agents WHERE (?1 IS NULL OR last_seen >= ?1) ORDER BY last_seen DESC", cutoff)
}

func (db store) insertMetrics(agent string, ts int64, payload json.RawMessage) error {
	_, err := db.Exec("INSERT INTO metrics (agent_id, ts, payload) VALUES (?1, ?2, ?3)", agent, ts, string(payload))
	return err
}

type metricPoint struct {
	Time  int64   `json:"time"`
	Value float64 `json:"value"`
}

// queryMetrics extracts one dot-separated JSON path from each row. Rows where
// the path is missing or not a number are skipped.
func (db store) queryMetrics(agent, path string, from, to int64) ([]metricPoint, error) {
	points, err := query(db, func(r *sql.Rows) (*metricPoint, error) {
		var ts int64
		var v any
		if err := r.Scan(&ts, &v); err != nil {
			return nil, err
		}
		switch n := v.(type) {
		case float64:
			return &metricPoint{ts, n}, nil
		case int64:
			return &metricPoint{ts, float64(n)}, nil
		}
		return nil, nil
	}, "SELECT ts, json_extract(payload, ?1) FROM metrics WHERE agent_id = ?2 AND ts BETWEEN ?3 AND ?4 ORDER BY ts",
		"$."+path, agent, from, to)
	if err != nil {
		return nil, err
	}
	out := []metricPoint{}
	for _, p := range points {
		if p != nil {
			out = append(out, *p)
		}
	}
	return out, nil
}

// insertEvents stores events under the server's ingest time. Events lacking a
// string severity/source/message are skipped, not fatal.
func (db store) insertEvents(agent string, receivedAt int64, events []json.RawMessage) error {
	var rows [][]any
	for _, raw := range events {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		severity, ok1 := m["severity"].(string)
		source, ok2 := m["source"].(string)
		message, ok3 := m["message"].(string)
		if ok1 && ok2 && ok3 {
			rows = append(rows, []any{agent, receivedAt, severity, source, message})
		}
	}
	return db.insertBatch("INSERT INTO events (agent_id, ts, severity, source, message) VALUES (?1, ?2, ?3, ?4, ?5)", rows)
}

type eventOut struct {
	Time     int64  `json:"time"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Message  string `json:"message"`
}

func (db store) queryEvents(agent string, from, to int64) ([]eventOut, error) {
	return query(db, func(r *sql.Rows) (e eventOut, err error) {
		err = r.Scan(&e.Time, &e.Severity, &e.Source, &e.Message)
		return
	}, "SELECT ts, severity, source, message FROM events WHERE agent_id = ?1 AND ts BETWEEN ?2 AND ?3 ORDER BY ts",
		agent, from, to)
}

func (db store) insertSyscalls(agent, process string, events []model.SyscallRecord) error {
	rows := make([][]any, len(events))
	for i, e := range events {
		rows[i] = []any{agent, process, e.TsEnterNs, e.Name, e.DurationNs, e.Retval}
	}
	return db.insertBatch("INSERT INTO syscalls (agent_id, process, ts_enter_ns, name, duration_ns, retval) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", rows)
}

// querySyscalls takes from/to in nanoseconds; a nil name matches every name.
func (db store) querySyscalls(agent, process string, name *string, from, to int64) ([]model.SyscallRecord, error) {
	return query(db, func(r *sql.Rows) (s model.SyscallRecord, err error) {
		err = r.Scan(&s.TsEnterNs, &s.Name, &s.DurationNs, &s.Retval)
		return
	}, `SELECT ts_enter_ns, name, duration_ns, retval FROM syscalls
		WHERE agent_id = ?1 AND process = ?2 AND ts_enter_ns BETWEEN ?3 AND ?4
		AND (?5 IS NULL OR name = ?5) ORDER BY ts_enter_ns`,
		agent, process, from, to, name)
}

type processOut struct {
	Name string `json:"name"`
}

// listProcesses returns the process names an agent has reported since cutoff,
// read from the metrics themselves.
func (db store) listProcesses(agent string, cutoff int64) ([]processOut, error) {
	return query(db, func(r *sql.Rows) (p processOut, err error) {
		err = r.Scan(&p.Name)
		return
	}, `SELECT DISTINCT je.key FROM metrics m, json_each(m.payload, '$.processes') je
		WHERE m.agent_id = ?1 AND m.ts >= ?2 ORDER BY je.key`, agent, cutoff)
}

type syscallSummary struct {
	Name      string  `json:"name"`
	Count     int64   `json:"count"`
	Errors    int64   `json:"errors"`
	ErrorRate float64 `json:"error_percent"`
	AvgNs     float64 `json:"avg_ns"`
	MaxNs     int64   `json:"max_ns"`
	TotalNs   int64   `json:"total_ns"`
}

// syscallSummary takes from/to in nanoseconds.
func (db store) syscallSummary(agent, process string, from, to int64) ([]syscallSummary, error) {
	return query(db, func(r *sql.Rows) (s syscallSummary, err error) {
		err = r.Scan(&s.Name, &s.Count, &s.Errors, &s.AvgNs, &s.MaxNs, &s.TotalNs)
		s.ErrorRate = 100 * float64(s.Errors) / float64(max(s.Count, 1))
		return
	}, `SELECT name, count(*), sum(retval < 0), avg(duration_ns), max(duration_ns), sum(duration_ns) AS total
		FROM syscalls WHERE agent_id = ?1 AND process = ?2 AND ts_enter_ns BETWEEN ?3 AND ?4
		GROUP BY name ORDER BY total DESC`, agent, process, from, to)
}

type agentStatus struct {
	Agent          string   `json:"agent"`
	SecondsSilent  int64    `json:"seconds_silent"`
	CPUPercent     *float64 `json:"cpu_percent"`
	MemPercent     *float64 `json:"mem_percent"`
	DiskMaxPercent *float64 `json:"disk_max_percent"`
	Errors5m       int64    `json:"errors_5m"`
}

// status summarizes agents seen in the last day (older ones are presumed
// retired, so they don't alert forever).
func (db store) status(now int64) ([]agentStatus, error) {
	return query(db, func(r *sql.Rows) (s agentStatus, err error) {
		var lastSeen int64
		var payload sql.NullString
		if err = r.Scan(&s.Agent, &lastSeen, &payload, &s.Errors5m); err != nil {
			return
		}
		s.SecondsSilent = now - lastSeen
		var m struct {
			CPU struct {
				Overall *struct{ Idle, Iowait float64 }
			}
			Mem struct {
				Used *float64 `json:"mem_used_percent"`
			}
			Totals struct {
				Disk *float64 `json:"disk_max_used_percent"`
			}
		}
		if json.Unmarshal([]byte(payload.String), &m) == nil {
			if o := m.CPU.Overall; o != nil {
				busy := 100 - o.Idle - o.Iowait
				s.CPUPercent = &busy
			}
			s.MemPercent, s.DiskMaxPercent = m.Mem.Used, m.Totals.Disk
		}
		return
	}, `SELECT a.id, a.last_seen,
			(SELECT payload FROM metrics WHERE agent_id = a.id ORDER BY ts DESC LIMIT 1),
			(SELECT count(*) FROM events WHERE agent_id = a.id AND ts >= ?1 AND severity IN ('Error', 'Critical'))
		FROM agents a WHERE a.last_seen >= ?2 ORDER BY a.id`, now-300, now-86400)
}
