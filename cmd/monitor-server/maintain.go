package main

import (
	"database/sql"
	"encoding/json"
	"log"
	"sync/atomic"
	"time"
)

// maintainLoop applies downsampling and retention at startup and then every
// ten minutes, in small transactions so ingest keeps flowing.
func maintainLoop(db store, live *atomic.Pointer[config]) {
	for {
		if err := maintain(db, live.Load(), time.Now().Unix()); err != nil {
			log.Printf("maintenance: %v", err)
		}
		time.Sleep(10 * time.Minute)
	}
}

func maintain(db store, c *config, now int64) error {
	if c.RetentionDays > 0 {
		cutoff := now - int64(c.RetentionDays)*86400
		for _, d := range []struct {
			table, column string
			cutoff        int64
		}{{"metrics", "ts", cutoff}, {"events", "ts", cutoff}, {"syscalls", "ts_enter_ns", toNs(cutoff)}} {
			if err := db.deleteBefore(d.table, d.column, d.cutoff); err != nil {
				return err
			}
		}
	}
	if c.DownsampleAfterHours > 0 {
		return db.downsample(now - int64(c.DownsampleAfterHours)*3600)
	}
	return nil
}

// deleteBefore frees pages for reuse; the file only shrinks after a VACUUM.
func (db store) deleteBefore(table, column string, cutoff int64) error {
	q := "DELETE FROM " + table + " WHERE id IN (SELECT id FROM " + table + " WHERE " + column + " < ?1 LIMIT 5000)"
	for {
		res, err := db.Exec(q, cutoff)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
	}
}

// downsample replaces the metric rows of each whole minute before cutoff with
// their average, in the same table so queries don't change.
func (db store) downsample(cutoff int64) error {
	type bucket struct {
		agent string
		start int64
	}
	buckets, err := query(db, func(r *sql.Rows) (b bucket, err error) {
		err = r.Scan(&b.agent, &b.start)
		return
	}, `SELECT agent_id, ts / 60 * 60 AS start FROM metrics WHERE ts < ?1
		GROUP BY agent_id, start HAVING count(*) > 1`, cutoff/60*60)
	if err != nil {
		return err
	}
	for _, b := range buckets {
		if err := db.compact(b.agent, b.start); err != nil {
			return err
		}
	}
	if len(buckets) > 0 {
		log.Printf("maintenance: downsampled %d minutes", len(buckets))
	}
	return nil
}

func (db store) compact(agent string, start int64) error {
	const where = " FROM metrics WHERE agent_id = ?1 AND ts >= ?2 AND ts < ?2 + 60"
	payloads, err := query(db, func(r *sql.Rows) (s string, err error) {
		err = r.Scan(&s)
		return
	}, "SELECT payload"+where+" ORDER BY ts", agent, start)
	if err != nil {
		return err
	}
	var values []any
	for _, p := range payloads {
		var v any
		if json.Unmarshal([]byte(p), &v) == nil {
			values = append(values, v)
		}
	}
	merged, err := json.Marshal(average(values))
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE"+where, agent, start); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO metrics (agent_id, ts, payload) VALUES (?1, ?2, ?3)", agent, start, string(merged)); err != nil {
		return err
	}
	return tx.Commit()
}

// average merges JSON values of one shape: numbers are averaged, objects and
// arrays merged recursively, anything else takes the latest value.
func average(values []any) any {
	if len(values) == 0 {
		return nil
	}
	switch last := values[len(values)-1].(type) {
	case float64:
		sum, n := 0.0, 0
		for _, v := range values {
			if f, ok := v.(float64); ok {
				sum, n = sum+f, n+1
			}
		}
		return sum / float64(n)
	case map[string]any:
		fields := map[string][]any{}
		for _, v := range values {
			m, _ := v.(map[string]any)
			for k, x := range m {
				fields[k] = append(fields[k], x)
			}
		}
		out := map[string]any{}
		for k, xs := range fields {
			out[k] = average(xs)
		}
		return out
	case []any:
		out := make([]any, len(last))
		for i, item := range last {
			var same []any
			for _, v := range values {
				a, _ := v.([]any)
				// Interfaces and disks are matched by name, not position.
				if id := identity(item); id != "" {
					for _, x := range a {
						if identity(x) == id {
							same = append(same, x)
							break
						}
					}
				} else if i < len(a) {
					same = append(same, a[i])
				}
			}
			out[i] = average(same)
		}
		return out
	default:
		return last
	}
}

func identity(v any) string {
	m, _ := v.(map[string]any)
	for _, k := range []string{"iface", "mount", "device"} {
		if s, ok := m[k].(string); ok {
			return s
		}
	}
	return ""
}
