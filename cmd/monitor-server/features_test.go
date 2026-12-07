package main

import (
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"tower/internal/model"
)

func testStore(t *testing.T) store {
	db, err := openStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestAgentTokens(t *testing.T) {
	db := testStore(t)
	var live atomic.Pointer[config]
	live.Store(&config{Token: "main", AgentTokens: map[string]string{"a": "atok"}})
	h := router(db, &live)
	for _, c := range []struct {
		token, method, url, agent string
		want                      int
	}{
		{"atok", "POST", "/api/v1/ingest/events", "a", 204},
		{"atok", "POST", "/api/v1/ingest/events", "b", 403}, // speaking for another
		{"atok", "GET", "/api/v1/agents", "", 403},          // reading
		{"main", "POST", "/api/v1/ingest/events", "a", 403}, // a has its own token
		{"main", "POST", "/api/v1/ingest/events", "b", 204},
		{"main", "GET", "/api/v1/status", "", 200},
		{"nope", "GET", "/api/v1/status", "", 401},
	} {
		req := httptest.NewRequest(c.method, c.url, strings.NewReader(`{"agent_id":"`+c.agent+`","events":[]}`))
		req.Header.Set("Authorization", "Bearer "+c.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%v: got %d", c, w.Code)
		}
	}
}

func TestMaintenance(t *testing.T) {
	db := testStore(t)
	now := int64(100 * 86400)
	old := now - 3*86400
	old -= old % 60
	db.insertMetrics("h", now-40*86400, []byte(`{"v":1}`))
	db.insertMetrics("h", old+1, []byte(`{"v":2,"net":[{"iface":"lo","rx":1},{"iface":"eth0","rx":10}],"p":{"x":{"c":4}}}`))
	db.insertMetrics("h", old+2, []byte(`{"v":4,"net":[{"iface":"eth0","rx":30}],"p":{}}`))
	db.insertMetrics("h", now-5, []byte(`{"v":7}`))
	db.insertMetrics("h", now-4, []byte(`{"v":9}`))
	db.insertSyscalls("h", "w", []model.SyscallRecord{{Name: "read", TsEnterNs: toNs(now - 40*86400)}, {Name: "read", TsEnterNs: toNs(now)}})

	count := func(table string) (n int) {
		db.QueryRow("SELECT count(*) FROM " + table).Scan(&n)
		return
	}
	if err := maintain(db, &config{}, now); err != nil || count("metrics") != 5 {
		t.Fatalf("off by default: %v, %d rows", err, count("metrics"))
	}
	for range 2 { // second pass must change nothing
		if err := maintain(db, &config{RetentionDays: 30, DownsampleAfterHours: 24}, now); err != nil {
			t.Fatal(err)
		}
	}
	if count("metrics") != 3 || count("syscalls") != 1 {
		t.Fatalf("rows: %d metrics, %d syscalls", count("metrics"), count("syscalls"))
	}
	for path, want := range map[string]float64{"v": 3, "net[0].rx": 20, "p.x.c": 4} {
		got, err := db.queryMetrics("h", path, old, old+59)
		if err != nil || len(got) != 1 || got[0].Value != want {
			t.Errorf("%s = %v %v, want %v", path, got, err, want)
		}
	}
}

func TestSummaryAndStatus(t *testing.T) {
	db := testStore(t)
	db.insertSyscalls("h", "w", []model.SyscallRecord{{Name: "read", TsEnterNs: 1, DurationNs: 10, Retval: 5}, {Name: "read", TsEnterNs: 2, DurationNs: 30, Retval: -11}})
	s, err := db.syscallSummary("h", "w", 0, 10)
	if err != nil || len(s) != 1 || s[0] != (syscallSummary{"read", 2, 1, 50, 20, 30, 40}) {
		t.Errorf("summary %+v %v", s, err)
	}
	db.upsertSeen("h", 1000)
	db.insertMetrics("h", 1000, []byte(`{"cpu":{"overall":{"idle":70,"iowait":10}},"mem":{"mem_used_percent":50},"totals":{"disk_max_used_percent":91}}`))
	db.insertEvents("h", 999, nil)
	st, err := db.status(1060)
	if err != nil || len(st) != 1 || st[0].SecondsSilent != 60 || *st[0].CPUPercent != 20 || *st[0].DiskMaxPercent != 91 {
		t.Errorf("status %+v %v", st, err)
	}
}
