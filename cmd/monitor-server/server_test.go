package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestConfigRequiresEveryField(t *testing.T) {
	p := filepath.Join(t.TempDir(), "server.yaml")
	for body, ok := range map[string]bool{
		"":                                       false,
		"listen_addr: a\ndb_path: b\n":           false,
		"listen_addr: a\ndb_path: b\ntoken: c\n": true,
	} {
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := loadConfig(p); (err == nil) != ok {
			t.Errorf("%q: err = %v", body, err)
		}
	}
}

func TestAPI(t *testing.T) {
	db, err := openStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var live atomic.Pointer[config]
	live.Store(&config{Token: "tok", AgentTokens: map[string]string{"own": "owntok"}})
	h := router(db, &live)

	call := func(method, url, auth, body string) (int, string) {
		req := httptest.NewRequest(method, url, strings.NewReader(body))
		req.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	want := func(method, url, body string, code int, out string) {
		t.Helper()
		c, b := call(method, url, "Bearer tok", body)
		if c != code || (out != "" && b != out) {
			t.Errorf("%s %s = %d %s, want %d %s", method, url, c, b, code, out)
		}
	}

	if c, _ := call("GET", "/api/v1/agents", "Bearer nope", ""); c != 401 {
		t.Errorf("bad token: %d", c)
	}
	want("GET", "/api/v1/events?agent=h&from=0&to=1", "", 200, "[]")
	want("GET", "/api/v1/events?agent=h&from=0", "", 400, "")
	want("POST", "/api/v1/ingest/metrics", `{"agent_id":"h"}`, 422, "")

	want("POST", "/api/v1/ingest/metrics", `{"agent_id":"h","timestamp":100,"stats":{"v":1.5,"processes":{"b":{},"a":{}}}}`, 204, "")
	want("POST", "/api/v1/ingest/metrics", `{"agent_id":"h","timestamp":200,"stats":{"v":"text","processes":{}}}`, 204, "")
	want("POST", "/api/v1/ingest/metrics", `{"agent_id":"h","timestamp":300,"stats":{"v":0}}`, 204, "")
	want("GET", "/api/v1/metrics?agent=h&path=v&from=0&to=1000", "", 200, `[{"time":100,"value":1.5},{"time":300,"value":0}]`)
	want("GET", "/api/v1/processes?agent=h&active_within=9999999999", "", 200, `[{"name":"a"},{"name":"b"}]`)

	want("POST", "/api/v1/ingest/syscalls", `{"agent_id":"h","process":"w","events":[{"name":"read","ts_enter_ns":2000000000,"duration_ns":5,"retval":-11},{"name":"openat","ts_enter_ns":1000000000,"duration_ns":7,"retval":3}]}`, 204, "")
	want("GET", "/api/v1/syscalls?agent=h&process=w&from=0&to=10", "", 200, `[{"time_ms":1000,"name":"openat","duration_ns":7,"retval":"3"},{"time_ms":2000,"name":"read","duration_ns":5,"retval":"-EAGAIN"}]`)
	want("GET", "/api/v1/syscalls?agent=h&process=w&name=read&from=0&to=10", "", 200, `[{"time_ms":2000,"name":"read","duration_ns":5,"retval":"-EAGAIN"}]`)

	want("POST", "/api/v1/ingest/events", `{"agent_id":"h","events":[{"severity":"Error","source":"disk","message":"full"},{"severity":"Error"}]}`, 204, "")
	if _, b := call("GET", "/api/v1/events?agent=h&from=0&to=9999999999", "Bearer tok", ""); strings.Count(b, `"severity"`) != 1 {
		t.Errorf("events: %s", b)
	}

	db.upsertSeen("old", time.Now().Unix()-1000)
	if _, b := call("GET", "/api/v1/agents?active_within=60", "Bearer tok", ""); !strings.Contains(b, `"online":true`) || strings.Contains(b, "old") {
		t.Errorf("agents: %s", b)
	}
}

func TestFormatRetval(t *testing.T) {
	for v, s := range map[int64]string{-2: "-ENOENT", 0: "0", 8: "8", -9999: "-9999"} {
		if got := formatRetval(v); got != s {
			t.Errorf("formatRetval(%d) = %s, want %s", v, got, s)
		}
	}
}
