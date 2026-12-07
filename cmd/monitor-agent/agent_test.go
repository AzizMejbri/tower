package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.yaml")
	for _, bad := range []string{"", "logs:\n  interval: 5\n", "server:\n  token: abc\n"} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := loadConfig(p); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	os.WriteFile(p, []byte("logs:\n  logs_path: [a.log]\nserver:\n  server_url: u\n  token: t\nprocesses:\n  - name: w\n    match: m\n    log_path: w.log\n    trace_syscalls: true\n    allow_list: [read]\n"), 0o600)
	c, err := loadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := tailTargets(c); got["a.log"] != "a.log" || got["w.log"] != "w" {
		t.Errorf("targets %v", got)
	}
}

func TestParseEvent(t *testing.T) {
	for line, want := range map[string][4]string{
		"2026-11-17 17:38 [ERROR] file.c: some logging happened here": {"2026-11-17 17:38", "Error", "file.c", "some logging happened here"},
		"[WARNING] disk: almost full":                                 {"", "Warning", "disk", "almost full"},
		"[ERROR] net: tailscale0 retry":                               {"", "Error", "net", "tailscale0 retry"},
		"[WHOOPS] disk: almost full":                                  {"", "Info", "disk", "almost full"},
		"not a log line":                                              {"", "Info", "fallback", "not a log line"},
	} {
		e := parseEvent(line, "fallback")
		ts := ""
		if e.Timestamp != nil {
			ts = *e.Timestamp
		}
		if got := [4]string{ts, e.Severity, e.Source, e.Message}; got != want {
			t.Errorf("%q = %q, want %q", line, got, want)
		}
	}
}

func TestSnakeCase(t *testing.T) {
	for in, want := range map[string]string{
		"MemTotal": "mem_total", "Active(anon)": "active_anon", "HugePages_Total": "huge_pages_total",
		"SUnreclaim": "s_unreclaim", "DirectMap4k": "direct_map4k", "GPUActive": "gpu_active",
	} {
		if got := snakeCase(in); got != want {
			t.Errorf("snakeCase(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestRates(t *testing.T) {
	io := diskIODelta([]diskLine{{"sda", 100, 1000, 50, 2000}}, []diskLine{{"sda", 110, 1200, 60, 2500}}, time.Second)
	if io[0] != (DiskIORate{"sda", 200 * 512, 500 * 512, 10, 10}) {
		t.Errorf("diskio %+v", io[0])
	}
	if reset := diskIODelta([]diskLine{{"sda", 100, 1000, 50, 2000}}, []diskLine{{"sda", 5, 50, 2, 100}}, time.Second); reset[0].ReadBytes != 0 {
		t.Error("counter reset")
	}
	if d := parseDiskstats([]string{"7 0 loop0 1 0 2 0 0 0 0 0 0 0 0 0", "8 0 sda 1 0 2 0 3 0 4 0 0 1 0 0"}); len(d) != 1 || d[0].device != "sda" {
		t.Errorf("diskstats %v", d)
	}
	p := processDelta(
		map[string]processSample{"w": {150, 1000, 2, 1000, 500, 3}},
		map[string]processSample{"w": {210, 2000, 3, 1500, 800, 4}, "new": {}},
		time.Second)
	if len(p) != 1 || p["w"] != (ProcessStats{60, 2000, 3, 4, 500, 300}) {
		t.Errorf("process %+v", p)
	}
}

func TestSyscallName(t *testing.T) {
	for n, want := range map[uint64]string{0: "read", 59: "execve", 257: "openat", 337: "unknown", 999999: "unknown"} {
		if got := syscallName(n); got != want {
			t.Errorf("syscallName(%d) = %s", n, got)
		}
	}
}

// Real /proc reads against our own child.
func TestLiveProcess(t *testing.T) {
	cmd := exec.Command("sh", "-c", "while :; do echo x; done")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	defer cmd.Process.Kill()

	s, err := collectStats([]ProcessConfig{{Name: "child", PID: &pid}})
	if err != nil {
		t.Fatal(err)
	}
	if s.Processes["child"].CPUPercent <= 0 || len(s.CPU.PerCore) == 0 {
		t.Errorf("stats %+v", s.Processes)
	}

}
