package main

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"time"
)

const clkTck = 100.0 // getconf CLK_TCK

type processSample struct {
	cpuTicks, rss, threads, readBytes, writeBytes, fds uint64
}

type ProcessStats struct {
	CPUPercent float64 `json:"cpu_percent"`
	MemRSS     uint64  `json:"mem_rss_bytes"`
	NumThreads uint64  `json:"num_threads"`
	NumFDs     uint64  `json:"num_fds"`
	IORead     float64 `json:"io_read_bytes_per_sec"`
	IOWrite    float64 `json:"io_write_bytes_per_sec"`
}

// dirNames lists a directory in the kernel's own order (os.ReadDir sorts by
// name, which would change which PID matches first).
func dirNames(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

func resolvePID(cfg ProcessConfig) (int, bool) {
	if cfg.PID != nil {
		_, err := os.Stat("/proc/" + strconv.Itoa(*cfg.PID))
		return *cfg.PID, err == nil
	}
	names, err := dirNames("/proc")
	if err != nil {
		return 0, false
	}
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + n + "/cmdline")
		if err != nil {
			continue
		}
		if strings.Contains(string(bytes.ReplaceAll(cmdline, []byte{0}, []byte(" "))), cfg.Match) {
			return pid, true
		}
	}
	return 0, false
}

// procFields reads a "key: value" file and returns the first number of each
// wanted key, failing if any is missing.
func procFields(path string, keys ...string) ([]uint64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	found := map[string]uint64{}
	for line := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(line, ":")
		if f := strings.Fields(v); len(f) > 0 {
			if n, err := strconv.ParseUint(f[0], 10, 64); err == nil {
				found[k] = n
			}
		}
	}
	out := make([]uint64, len(keys))
	for i, k := range keys {
		n, ok := found[k]
		if !ok {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

func sampleProcess(cfg ProcessConfig) (processSample, bool) {
	var s processSample
	pid, ok := resolvePID(cfg)
	if !ok {
		return s, false
	}
	dir := "/proc/" + strconv.Itoa(pid)

	// comm may contain spaces/parens, so split on the last ')'.
	b, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return s, false
	}
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 13 {
		return s, false
	}
	utime, err1 := strconv.ParseUint(f[11], 10, 64)
	stime, err2 := strconv.ParseUint(f[12], 10, 64)
	status, ok1 := procFields(dir+"/status", "VmRSS", "Threads")
	io, ok2 := procFields(dir+"/io", "read_bytes", "write_bytes")
	if err1 != nil || err2 != nil || !ok1 || !ok2 {
		return s, false
	}
	fds, _ := dirNames(dir + "/fd")
	return processSample{utime + stime, status[0] * 1024, status[1], io[0], io[1], uint64(len(fds))}, true
}

// sampleProcesses reads each configured process once; ones not running are
// simply absent.
func sampleProcesses(cfgs []ProcessConfig) map[string]processSample {
	out := map[string]processSample{}
	for _, c := range cfgs {
		if s, ok := sampleProcess(c); ok {
			out[c.Name] = s
		}
	}
	return out
}

func processDelta(a, b map[string]processSample, interval time.Duration) map[string]ProcessStats {
	secs := interval.Seconds()
	out := map[string]ProcessStats{}
	for name, cur := range b {
		old, ok := a[name]
		if !ok {
			continue
		}
		out[name] = ProcessStats{
			CPUPercent: rate(old.cpuTicks, cur.cpuTicks, secs) / clkTck * 100,
			MemRSS:     cur.rss,
			NumThreads: cur.threads,
			NumFDs:     cur.fds,
			IORead:     rate(old.readBytes, cur.readBytes, secs),
			IOWrite:    rate(old.writeBytes, cur.writeBytes, secs),
		}
	}
	return out
}
