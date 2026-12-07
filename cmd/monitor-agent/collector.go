// Host metrics from /proc. The JSON names are what the server and dashboards
// query by path -- don't rename them.
package main

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const sampleInterval = time.Second

type Stats struct {
	CPU       CPUSnapshot             `json:"cpu"`
	StatRates StatRates               `json:"stat_rates"`
	Mem       MemInfo                 `json:"mem"`
	Net       []map[string]any        `json:"net"`
	Disk      []DiskUsage             `json:"disk"`
	DiskIO    []DiskIORate            `json:"disk_io"`
	Load      LoadAvg                 `json:"load"`
	Processes map[string]ProcessStats `json:"processes"`
	Totals    Totals                  `json:"totals"`
}

// Totals gives dashboards and alerts stable paths; array positions in net and
// disk can shift.
type Totals struct {
	NetRx       float64 `json:"net_rx_bytes_per_sec"` // excluding loopback
	NetTx       float64 `json:"net_tx_bytes_per_sec"`
	DiskMaxUsed float64 `json:"disk_max_used_percent"` // excluding fuse and iso mounts
}

func totals(net []map[string]any, disks []DiskUsage) (t Totals) {
	for _, n := range net {
		if n["iface"] != "lo" {
			rx, _ := n["rx_bytes_per_sec"].(float64)
			tx, _ := n["tx_bytes_per_sec"].(float64)
			t.NetRx, t.NetTx = t.NetRx+rx, t.NetTx+tx
		}
	}
	for _, d := range disks {
		// Read-only images are always "full" and would only cause false alarms.
		if d.FSType != "iso9660" && !strings.HasPrefix(d.FSType, "fuse.") {
			t.DiskMaxUsed = max(t.DiskMaxUsed, d.UsedPercent)
		}
	}
	return
}

// rate is the per-second increase, 0 on counter reset or wrap.
func rate(a, b uint64, secs float64) float64 {
	if b < a {
		return 0
	}
	return float64(b-a) / secs
}

func pct(part, whole float64) float64 {
	if whole == 0 {
		return 0
	}
	return 100 * part / whole
}

func readLines(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n"), nil
}

func parseUints(fields []string) ([]uint64, bool) {
	out := make([]uint64, len(fields))
	for i, f := range fields {
		n, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// --- cpu and the rest of /proc/stat ---

type CPUUsage struct {
	Label   string  `json:"label"`
	User    float64 `json:"user"`
	Nice    float64 `json:"nice"`
	System  float64 `json:"system"`
	Idle    float64 `json:"idle"`
	IOWait  float64 `json:"iowait"`
	IRQ     float64 `json:"irq"`
	SoftIRQ float64 `json:"softirq"`
	Steal   float64 `json:"steal"`
}

type CPUSnapshot struct {
	Overall CPUUsage            `json:"overall"`
	PerCore map[string]CPUUsage `json:"per_core"`
}

type StatRates struct {
	IntrTotal    float64   `json:"intr_total_per_sec"`
	Intr         []float64 `json:"intr_per_sec"`
	Ctxt         float64   `json:"ctxt_per_sec"`
	Processes    float64   `json:"processes_per_sec"`
	ProcsRunning uint64    `json:"procs_running"`
	ProcsBlocked uint64    `json:"procs_blocked"`
	BTime        uint64    `json:"btime"`
	SoftTotal    float64   `json:"softirq_total_per_sec"`
	Soft         []float64 `json:"softirq_per_sec"`
}

type cpuLine struct {
	label string
	ticks []uint64 // user nice system idle iowait irq softirq steal guest guest_nice
}

type procStat struct {
	cpus  []cpuLine // [0] is the aggregate "cpu" line
	extra map[string][]uint64
}

func readProcStat() (procStat, error) {
	s := procStat{extra: map[string][]uint64{}}
	lines, err := readLines("/proc/stat")
	if err != nil {
		return s, err
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		nums, ok := parseUints(f[1:])
		if strings.HasPrefix(f[0], "cpu") {
			if !ok || len(nums) < 10 {
				return s, errors.New("/proc/stat: error parsing cpu stats")
			}
			s.cpus = append(s.cpus, cpuLine{f[0], nums})
		} else if ok {
			s.extra[f[0]] = nums
		}
	}
	if len(s.cpus) == 0 {
		return s, errors.New("/proc/stat: no cpu line")
	}
	return s, nil
}

func cpuDelta(a, b cpuLine) CPUUsage {
	sub := func(x, y uint64) float64 { return rate(x, y, 1) }
	total := func(l cpuLine) (t uint64) {
		for _, v := range l.ticks[:8] {
			t += v
		}
		return
	}
	tot := sub(total(a), total(b))
	p := func(i int) float64 { return pct(sub(a.ticks[i], b.ticks[i]), tot) }
	return CPUUsage{b.label, p(0), p(1), p(2), p(3), p(4), p(5), p(6), p(7)}
}

func cpuSnapshot(a, b procStat) CPUSnapshot {
	s := CPUSnapshot{Overall: cpuDelta(a.cpus[0], b.cpus[0]), PerCore: map[string]CPUUsage{}}
	prev := map[string]cpuLine{}
	for _, l := range a.cpus {
		prev[l.label] = l
	}
	for _, l := range b.cpus[1:] {
		if old, ok := prev[l.label]; ok {
			s.PerCore[l.label] = cpuDelta(old, l)
		}
	}
	return s
}

func statRates(a, b procStat, interval time.Duration) StatRates {
	secs := interval.Seconds()
	rates := func(key string) []float64 {
		x, y := a.extra[key], b.extra[key]
		out := make([]float64, min(len(x), len(y)))
		for i := range out {
			out[i] = rate(x[i], y[i], secs)
		}
		return out
	}
	first := func(v []uint64) uint64 {
		if len(v) == 0 {
			return 0
		}
		return v[0]
	}
	r := StatRates{
		Intr:         rates("intr"),
		Soft:         rates("softirq"),
		Ctxt:         rate(first(a.extra["ctxt"]), first(b.extra["ctxt"]), secs),
		Processes:    rate(first(a.extra["processes"]), first(b.extra["processes"]), secs),
		ProcsRunning: first(b.extra["procs_running"]),
		ProcsBlocked: first(b.extra["procs_blocked"]),
		BTime:        first(b.extra["btime"]),
	}
	if len(r.Intr) > 0 {
		r.IntrTotal = r.Intr[0]
	}
	if len(r.Soft) > 0 {
		r.SoftTotal = r.Soft[0]
	}
	return r
}

// --- memory ---

type MemSize struct {
	Value uint64 `json:"value"`
	Unit  string `json:"unit,omitempty"`
}

func (m MemSize) bytes() uint64 {
	if strings.EqualFold(m.Unit, "kB") {
		return m.Value * 1024
	}
	return m.Value
}

type MemInfo struct {
	Fields      map[string]MemSize `json:"fields"`
	TotalBytes  uint64             `json:"mem_total_bytes"`
	UsedBytes   uint64             `json:"mem_used_bytes"`
	UsedPercent float64            `json:"mem_used_percent"`
}

// snakeCase: "Active(anon)" -> "active_anon", "HugePages_Total" -> "huge_pages_total".
func snakeCase(s string) string {
	r := []rune(strings.NewReplacer("(", "_", ")", "").Replace(s))
	var out strings.Builder
	for i, c := range r {
		if i > 0 && unicode.IsUpper(c) {
			prev := r[i-1]
			if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
				(unicode.IsUpper(prev) && i+1 < len(r) && unicode.IsLower(r[i+1])) {
				out.WriteByte('_')
			}
		}
		out.WriteRune(unicode.ToLower(c))
	}
	return out.String()
}

func memStats() (MemInfo, error) {
	m := MemInfo{Fields: map[string]MemSize{}}
	lines, err := readLines("/proc/meminfo")
	if err != nil {
		return m, err
	}
	raw := map[string]MemSize{}
	for _, line := range lines {
		k, v, ok := strings.Cut(line, ":")
		f := strings.Fields(v)
		if !ok || len(f) == 0 {
			continue
		}
		n, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		size := MemSize{Value: n}
		if len(f) > 1 {
			size.Unit = f[1]
		}
		raw[k] = size
		m.Fields[snakeCase(k)] = size
	}
	total, ok := raw["MemTotal"]
	if !ok {
		return m, errors.New("/proc/meminfo: missing MemTotal")
	}
	avail, ok := raw["MemAvailable"]
	if !ok {
		avail = raw["MemFree"]
	}
	m.TotalBytes = total.bytes()
	m.UsedBytes = m.TotalBytes - min(avail.bytes(), m.TotalBytes)
	m.UsedPercent = pct(float64(m.UsedBytes), float64(m.TotalBytes))
	return m, nil
}

// --- network ---

// Order of the 16 counters in /proc/net/dev.
var netCounters = []string{
	"rx_bytes", "rx_packets", "rx_errs", "rx_drop", "rx_fifo", "rx_frame", "rx_compressed", "rx_multicast",
	"tx_bytes", "tx_packets", "tx_errs", "tx_drop", "tx_fifo", "tx_colls", "tx_carrier", "tx_compressed",
}

type netLine struct {
	iface string
	n     []uint64
}

func readNet() ([]netLine, error) {
	lines, err := readLines("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	var out []netLine
	for _, line := range lines {
		iface, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || len(f) != len(netCounters) {
			continue // the header lines
		}
		if n, ok := parseUints(f); ok {
			out = append(out, netLine{strings.TrimSpace(iface), n})
		}
	}
	return out, nil
}

// netDelta reports a zero rate for an interface that just appeared.
func netDelta(a, b []netLine, interval time.Duration) []map[string]any {
	prev := map[string]netLine{}
	for _, l := range a {
		prev[l.iface] = l
	}
	out := []map[string]any{}
	for _, cur := range b {
		old, ok := prev[cur.iface]
		if !ok {
			old = cur
		}
		m := map[string]any{"iface": cur.iface}
		for i, name := range netCounters {
			m[name+"_per_sec"] = rate(old.n[i], cur.n[i], interval.Seconds())
		}
		out = append(out, m)
	}
	return out
}

// --- disk usage ---

// Filesystems with no real capacity behind them; skipped, like `df` does.
var pseudoFS = []string{
	"proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup2", "cgroup", "securityfs", "pstore",
	"efivarfs", "bpf", "autofs", "mqueue", "hugetlbfs", "debugfs", "tracefs", "configfs",
	"fusectl", "binfmt_misc", "overlay", "squashfs", "rpc_pipefs", "nsfs",
}

type DiskUsage struct {
	Mount       string  `json:"mount"`
	Device      string  `json:"device"`
	FSType      string  `json:"fstype"`
	TotalBytes  uint64  `json:"disk_total_bytes"`
	FreeBytes   uint64  `json:"disk_free_bytes"`
	UsedBytes   uint64  `json:"disk_used_bytes"`
	UsedPercent float64 `json:"disk_used_percent"`
}

func diskStats() ([]DiskUsage, error) {
	lines, err := readLines("/proc/mounts")
	if err != nil {
		return nil, err
	}
	out := []DiskUsage{}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 3 || slices.Contains(pseudoFS, f[2]) {
			continue
		}
		var s syscall.Statfs_t
		if syscall.Statfs(f[1], &s) != nil || s.Blocks == 0 {
			continue // e.g. unmounted since reading /proc/mounts
		}
		total, free := s.Blocks*uint64(s.Bsize), s.Bfree*uint64(s.Bsize)
		out = append(out, DiskUsage{f[1], f[0], f[2], total, free, total - free, pct(float64(total-free), float64(total))})
	}
	return out, nil
}

// --- disk io ---

const sectorBytes = 512 // /proc/diskstats always counts 512-byte sectors

type diskLine struct {
	device                                    string
	reads, sectorsRead, writes, sectorsWriten uint64
}

type DiskIORate struct {
	Device     string  `json:"device"`
	ReadBytes  float64 `json:"read_bytes_per_sec"`
	WriteBytes float64 `json:"write_bytes_per_sec"`
	Reads      float64 `json:"reads_per_sec"`
	Writes     float64 `json:"writes_per_sec"`
}

func parseDiskstats(lines []string) []diskLine {
	var out []diskLine
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 14 || strings.HasPrefix(f[2], "loop") || strings.HasPrefix(f[2], "ram") {
			continue
		}
		if n, ok := parseUints([]string{f[3], f[5], f[7], f[9]}); ok {
			out = append(out, diskLine{f[2], n[0], n[1], n[2], n[3]})
		}
	}
	return out
}

func readDiskIO() ([]diskLine, error) {
	lines, err := readLines("/proc/diskstats")
	return parseDiskstats(lines), err
}

func diskIODelta(a, b []diskLine, interval time.Duration) []DiskIORate {
	secs := interval.Seconds()
	prev := map[string]diskLine{}
	for _, l := range a {
		prev[l.device] = l
	}
	out := []DiskIORate{}
	for _, cur := range b {
		old, ok := prev[cur.device]
		if !ok {
			old = cur
		}
		out = append(out, DiskIORate{
			cur.device,
			rate(old.sectorsRead, cur.sectorsRead, secs) * sectorBytes,
			rate(old.sectorsWriten, cur.sectorsWriten, secs) * sectorBytes,
			rate(old.reads, cur.reads, secs),
			rate(old.writes, cur.writes, secs),
		})
	}
	return out
}

// --- load ---

type LoadAvg struct {
	Load1  float64 `json:"load_1"`
	Load5  float64 `json:"load_5"`
	Load15 float64 `json:"load_15"`
}

func loadAvg() (LoadAvg, error) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return LoadAvg{}, err
	}
	f := strings.Fields(string(b))
	var v [3]float64
	for i := range v {
		if i >= len(f) {
			return LoadAvg{}, errors.New("/proc/loadavg: malformed")
		}
		if v[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return LoadAvg{}, err
		}
	}
	return LoadAvg{v[0], v[1], v[2]}, nil
}

// collectStats samples the counters twice, sampleInterval apart, so all rates
// share one window; mem/disk/load are point-in-time.
func collectStats(procs []ProcessConfig) (s Stats, err error) {
	// keep the first error from any reader
	check := func(e error) {
		if err == nil {
			err = e
		}
	}
	statA, e := readProcStat()
	check(e)
	netA, e := readNet()
	check(e)
	ioA, e := readDiskIO()
	check(e)
	procA := sampleProcesses(procs)
	if err != nil {
		return s, err
	}

	time.Sleep(sampleInterval)

	statB, e := readProcStat()
	check(e)
	netB, e := readNet()
	check(e)
	ioB, e := readDiskIO()
	check(e)
	procB := sampleProcesses(procs)
	s.Mem, e = memStats()
	check(e)
	s.Disk, e = diskStats()
	check(e)
	s.Load, e = loadAvg()
	check(e)
	if err != nil {
		return s, err
	}

	s.CPU = cpuSnapshot(statA, statB)
	s.StatRates = statRates(statA, statB, sampleInterval)
	s.Net = netDelta(netA, netB, sampleInterval)
	s.DiskIO = diskIODelta(ioA, ioB, sampleInterval)
	s.Processes = processDelta(procA, procB, sampleInterval)
	s.Totals = totals(s.Net, s.Disk)
	return s, nil
}
