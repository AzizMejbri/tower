package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Unique per run, so nothing else on the machine matches it.
var helperMarker = fmt.Sprintf("tower-helper-%d-%d", os.Getpid(), time.Now().UnixNano())

// TestMain doubles as a multithreaded tracee: four threads write 1-4 bytes
// forever, and a thread created later writes 9.
func TestMain(m *testing.M) {
	if os.Getenv("TOWER_HELPER") == "" {
		os.Exit(m.Run())
	}
	null, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	writer := func(n int) {
		runtime.LockOSThread()
		for {
			syscall.Write(int(null.Fd()), make([]byte, n))
			time.Sleep(5 * time.Millisecond)
		}
	}
	for n := 1; n <= 4; n++ {
		go writer(n)
	}
	time.Sleep(time.Second)
	go writer(9)
	time.Sleep(time.Minute)
}

func startHelper(t *testing.T) *exec.Cmd {
	cmd := exec.Command(os.Args[0], helperMarker)
	cmd.Env = append(os.Environ(), "TOWER_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd
}

func tracerPIDs(pid int) (traced int) {
	tasks, _ := filepath.Glob("/proc/" + strconv.Itoa(pid) + "/task/*/status")
	for _, f := range tasks {
		b, _ := os.ReadFile(f)
		if !strings.Contains(string(b), "TracerPid:\t0\n") {
			traced++
		}
	}
	return
}

// Real ptrace against our own child, which Yama allows unprivileged: every
// thread (old and new) is traced, a restart is picked up, cancel detaches.
func TestTraceThreadsRestartAndDetach(t *testing.T) {
	first := startHelper(t)
	time.Sleep(200 * time.Millisecond) // threads exist before we attach

	out := make(chan syscallEvent, 10000)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		superviseTracer(ctx, ProcessConfig{Name: "h", Match: helperMarker, AllowList: []string{"write"}}, out)
	}()

	wait := func(sizes ...int64) {
		t.Helper()
		missing := map[int64]bool{}
		for _, n := range sizes {
			missing[n] = true
		}
		for timeout := time.After(8 * time.Second); len(missing) > 0; {
			select {
			case e := <-out:
				delete(missing, e.record.Retval)
			case <-timeout:
				t.Fatalf("no writes of size %v", missing)
			}
		}
	}
	wait(1, 2, 3, 4, 9)

	first.Process.Kill()
	first.Wait()
	time.Sleep(200 * time.Millisecond)
	for len(out) > 0 {
		<-out
	}
	second := startHelper(t)
	wait(1, 2, 3, 4)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("tracer did not stop")
	}
	time.Sleep(200 * time.Millisecond)
	if n := tracerPIDs(second.Process.Pid); n != 0 {
		t.Errorf("%d threads still traced", n)
	}
	if err := second.Process.Signal(syscall.Signal(0)); err != nil {
		t.Error("tracee died:", err)
	}
}

func TestTailWaitsRotatesTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	tl := &tailer{path: path}
	defer tl.close()
	read := func() (s string) {
		events, _ := tl.lines("f")
		for _, e := range events {
			s += e.Message + ";"
		}
		return
	}
	check := func(step, want string) {
		t.Helper()
		if got := read(); got != want {
			t.Errorf("%s: got %q, want %q", step, got, want)
		}
	}
	check("missing", "")
	os.WriteFile(path, []byte("one\npar"), 0o600)
	check("appeared", "one;")
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("tial\nlast\n")
	f.Close()
	os.Rename(path, path+".1")
	check("moved", "partial;last;")
	os.WriteFile(path, []byte("new\n"), 0o600)
	check("rotated", "new;")
	os.WriteFile(path, []byte("t\n"), 0o600)
	check("truncated", "t;")
}

func TestMinLevelAndBatchSize(t *testing.T) {
	c := &Config{minLevel: levels["warning"]}
	c.Logs.MaxBatch = 2
	var in []Event
	for _, s := range []string{"Journal", "Info", "Warning", "Error", "Critical"} {
		in = append(in, Event{Severity: s})
	}
	got := filterAndSplit(c, in)
	if len(got) != 2 || len(got[0]) != 2 || got[0][0].Severity != "Warning" || got[1][0].Severity != "Critical" {
		t.Errorf("%+v", got)
	}
}
