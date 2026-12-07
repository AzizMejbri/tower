// Per-process syscall tracing via ptrace(2), x86_64 only, Linux 5.3+.
//
// Attaching to a process the agent did not spawn is blocked by default (Yama
// ptrace_scope=1): run as root, or `setcap cap_sys_ptrace+ep` the binary.

//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"tower/internal/model"
)

// Not in package syscall.
const (
	ptraceSeize          = 0x4206
	ptraceInterrupt      = 0x4207
	ptraceListen         = 0x4208
	ptraceGetSyscallInfo = 0x420e
	ptraceEventStop      = 128

	waitAll      = 0x40000000 // __WALL: include threads
	waitNoThread = 0x20000000 // __WNOTHREAD: only this tracer thread's tracees

	infoEntry = 1
	infoExit  = 2
)

// struct ptrace_syscall_info; Value is the syscall number on entry and the
// return value on exit.
type syscallInfo struct {
	Op    uint8
	_     [3]uint8
	Arch  uint32
	IP    uint64
	SP    uint64
	Value uint64
	Args  [6]uint64
}

type syscallEvent struct {
	process string
	record  model.SyscallRecord
}

// dropped counts records discarded because the push queue was full.
var dropped atomic.Int64

// A thread only exits (and so detaches its tracees) if it isn't the process's
// first thread, so keep main on that one.
func init() { runtime.LockOSThread() }

func syscallName(n uint64) string {
	if n < uint64(len(syscallNames)) && syscallNames[n] != "" {
		return syscallNames[n]
	}
	return "unknown"
}

func ptrace(request, pid int, data uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, uintptr(request), uintptr(pid), 0, data, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// attach seizes every thread of pid. New threads are then followed by
// PTRACE_O_TRACECLONE.
func attach(pid int) error {
	seized := map[int]bool{}
	var firstErr error
	for added := true; added; { // rescan: threads may appear while we attach
		added = false
		names, err := dirNames("/proc/" + strconv.Itoa(pid) + "/task")
		if err != nil {
			firstErr = syscall.ESRCH
			break
		}
		for _, n := range names {
			tid, err := strconv.Atoi(n)
			if err != nil || seized[tid] {
				continue
			}
			if err := ptrace(ptraceSeize, tid, syscall.PTRACE_O_TRACESYSGOOD|syscall.PTRACE_O_TRACECLONE); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			ptrace(ptraceInterrupt, tid, 0)
			seized[tid], added = true, true
		}
	}
	if len(seized) == 0 {
		return firstErr
	}
	return nil
}

// traceProcess traces all threads of pid until the process exits, ctx is
// cancelled or ptrace fails. The caller must run it on a locked OS thread that
// exits afterwards: that is what detaches.
//
// ponytail: cancellation is noticed at the next stop, so a completely idle
// process stays attached until it makes a syscall.
func traceProcess(ctx context.Context, pid int, allow []string, attached func(), report func(model.SyscallRecord)) error {
	if err := attach(pid); err != nil {
		return err
	}
	attached()

	type call struct {
		num   uint64
		enter time.Time
	}
	inFlight := map[int]call{}
	for {
		var status syscall.WaitStatus
		tid, err := syscall.Wait4(-1, &status, waitAll|waitNoThread, nil)
		switch {
		case err == syscall.EINTR:
			continue
		case err == syscall.ECHILD:
			return nil // every thread is gone
		case err != nil:
			return err
		}
		if status.Exited() || status.Signaled() {
			delete(inFlight, tid)
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		if !status.Stopped() {
			continue
		}

		sig, event, forward := status.StopSignal(), uint32(status)>>16, 0
		switch {
		case sig == syscall.SIGTRAP|0x80: // syscall-stop
			var info syscallInfo
			_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptraceGetSyscallInfo, uintptr(tid),
				unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info)), 0, 0)
			if errno == syscall.ESRCH {
				continue
			} else if errno != 0 {
				return errno
			}
			if info.Op == infoEntry {
				inFlight[tid] = call{info.Value, time.Now()}
			} else if c, ok := inFlight[tid]; ok && info.Op == infoExit {
				delete(inFlight, tid)
				if name := syscallName(c.num); slices.Contains(allow, name) {
					report(model.SyscallRecord{
						Name:       name,
						TsEnterNs:  c.enter.UnixNano(),
						DurationNs: time.Since(c.enter).Nanoseconds(),
						Retval:     int64(info.Value),
					})
				}
			}
		case event == ptraceEventStop && sig != syscall.SIGTRAP:
			// Job-control stop (Ctrl-Z etc): leave it stopped.
			ptrace(ptraceListen, tid, 0)
			continue
		case event != 0: // clone, or a new thread's first stop
		default:
			forward = int(sig) // a real signal: deliver it
		}
		if err := syscall.PtraceSyscall(tid, forward); err != nil && err != syscall.ESRCH {
			return err
		}
	}
}

// superviseTracer keeps cfg's process traced until ctx is cancelled,
// reattaching whenever it (re)appears.
func superviseTracer(ctx context.Context, cfg ProcessConfig, out chan<- syscallEvent) {
	last := ""
	say := func(msg string) { // log changes of state, not every retry
		if msg != last {
			log.Printf("tracer %s: %s", cfg.Name, msg)
			last = msg
		}
	}
	// A blocked tracer freezes the traced process, so never block.
	// ponytail: bounded queue, drops records if the server can't keep up.
	report := func(r model.SyscallRecord) {
		select {
		case out <- syscallEvent{cfg.Name, r}:
		default:
			dropped.Add(1)
		}
	}
	for ctx.Err() == nil {
		switch pid, ok := resolvePID(cfg); {
		case !ok:
			say("process not found, waiting for it")
		case pid == os.Getpid():
			say("cannot trace the agent itself")
		default:
			done := make(chan error)
			go func() {
				runtime.LockOSThread() // never unlocked, see traceProcess
				done <- traceProcess(ctx, pid, cfg.AllowList, func() { say(fmt.Sprintf("attached to pid %d", pid)) }, report)
			}()
			switch err := <-done; {
			case errors.Is(err, syscall.EPERM):
				say(fmt.Sprintf("permission denied attaching to pid %d (or it is already traced) -- run the agent as root, or `just setcap`", pid))
			case err != nil && !errors.Is(err, syscall.ESRCH):
				say(err.Error())
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}
