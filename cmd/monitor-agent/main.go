// Command monitor-agent: per-host collector + log tailer + pusher.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"os"
	"time"

	"tower/internal/model"
)

const maxSyscallBatch = 500

// workers are the running goroutines for one kind of config entry, keyed by
// everything that defines them.
type workers map[string]context.CancelFunc

// sync stops workers no longer wanted and starts the missing ones, so an
// edited entry is restarted.
func (w workers) sync(wanted map[string]func(context.Context)) {
	for key, cancel := range w {
		if _, ok := wanted[key]; !ok {
			cancel()
			delete(w, key)
		}
	}
	for key, run := range wanted {
		if _, ok := w[key]; !ok {
			ctx, cancel := context.WithCancel(context.Background())
			w[key] = cancel
			go run(ctx)
		}
	}
}

func wantedTailers(c *Config, out chan<- []Event) map[string]func(context.Context) {
	m := map[string]func(context.Context){}
	for path, source := range tailTargets(c) {
		m[path+"\x00"+source] = func(ctx context.Context) { tail(ctx, path, source, out) }
	}
	return m
}

func wantedTracers(c *Config, out chan<- syscallEvent) map[string]func(context.Context) {
	m := map[string]func(context.Context){}
	for _, p := range c.Processes {
		if p.TraceSyscalls && len(p.AllowList) > 0 {
			key, _ := json.Marshal(p) // plain fields, cannot fail
			m[string(key)] = func(ctx context.Context) { superviseTracer(ctx, p, out) }
		}
	}
	return m
}

// run starts the tailers and tracers and keeps them in step with the config.
func run(events chan<- []Event, calls chan<- syscallEvent) {
	mtime := func() time.Time {
		if fi, err := os.Stat(configPath); err == nil {
			return fi.ModTime()
		}
		return time.Time{}
	}
	tailers, tracers := workers{}, workers{}
	last := mtime()
	for tick := time.Tick(2 * time.Second); ; <-tick {
		cfg := live.Load()
		if m := mtime(); !m.IsZero() && !m.Equal(last) {
			last = m
			if c, err := loadConfig(configPath); err != nil {
				log.Printf("config reload failed, keeping previous: %v", err)
			} else {
				live.Store(c)
				cfg = c
				log.Print("config reloaded")
			}
		}
		tailers.sync(wantedTailers(cfg, events))
		tracers.sync(wantedTracers(cfg, calls))
	}
}

// shipSyscalls batches records per process, sending when a batch fills or each
// second.
func shipSyscalls(in <-chan syscallEvent) {
	pending := map[string][]model.SyscallRecord{}
	send := func(process string) {
		body := model.IngestSyscalls{AgentID: hostname(), Process: process, Events: pending[process]}
		delete(pending, process)
		if err := push("syscalls", body); err != nil {
			log.Printf("push syscalls: %v", err)
		}
	}
	tick := time.Tick(time.Second)
	for {
		select {
		case e := <-in:
			pending[e.process] = append(pending[e.process], e.record)
			if len(pending[e.process]) >= maxSyscallBatch {
				send(e.process)
			}
		case <-tick:
			for process := range pending {
				send(process)
			}
			if n := dropped.Swap(0); n > 0 {
				log.Printf("push queue full, dropped %d syscall records", n)
			}
		}
	}
}

func main() {
	flag.StringVar(&configPath, "config", configPath, "config file")
	flag.Parse()
	cfg, err := loadConfig(configPath)
	if err != nil {
		log.Fatal(err)
	}
	live.Store(cfg)

	events := make(chan []Event, 64)
	calls := make(chan syscallEvent, 20000)
	go run(events, calls)
	go shipSyscalls(calls)
	go func() {
		for batch := range events {
			raw := make([]json.RawMessage, len(batch))
			for i, e := range batch {
				raw[i], _ = json.Marshal(e) // strings only, cannot fail
			}
			if err := push("events", model.IngestEvents{AgentID: hostname(), Events: raw}); err != nil {
				log.Printf("push events: %v", err)
			}
		}
	}()

	for {
		stats, err := collectStats(live.Load().Processes)
		if err != nil {
			log.Printf("collect stats: %v", err)
			time.Sleep(sampleInterval)
			continue
		}
		raw, err := json.Marshal(stats)
		if err == nil {
			err = push("metrics", model.IngestMetrics{AgentID: hostname(), Timestamp: time.Now().Unix(), Stats: raw})
		}
		if err != nil {
			log.Printf("push stats: %v", err)
		}
	}
}
