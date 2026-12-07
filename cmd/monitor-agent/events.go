package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type Event struct {
	Timestamp *string `json:"timestamp"`
	Severity  string  `json:"severity"`
	Source    string  `json:"source"`
	Message   string  `json:"message"`
}

var severities = map[string]string{
	"LOG": "Journal", "INFO": "Info", "WARNING": "Warning", "ERROR": "Error", "CRITICAL": "Critical",
}

// "2026-11-17 17:38 [ERROR] file.c: some logging happened here"
var eventLine = regexp.MustCompile(`^(?:([0-9][0-9-]*)[ \t]+([0-9][0-9:]*)[ \t]+)?\[([A-Za-z]+)\][ \t]+([A-Za-z0-9_./-]+):[ \t]+(.*)$`)

// parseEvent never drops a line: one that isn't in our format (the usual case
// for a third-party log) becomes an Info event holding the raw line.
func parseEvent(line, fallbackSource string) Event {
	m := eventLine.FindStringSubmatch(line)
	if m == nil {
		return Event{Severity: "Info", Source: fallbackSource, Message: line}
	}
	e := Event{Severity: "Info", Source: m[4], Message: m[5]}
	if s, ok := severities[strings.ToUpper(m[3])]; ok {
		e.Severity = s
	}
	if m[1] != "" {
		ts := m[1] + " " + m[2]
		e.Timestamp = &ts
	}
	return e
}

// tailTargets maps log path -> fallback source name (the process name, or the
// path itself for a top-level logs.logs_path entry).
func tailTargets(c *Config) map[string]string {
	t := map[string]string{}
	for _, p := range c.Logs.LogPaths {
		t[p] = p
	}
	for _, p := range c.Processes {
		if p.LogPath != nil {
			t[*p.LogPath] = p.Name
		}
	}
	return t
}

// filterAndSplit drops events below min_level and cuts the rest into batches
// of at most log_max_acc.
func filterAndSplit(c *Config, events []Event) [][]Event {
	events = slices.DeleteFunc(events, func(e Event) bool {
		return levels[strings.ToLower(e.Severity)] < c.minLevel // "Journal" is absent: 0
	})
	return slices.Collect(slices.Chunk(events, c.Logs.MaxBatch))
}

// tailer reads new complete lines from one log file across rotation,
// truncation and absence.
type tailer struct {
	path    string
	f       *os.File
	partial []byte
	opened  bool // after the first open or miss, a new file is read from 0
}

func (t *tailer) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

func (t *tailer) poll() ([]byte, error) {
	info, err := os.Stat(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		t.opened = true
		if t.f == nil {
			return nil, err
		}
		return io.ReadAll(t.f) // moved away: keep draining until a new one appears
	} else if err != nil {
		return nil, err
	}

	var old []byte
	if t.f != nil {
		cur, err := t.f.Stat()
		if err != nil {
			return nil, err
		}
		if !os.SameFile(cur, info) { // rotated: drain, then open the new one
			if old, err = io.ReadAll(t.f); err != nil {
				return nil, err
			}
			t.close()
		} else if off, err := t.f.Seek(0, io.SeekCurrent); err != nil {
			return nil, err
		} else if info.Size() < off { // truncated
			if _, err := t.f.Seek(0, io.SeekStart); err != nil {
				return nil, err
			}
			t.partial = nil
		}
	}
	if t.f == nil {
		if t.f, err = os.Open(t.path); err != nil {
			return old, err
		}
		if !t.opened { // existing content at startup is old news
			if _, err := t.f.Seek(0, io.SeekEnd); err != nil {
				return nil, err
			}
			t.opened = true
		}
	}
	fresh, err := io.ReadAll(t.f)
	return append(old, fresh...), err
}

// lines returns the events completed since the last call.
func (t *tailer) lines(fallbackSource string) ([]Event, error) {
	fresh, err := t.poll()
	data := append(t.partial, fresh...)
	var batch []Event
	for {
		line, rest, found := bytes.Cut(data, []byte("\n"))
		if !found {
			break
		}
		data = rest
		if utf8.Valid(line) {
			batch = append(batch, parseEvent(string(line), fallbackSource))
		}
	}
	t.partial = bytes.Clone(data)
	return batch, err
}

// tail follows path until ctx is cancelled, waiting if it doesn't exist.
func tail(ctx context.Context, path, fallbackSource string, out chan<- []Event) {
	t := &tailer{path: path}
	defer t.close()
	last := ""
	for {
		events, err := t.lines(fallbackSource)
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != last {
			log.Printf("tailer %s: %s (will keep trying)", path, msg)
		}
		last = msg

		// Config is read each cycle so changes apply without a restart.
		cfg := live.Load()
		for _, batch := range filterAndSplit(cfg, events) {
			select {
			case out <- batch:
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-time.After(time.Duration(max(cfg.Logs.Interval, 1)) * time.Second):
		case <-ctx.Done():
			return
		}
	}
}
