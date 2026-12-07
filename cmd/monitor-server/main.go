// Command monitor-server: ingest + store + query.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

var configPath = "configs/server.yaml"

type config struct {
	ListenAddr string `yaml:"listen_addr"`
	DBPath     string `yaml:"db_path"`
	// Token reads everything, and ingests for agents not in AgentTokens.
	Token string `yaml:"token"`
	// AgentTokens (hostname -> token) may only ingest, and only as that host.
	AgentTokens map[string]string `yaml:"agent_tokens"`
	TLSCert     string            `yaml:"tls_cert"`
	TLSKey      string            `yaml:"tls_key"`
	// Both delete data, so 0 (the default) means off.
	RetentionDays        int `yaml:"retention_days"`
	DownsampleAfterHours int `yaml:"downsample_after_hours"`
}

// A server with no listen address, db path, or token isn't usable -- fail at
// startup, not on the first request.
func loadConfig(path string) (*config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := new(config)
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	bad := func(msg string) (*config, error) { return nil, errors.New(path + ": " + msg) }
	if c.ListenAddr == "" || c.DBPath == "" || c.Token == "" {
		return bad("listen_addr, db_path and token are all required")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return bad("set both tls_cert and tls_key, or neither")
	}
	if c.RetentionDays < 0 || c.DownsampleAfterHours < 0 {
		return bad("retention_days and downsample_after_hours cannot be negative")
	}
	seen := map[string]bool{c.Token: true}
	for agent, t := range c.AgentTokens {
		if t == "" || seen[t] {
			return bad("agent_tokens." + agent + " must be non-empty and unique")
		}
		seen[t] = true
	}
	return c, nil
}

// reloadLoop polls the config's mtime and swaps it in. The listener, TLS files
// and database need a restart; a change to them is logged, not ignored.
func reloadLoop(live *atomic.Pointer[config]) {
	start := *live.Load()
	mtime := func() time.Time {
		if fi, err := os.Stat(configPath); err == nil {
			return fi.ModTime()
		}
		return time.Time{}
	}
	last := mtime()
	for range time.Tick(2 * time.Second) {
		m := mtime()
		if m.IsZero() || m.Equal(last) {
			continue
		}
		last = m
		c, err := loadConfig(configPath)
		if err != nil {
			log.Printf("config reload failed, keeping previous: %v", err)
			continue
		}
		if c.ListenAddr != start.ListenAddr || c.DBPath != start.DBPath || c.TLSCert != start.TLSCert || c.TLSKey != start.TLSKey {
			log.Print("listen_addr/db_path/tls changed -- restart the server for that to take effect")
		}
		live.Store(c)
		log.Print("config reloaded")
	}
}

func main() {
	flag.StringVar(&configPath, "config", configPath, "config file")
	flag.Parse()
	cfg, err := loadConfig(configPath)
	if err != nil {
		log.Fatal(err)
	}
	db, err := openStore(cfg.DBPath)
	if err != nil {
		log.Fatal(err)
	}
	var live atomic.Pointer[config]
	live.Store(cfg)
	go reloadLoop(&live)
	go maintainLoop(db, &live)

	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("monitor-server listening on %s (tls: %v)", cfg.ListenAddr, cfg.TLSCert != "")
	srv := &http.Server{Handler: router(db, &live), ReadHeaderTimeout: 10 * time.Second}
	if cfg.TLSCert != "" {
		log.Fatal(srv.ServeTLS(l, cfg.TLSCert, cfg.TLSKey))
	}
	log.Fatal(srv.Serve(l))
}
