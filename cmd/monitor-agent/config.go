package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

var configPath = "configs/agent.yaml"

type Config struct {
	Logs struct {
		Interval int      `yaml:"interval"`
		LogPaths []string `yaml:"logs_path"`
		// MaxBatch is the most events sent in one request.
		MaxBatch int `yaml:"log_max_acc"`
		// MinLevel drops anything less severe: log, info, warning, error, critical.
		MinLevel string `yaml:"min_level"`
	} `yaml:"logs"`
	Server struct {
		URL   string `yaml:"server_url"`
		Token string `yaml:"token"`
		// CAFile trusts a self-signed or private server certificate.
		CAFile string `yaml:"ca_file"`
	} `yaml:"server"`
	Processes []ProcessConfig `yaml:"processes"`

	client   *http.Client
	minLevel int
}

const defaultMaxBatch = 500 // keeps a request under the server's size limit

var levels = map[string]int{"log": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}

var defaultClient = &http.Client{Timeout: 10 * time.Second}

type ProcessConfig struct {
	Name          string   `yaml:"name"`
	Match         string   `yaml:"match"`
	PID           *int     `yaml:"pid"`
	LogPath       *string  `yaml:"log_path"`
	TraceSyscalls bool     `yaml:"trace_syscalls"`
	AllowList     []string `yaml:"allow_list"`
}

// live is the current config; reloads swap the pointer, never mutate it.
var live atomic.Pointer[Config]

// A silently empty URL or token would have the agent push nowhere, with no
// auth, and never say why -- so both are required.
func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := new(Config)
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if c.Server.URL == "" || c.Server.Token == "" {
		return nil, errors.New(path + ": server.server_url and server.token are required")
	}
	if c.Logs.MinLevel != "" {
		level, ok := levels[strings.ToLower(c.Logs.MinLevel)]
		if !ok {
			return nil, fmt.Errorf("%s: unknown logs.min_level %q", path, c.Logs.MinLevel)
		}
		c.minLevel = level
	}
	if c.Logs.MaxBatch <= 0 || c.Logs.MaxBatch > defaultMaxBatch {
		c.Logs.MaxBatch = defaultMaxBatch
	}
	c.client = defaultClient
	if c.Server.CAFile != "" {
		pem, err := os.ReadFile(c.Server.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New(c.Server.CAFile + ": no certificate found")
		}
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = &tls.Config{RootCAs: pool}
		c.client = &http.Client{Timeout: defaultClient.Timeout, Transport: t}
	}
	return c, nil
}
