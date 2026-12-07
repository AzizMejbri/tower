// Package model holds the wire types shared by agent and server.
package model

import "encoding/json"

// IngestMetrics is the body of POST /api/v1/ingest/metrics. Stats stays raw:
// the server stores and queries it by path.
type IngestMetrics struct {
	AgentID   string          `json:"agent_id"`
	Timestamp int64           `json:"timestamp"`
	Stats     json.RawMessage `json:"stats"`
}

type IngestEvents struct {
	AgentID string            `json:"agent_id"`
	Events  []json.RawMessage `json:"events"`
}

type SyscallRecord struct {
	Name       string `json:"name"`
	TsEnterNs  int64  `json:"ts_enter_ns"`
	DurationNs int64  `json:"duration_ns"`
	Retval     int64  `json:"retval"`
}

type IngestSyscalls struct {
	AgentID string          `json:"agent_id"`
	Process string          `json:"process"`
	Events  []SyscallRecord `json:"events"`
}
