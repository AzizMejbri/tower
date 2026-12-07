package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
)

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

// push POSTs body as JSON to /api/v1/ingest/<kind>.
func push(kind string, body any) error {
	cfg := live.Load()
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	url := cfg.Server.URL + "/api/v1/ingest/" + kind
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cfg.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) // drain so the connection is reused
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %s for url (%s)", resp.Status, url)
	}
	return nil
}
