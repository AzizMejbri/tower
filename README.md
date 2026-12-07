# Tower

Host and process monitoring: `monitor-agent` collects metrics, syscalls and log
lines; `monitor-server` stores them in SQLite and serves them to Grafana.
Linux x86_64, kernel 5.3+.

    just dev       # server + agent, using configs/
    just test
    just setcap    # let the agent trace processes it didn't start
    just grafana   # datasource, dashboard and alerts into your Grafana container

## Server config (`configs/server.yaml`)

| key | meaning |
| --- | --- |
| `listen_addr`, `db_path`, `token` | required |
| `retention_days` | delete data older than this (0 = keep) |
| `downsample_after_hours` | average older metrics per minute (0 = keep) |
| `agent_tokens` | `hostname: token`; send-only, for that host only |
| `tls_cert`, `tls_key` | serve HTTPS |

Deleted data frees space inside the database for reuse. To shrink the file, stop
the server and run `sqlite3 tower.db vacuum`.

## Agent config (`configs/agent.yaml`)

`server.server_url`, `server.token` (required), `server.ca_file`;
`logs.logs_path`, `logs.interval`, `logs.min_level` (log, info, warning, error,
critical), `logs.log_max_acc` (events per request); `processes[]` with `name`,
`match` or `pid`, `log_path`, `trace_syscalls`, `allow_list`.

Lines not in `[LEVEL] source: message` form count as `info`.
Both configs reload on save; listener, TLS and database changes need a restart.

## Install as services

    just build
    sudo scripts/install-server.sh
    sudo scripts/install-agent.sh http://server:8080 <token> [ca.crt]

## Alerts

Agent offline, high CPU, memory or disk, and bursts of log errors. They show in
Grafana under Alerting; add a contact point there to be notified.

## API

`GET /api/v1/` `agents`, `processes`, `metrics`, `events`, `syscalls`,
`syscalls/summary`, `status`. All need `Authorization: Bearer <token>`.
