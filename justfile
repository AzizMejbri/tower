default:
    @just --list

build:
    go build -o bin/ ./cmd/...

agent: build
    ./bin/monitor-agent

server: build
    ./bin/monitor-server

# Server in the background, agent in the foreground; Ctrl-C stops both.
dev: build
    #!/usr/bin/env sh
    ./bin/monitor-server &
    server_pid=$!
    trap 'kill $server_pid 2>/dev/null' EXIT INT TERM
    sleep 0.5
    ./bin/monitor-agent

test:
    go test ./...

# Let the agent trace processes it didn't start (redo after each build).
setcap: build
    sudo setcap cap_sys_ptrace+ep bin/monitor-agent

# Self-signed TLS certificate in configs/ for the given host name.
cert host="localhost":
    openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN={{host}}" \
        -addext "subjectAltName=DNS:{{host}},DNS:localhost,IP:127.0.0.1" \
        -keyout configs/tls.key -out configs/tls.crt

# Put the datasource, dashboard and alerts into a Grafana container.
grafana container="grafana":
    scripts/install-grafana.sh {{container}}

# Also deletes the database.
clean:
    rm -rf bin
    rm -f tower.db tower.db-shm tower.db-wal
