#!/bin/sh
# Install monitor-agent as a systemd service. Build first (`just build`), then:
#   sudo scripts/install-agent.sh <server-url> <token> [ca-file]
# An existing config is kept. DESTDIR=<dir> stages the files only.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
D=${DESTDIR:-}
conf=$D/etc/tower/agent.yaml
if [ ! -e "$conf" ] && [ $# -lt 2 ]; then
    echo "usage: $0 <server-url> <token> [ca-file]" >&2
    exit 1
fi

install -Dm755 "$here/bin/monitor-agent" "$D/usr/local/bin/monitor-agent"
install -Dm644 "$here/scripts/systemd/monitor-agent.service" "$D/etc/systemd/system/monitor-agent.service"
install -d "$D/etc/tower"

if [ ! -e "$conf" ]; then
    ca=
    if [ -n "${3:-}" ]; then
        install -m644 "$3" "$D/etc/tower/ca.crt"
        ca="  ca_file: /etc/tower/ca.crt"
    fi
    (umask 077; cat > "$conf" <<CONF
server:
  server_url: $1
  token: $2
$ca
logs:
  interval: 5
  logs_path: []
  min_level: info
processes: []
CONF
    )
    echo "wrote $conf"
fi

if [ -z "$D" ]; then
    systemctl daemon-reload
    systemctl enable monitor-agent
    systemctl restart monitor-agent
fi
