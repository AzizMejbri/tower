#!/bin/sh
# Install monitor-server as a systemd service. Build first (`just build`), then
# run with sudo. An existing config is kept. DESTDIR=<dir> stages the files
# without touching users or services.
set -eu
cd "$(dirname "$0")/.."
D=${DESTDIR:-}

install -Dm755 bin/monitor-server "$D/usr/local/bin/monitor-server"
install -Dm644 scripts/systemd/monitor-server.service "$D/etc/systemd/system/monitor-server.service"
install -d "$D/etc/tower"

conf=$D/etc/tower/server.yaml
if [ ! -e "$conf" ]; then
    token=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    (umask 077; cat > "$conf" <<CONF
listen_addr: 0.0.0.0:8080
db_path: /var/lib/tower/tower.db
token: $token
retention_days: 30
downsample_after_hours: 24
CONF
    )
    echo "wrote $conf with a new random token"
fi

if [ -z "$D" ]; then
    id tower >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/bin/nologin tower
    chown root:tower "$conf"
    chmod 640 "$conf"
    systemctl daemon-reload
    systemctl enable monitor-server
    systemctl restart monitor-server
fi
