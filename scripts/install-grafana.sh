#!/bin/sh
# Copy the Tower datasource, dashboard and alerts into a Grafana container and
# restart it. Other dashboards and datasources in it are left alone.
#   scripts/install-grafana.sh [container]
# TOWER_URL, TOWER_TOKEN and TOWER_CA override what configs/server.yaml says.
set -eu
cd "$(dirname "$0")/.."
container=${1:-grafana}

value() { sed -n "s/^$1:[[:space:]]*//p" configs/server.yaml | sed "s/[[:space:]]*#.*//; s/^[\"']//; s/[\"']$//"; }
scheme=http
[ -n "$(value tls_cert)" ] && scheme=https
url=${TOWER_URL:-$scheme://localhost:$(value listen_addr | sed 's/.*://')}
token=${TOWER_TOKEN:-$(value token)}
ca=${TOWER_CA:-$(value tls_cert)}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -r grafana/provisioning/. "$tmp"
ds=$tmp/datasources/tower.yaml
# Grafana expands $ in provisioning files, so double it.
esc() { printf %s "$1" | sed 's/\$/$$/g; s/[&|\\]/\\&/g'; }
sed -i "s|__URL__|$(esc "$url")|g; s|__TOKEN__|$(esc "$token")|g" "$ds"
if [ -n "$ca" ] && [ "${url#https}" != "$url" ]; then
    sed -i 's|^    jsonData:|&\n      tlsAuthWithCACert: true|' "$ds"
    { echo "      tlsCACert: |"; sed 's/^/        /' "$ca"; } >> "$ds"
fi
chmod -R a+rX "$tmp"

docker cp "$tmp/." "$container:/etc/grafana/provisioning/"
docker restart "$container" >/dev/null
echo "installed into '$container' (datasource -> $url)"
