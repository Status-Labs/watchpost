#!/usr/bin/env bash
# Builds the images from this checkout and runs them on a server over SSH, with
# no registry or GitHub involved. For trying a branch before it's merged:
#
#   deploy/ship.sh user@server
#
# The server only needs Docker with the Compose plugin. The first run creates
# ~/watchpost/.env there and stops, so you can fill it in.
set -euo pipefail
cd "$(dirname "$0")"
server=${1:?usage: deploy/ship.sh user@server}
images=(ghcr.io/status-labs/watchpost:latest ghcr.io/status-labs/watchpost-caddy:latest)

case $(ssh "$server" 'docker compose version >/dev/null && uname -m') in
x86_64) platform=linux/amd64 ;;
aarch64 | arm64) platform=linux/arm64 ;;
*) echo "The server needs Docker with the Compose plugin, on x86-64 or ARM64, and $server must be allowed to use it." >&2; exit 1 ;;
esac

ssh "$server" 'mkdir -p watchpost && cat > watchpost/compose.yml' < compose.yml
if ! ssh "$server" 'test -f watchpost/.env'; then
	ssh "$server" 'umask 077 && cat > watchpost/.env' < .env.example
	echo "Created ~/watchpost/.env on the server. Fill it in, then run this again."
	exit 0
fi

echo "Building for $platform from $(git describe --always --dirty)..."
# Through Compose, which can build these even without Docker's buildx plugin.
DOCKER_DEFAULT_PLATFORM=$platform docker compose --project-directory . -f - build -q <<EOF
name: watchpost-ship
services:
  app: { image: "${images[0]}", build: .. }
  caddy: { image: "${images[1]}", build: ./caddy }
EOF

echo "Sending images..."
docker save "${images[@]}" | gzip | ssh "$server" 'gunzip | docker load'

echo "Starting..."
if ! ssh "$server" 'cd watchpost && docker compose up -d --no-build --pull never --remove-orphans --wait --wait-timeout 90 app caddy'; then
	ssh "$server" 'cd watchpost && docker compose logs --no-log-prefix --tail 20 migrate app' >&2
	exit 1
fi
ssh "$server" 'cd watchpost && docker compose ps && docker image prune -f >/dev/null'
