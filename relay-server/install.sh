#!/bin/sh
# OneLink relay installer for a Linux server (Ubuntu, Debian, Fedora, ...). Installs Docker if needed,
# downloads the relay, creates a random relay secret and starts it with HTTPS.
#
#   With your own domain (its DNS A record must already point at this server; ports 80 and 443 open):
#     curl -fsSL https://raw.githubusercontent.com/tibrusjer/OneLinkRDP/main/relay-server/install.sh | sudo sh -s -- relay.example.com
#
#   Without a domain (free Cloudflare quick tunnel, no open ports needed):
#     curl -fsSL https://raw.githubusercontent.com/tibrusjer/OneLinkRDP/main/relay-server/install.sh | sudo sh -s -- --tunnel
#
# Run it again to update the relay. Settings live in /opt/onelink-relay/relay-server/.env.
set -eu

DIR="${ONELINK_RELAY_DIR:-/opt/onelink-relay}"
REPO="${ONELINK_RELAY_REPO:-https://github.com/tibrusjer/OneLinkRDP.git}"
MODE=""
DOMAIN=""

case "${1:-}" in
  --tunnel) MODE=tunnel ;;
  ""|-h|--help)
    sed -n '2,12p' "$0" 2>/dev/null || true
    echo "Usage: install.sh <your-relay-domain> | --tunnel"
    exit 1 ;;
  *) MODE=https; DOMAIN="$1" ;;
esac
if [ -n "$DOMAIN" ] && ! echo "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'; then
  echo "\"$DOMAIN\" is not a domain name. Give just the name, like relay.example.com (no https://)." >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Installing Docker..."
  curl -fsSL https://get.docker.com | sh
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "Docker Compose v2 is missing; install the docker-compose-plugin package and run this again." >&2
  exit 1
fi
if ! command -v git >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -q && apt-get install -yq git
  elif command -v dnf >/dev/null 2>&1; then dnf install -yq git
  else echo "Please install git and run this again." >&2; exit 1; fi
fi

if [ -d "$DIR/.git" ]; then
  echo "Updating $DIR..."
  git -C "$DIR" pull --ff-only -q
else
  echo "Downloading the relay to $DIR..."
  git clone -q --depth 1 "$REPO" "$DIR"
fi
cd "$DIR/relay-server"

if [ ! -f .env ]; then
  cp .env.example .env
  SECRET="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
  sed -i "s/^RELAY_SECRET=.*/RELAY_SECRET=$SECRET/" .env
  chmod 600 .env
fi
if [ -n "$DOMAIN" ]; then
  sed -i "s/^RELAY_DOMAIN=.*/RELAY_DOMAIN=$DOMAIN/" .env
fi
SECRET="$(sed -n 's/^RELAY_SECRET=//p' .env)"

# Stop whichever profile ran before, then start the chosen one.
docker compose --profile https --profile tunnel --profile named-tunnel down --remove-orphans >/dev/null 2>&1 || true
docker compose --profile "$MODE" up -d --build

if [ "$MODE" = tunnel ]; then
  echo "Waiting for the Cloudflare tunnel address..."
  URL=""
  i=0
  while [ $i -lt 30 ] && [ -z "$URL" ]; do
    sleep 2
    URL="$(docker compose logs tunnel 2>/dev/null | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | tail -1 || true)"
    i=$((i + 1))
  done
  [ -n "$URL" ] || URL="(not ready yet; run: docker compose -f $DIR/relay-server/docker-compose.yml logs tunnel)"
  RELAY_URL="$(echo "$URL" | sed 's#^https://#wss://#')"
else
  RELAY_URL="wss://$DOMAIN"
fi

echo
echo "OneLink relay is running."
echo "In OneLink on every PC, open Settings > Internet Relay Server and enter:"
echo "  Relay URL:    $RELAY_URL"
echo "  Relay secret: $SECRET"
if [ "$MODE" = tunnel ]; then
  echo "Note: the quick tunnel address changes if the tunnel restarts. See docs/self-hosting.md for a fixed address."
fi
