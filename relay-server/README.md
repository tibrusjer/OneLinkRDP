# OneLink RDP Relay Server (`relay.limadd.com`)

A tiny, zero-dependency Node.js WebSocket relay that connects two **OneLink RDP** apps over the internet for Partner ID + PIN remote control, with zero extra software or router setup on either PC.

## Security Model
- **Zero credentials handled:** The relay only forwards opaque binary packets that the two apps encrypt end to end (AES-256 + HMAC-SHA256, keyed by the Partner ID and PIN). It never sees the PIN.
- **Hashed room names:** Rooms are named by a one-way hash of the Partner ID, so the relay never sees the ID itself.
- **Optional `RELAY_SECRET`:** Set `RELAY_SECRET=<long-random-string>` in `docker-compose.yml` and enter the same secret in OneLink RDP -> **Updates & Setup Guide** -> **Self-Hosted Internet Relay**.
- **TLS/WSS enforced:** `OneLinkRDP.exe` strictly requires `wss://` for all remote relays.

## Deploy on `relay.limadd.com` (2 Minutes)

### 1. Add DNS Record
In your DNS provider for `limadd.com`, add an **A record**:
- **Host / Name:** `relay` (`relay.limadd.com`)
- **Value:** Your server's public IPv4 address

*(If using Cloudflare DNS, turn Proxy/Orange Cloud **OFF** or keep it ON with SSL mode **Full (Strict)** — Cloudflare supports WebSockets on 443.)*

### 2. Start with Docker Compose + Automatic HTTPS (Caddy)
On your server (with ports `80` and `443` open):
```bash
git clone https://github.com/tibrusjer/OneLinkRDP.git
cd OneLinkRDP/relay-server
docker compose up -d --build
```
Caddy automatically obtains and renews a free Let's Encrypt TLS certificate for `https://relay.limadd.com` (`wss://relay.limadd.com/ws`).

Verify it's live:
```bash
curl https://relay.limadd.com/health
# Expected: {"ok":true,"service":"secure-rdp-relay","activeRooms":0}
```

### Alternative: Already Running Nginx on `limadd.com`?
Run just the relay container on loopback (`docker run -d --name onelink-relay -p 127.0.0.1:8080:8080 --restart unless-stopped $(docker build -q .)`) and add an Nginx HTTPS server block for `relay.limadd.com`:
```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_read_timeout 3600s;
}
```
