# Secure RDP Relay Server

A tiny, zero-dependency Node.js WebSocket relay that bridges **Secure RDP Manager** over the internet so **one `srdp://` link works automatically on both LAN and the internet** with zero extra VPN software installed on either PC.

## Security Model
- **Zero credentials handled:** The relay only forwards opaque binary bytes of Windows' own TLS/NLA-encrypted RDP stream.
- **256-bit random room tokens:** Every sharing session generates a fresh cryptographic room token.
- **Optional `RELAY_SECRET`:** Set `RELAY_SECRET=<long-random-string>` in your host environment and enter the same secret in Secure RDP Manager (or bake `DefaultRelayUrl` / `DefaultRelaySecret` into `src/AppVersion.cs`) so only your own machines can use your relay.
- **TLS/WSS enforced:** `SecureRdpManager.exe` strictly requires `wss://` for all remote relay URLs.

## Quick Deploy Options (2 Minutes)

### Option A: Fly.io
```bash
cd relay-server
fly launch --no-deploy
# Optional: fly secrets set RELAY_SECRET="your-long-random-secret"
fly deploy
```
Your relay URL will be: `wss://<your-app-name>.fly.dev`

### Option B: Render.com / Railway.app
1. Push `relay-server/` to a GitHub repo (or deploy directly from Docker).
2. Create a new **Web Service** using `Dockerfile` (HTTPS/WSS is enabled automatically!).
3. Copy your `wss://<your-service>.onrender.com` (or `.up.railway.app`) URL into **Secure RDP Manager**.

### Option C: Your Own VPS (Docker + Caddy/Nginx)
```bash
docker build -t secure-rdp-relay .
docker run -d --name secure-rdp-relay -p 127.0.0.1:8080:8080 -e RELAY_SECRET="change-me" --restart unless-stopped secure-rdp-relay
```
Put Caddy or Nginx with HTTPS in front proxying `/ws` and `/health` to `127.0.0.1:8080`.
