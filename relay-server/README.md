# OneLink RDP Relay Server

A tiny, zero-dependency Node.js WebSocket relay that connects two **OneLink RDP** apps over the internet for Partner ID + PIN remote control, with zero extra software or router setup on either PC.

## Security Model
- **Zero credentials handled:** The relay only forwards opaque binary packets that the two apps encrypt end to end (AES-256 + HMAC-SHA256 with session keys from a PIN-authenticated SPAKE2 exchange). It never sees the PIN.
- **Hashed room names:** Rooms are named by a one-way hash of the Partner ID, so the relay never sees the ID itself.
- **Optional `RELAY_SECRET`:** Set `RELAY_SECRET=<long-random-string>` (in `.env` for Docker Compose, or `--secret` for the standalone binary) and enter the same secret in OneLink -> **Settings** -> **Internet Relay Server**.
- **TLS/WSS enforced:** `OneLinkRDP.exe` strictly requires `wss://` for all remote relays.
- **Remote control (Partner ID + PIN) is end-to-end encrypted:** viewer and host run a SPAKE2 key exchange authenticated by the PIN, so the relay never learns the PIN or the session keys and cannot brute-force the PIN from recorded traffic.
- **Wrong-PIN lockouts:** the host reports each wrong PIN (`{"type":"auth_failed"}`) and the relay counts them per Partner ID room and per client IP. After `AUTH_ROOM_FREE_FAILS` (default 5) or `AUTH_IP_FREE_FAILS` (default 10) failures, new viewers are refused with `{"type":"auth_locked","retryAfter":<seconds>}` for 1 minute, doubling with each further failure up to 1 hour. A correct PIN resets the room counter. The host app enforces its own lockout too, so this works even with an older or untrusted relay.
- **Client IPs behind a proxy:** set `TRUST_PROXY=1` when exactly one reverse proxy (like the bundled Caddy) sits in front of the relay, so per-IP limits use `X-Forwarded-For`. If the relay can't see real client IPs (e.g. Render), set `AUTH_IP_FREE_FAILS=0` and `CLIENT_JOINS_PER_MIN=0` so all users aren't lumped into one IP.
- **Tests:** `node --test relay-server/test/relay.test.js` (no npm install needed).

## Host your own

See **[docs/self-hosting.md](../docs/self-hosting.md)** for every option: a one-line installer for Linux servers, Docker Compose with automatic HTTPS (Caddy) or a Cloudflare Tunnel, Render, and the standalone `OneLinkRelay.exe` / `onelink-relay` binaries from each release.

Files here:
- `server.js`: the relay (Node.js built-ins only, no `npm install`). `node server.js --help` lists its settings.
- `docker-compose.yml`, `Caddyfile`, `.env.example`: Docker setup with `https`, `tunnel` and `named-tunnel` profiles.
- `install.sh`: Linux installer that sets up the Docker setup with a random secret.
- `build-binary.js`: builds the standalone binary (Node single executable application).
- `render.yaml`, `fly.toml`: Render and Fly.io configs.

OneLink's own relay (`relay.limadd.com`) runs on Render as a manual-deploy web service.
