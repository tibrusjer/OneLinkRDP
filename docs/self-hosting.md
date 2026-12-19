# Host your own OneLink relay

OneLink connects two PCs through a small relay server. By default the app uses OneLink's free relay (`wss://relay.limadd.com`). You can run your own instead, so your sessions go through a server you control.

The relay never sees your screen, keystrokes or PIN: everything is end-to-end encrypted between the two apps. Hosting your own gives you control over availability, location and who may use the relay (with a relay secret).

**Every PC that connects to another must use the same relay.** After you set it up, share a setup code (see [Point OneLink at your relay](#point-onelink-at-your-relay)).

## Pick a way to run it

| Option | Good for | Needs |
| --- | --- | --- |
| [Inside the OneLink app](#0-inside-the-onelink-app-easiest) | The easiest start: one click on a Windows PC | A PC that stays on with OneLink open |
| [One-line installer](#1-linux-server-one-line-installer) | A VPS or Linux box | A Linux server, optionally a domain |
| [Docker Compose](#2-docker-compose) | Anyone already using Docker | Docker |
| [Render](#3-render-free-tier) | No server at all | A free Render account |
| [OneLinkRelay.exe](#4-windows-pc-onelinkrelayexe) | A Windows PC that stays on | Windows; HTTPS via a tunnel or certificate |

OneLink only talks to relays over **wss://** (HTTPS), so each option below includes a way to get a certificate. A plain `ws://` address only works for `127.0.0.1` / `localhost`, for testing.

## 0. Inside the OneLink app (easiest)

1. Open OneLink on the PC that should host the relay and go to **Settings > Host a Relay on This PC**.
2. Press **Start Hosting**. Windows asks once for permission to add a firewall rule for OneLink.
3. Press **Copy Setup Code for Other PCs** and send the code to the people who will connect. They paste it under **Settings > Internet Relay Server** (**Paste Setup Code**, then **Save & Reconnect**).

What OneLink does for you:

- Creates the relay's own certificate (kept in your Windows certificate store) and puts its fingerprint in the setup code, so the other PCs trust exactly this relay and connections stay encrypted with `wss://`. No domain or certificate authority is needed.
- Adds a Windows Firewall rule for OneLink on the relay port.
- Asks your router to forward the port over UPnP and reads your public address from it (or from api.ipify.org if the router doesn't say).
- Creates a random relay secret, and switches this PC's own sharing onto the relay.
- Starts the relay again whenever OneLink starts, until you press **Stop Hosting**.

Things to know:

- The relay runs only while OneLink is open and the PC is awake.
- If your router doesn't support UPnP, the status line tells you which port to forward to which address. Some internet providers (carrier-grade NAT) don't allow incoming connections at all; OneLink warns when it detects that. Use a Cloudflare Tunnel (option 2 or 4) then.
- Most home connections get a new public IP address now and then, which breaks setup codes already shared. A free dynamic DNS name (for example from DuckDNS) in **Internet address** avoids that.
- Port 443 works through the most networks. If another program uses it, pick another port such as 29473, which hardly any router, game or business service uses (avoid 8443: many routers use it for their own settings page; 10443 is a common VPN port).
- **DMZ on your router:** if your router sends all incoming traffic to another device (DMZ, sometimes called "exposed host"), that rule can swallow the automatic UPnP forward: OneLink shows the port as forwarded, but nobody can connect from outside. Add a manual port forward for the relay port to this PC in the router's Port Forwarding / Virtual Server page (manual rules win over DMZ), or turn DMZ off.
- PCs on the same home network may not reach the relay through your public address if your router doesn't support "hairpin" connections.

## 1. Linux server: one-line installer

With your own domain (create a DNS **A record**, for example `relay.example.com`, pointing at the server, and open ports 80 and 443):

```bash
curl -fsSL https://raw.githubusercontent.com/tibrusjer/OneLinkRDP/main/relay-server/install.sh | sudo sh -s -- relay.example.com
```

Without a domain or open ports (free Cloudflare quick tunnel):

```bash
curl -fsSL https://raw.githubusercontent.com/tibrusjer/OneLinkRDP/main/relay-server/install.sh | sudo sh -s -- --tunnel
```

The installer installs Docker if needed, downloads the relay to `/opt/onelink-relay`, creates a random relay secret, starts everything and prints the **Relay URL** and **Relay secret** to enter in OneLink. Run the same command again to update.

A quick tunnel's address changes whenever the tunnel restarts (for example after a reboot). For a fixed address, use your own domain or a named Cloudflare tunnel (below).

## 2. Docker Compose

```bash
git clone https://github.com/tibrusjer/OneLinkRDP.git
cd OneLinkRDP/relay-server
cp .env.example .env      # then edit .env: set RELAY_SECRET (and RELAY_DOMAIN for HTTPS)
```

Then start it one of three ways:

- **Your own domain, automatic HTTPS (Caddy + Let's Encrypt):** set `RELAY_DOMAIN` in `.env`, open ports 80 and 443, then
  `docker compose --profile https up -d --build`. Your URL is `wss://<RELAY_DOMAIN>`.
- **Cloudflare quick tunnel (no domain, no open ports):** `docker compose --profile tunnel up -d --build`, then
  `docker compose logs tunnel | grep trycloudflare` shows your address. Use it with `wss://` instead of `https://`.
- **Cloudflare named tunnel (fixed address on your Cloudflare domain):** in the Cloudflare dashboard go to Zero Trust > Networks > Tunnels, create a tunnel, add a public hostname that points to `http://relay:8080`, copy the tunnel token into `TUNNEL_TOKEN` in `.env`, then `docker compose --profile named-tunnel up -d --build`.

Check it with `curl https://<your-relay>/health`, which answers `{"ok":true,...}`.

Already running Nginx or another reverse proxy? Run just the relay on loopback and proxy WebSocket traffic to it:

```bash
docker build -t onelink-relay .
docker run -d --name onelink-relay --restart unless-stopped -p 127.0.0.1:8080:8080 \
  -e TRUST_PROXY=1 -e RELAY_SECRET=<a long random string> onelink-relay
```


```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 3600s;
}
```

## 3. Render (free tier)

1. Fork this repository on GitHub (or use it directly if it's yours).
2. In [Render](https://dashboard.render.com), choose **New > Web Service** and pick the repository.
3. Set **Root Directory** to `relay-server`, **Runtime** to Docker, and choose the Free instance type.
4. Under **Environment**, add `AUTH_IP_FREE_FAILS=0`, `CLIENT_JOINS_PER_MIN=0` (Render hides real client IPs) and `RELAY_SECRET=<a long random string>`.
5. Deploy. Your relay URL is `wss://<service-name>.onrender.com`.

Free Render services sleep after 15 minutes without traffic, so the first connection after a quiet spell can take up to a minute. Fly.io works too: `relay-server/fly.toml` is ready for `fly launch`.

## 4. Windows PC: OneLinkRelay.exe

Every [release](https://github.com/tibrusjer/OneLinkRDP/releases/latest) includes `OneLinkRelay-<version>-windows-x64.exe` (and `onelink-relay-<version>-linux-x64` for Linux). It's the whole relay in one file, with no Node.js or Docker needed.

```powershell
OneLinkRelay.exe --port 8080 --secret <a long random string>
```

Run `OneLinkRelay.exe --help` for all settings. The relay listens on plain HTTP, so give it HTTPS in one of these ways:

- **Cloudflare quick tunnel:** install [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) and run `cloudflared tunnel --url http://localhost:8080`. It prints an `https://....trycloudflare.com` address; enter it in OneLink as `wss://....trycloudflare.com`. No router changes needed.
- **Your own certificate:** if you have a domain and a certificate for it (for example from [win-acme](https://www.win-acme.com/)), start with `--port 443 --cert fullchain.pem --key privkey.pem`, forward port 443 on your router to this PC, and allow it through Windows Firewall.

To keep it running, start it from Task Scheduler at startup, or wrap it as a service with a tool such as NSSM.

## Point OneLink at your relay

On each PC:

1. Open OneLink, go to **Settings > Internet Relay Server**.
2. Enter the **Relay URL** (for example `wss://relay.example.com`; `https://` is converted for you) and the **Relay secret**.
3. Press **Check Relay** to confirm the address and secret work, then **Save & Reconnect**.

To set up other PCs quickly, press **Copy Setup Code** on the first PC and send the code (it looks like `onelink-relay:d3NzOi8v...`) to the other person. They paste it into the Relay URL box, or press **Paste Setup Code**, then **Save & Reconnect**. The code contains the relay secret, so share it only with people who should use your relay.

**Use OneLink's Relay** switches back to the free relay. A self-hosted relay never falls back to OneLink's relay, so your connections and your secret stay on your server.

If you use unattended access, turn it off and on again after changing the relay, so the background service uses the new relay too.

## Browser viewer

Your relay also serves the browser viewer at `https://<your-relay>/web/`. Browsers can't send the relay secret, so the browser viewer only works with relays that don't use one.

## Settings reference

Each setting can be an environment variable or a command line flag (`--relay-secret`, `--port`, ...). `--secret`, `--cert` and `--key` are short forms.

| Setting | Default | Meaning |
| --- | --- | --- |
| `PORT` | 8080 | Port to listen on |
| `HOST` | 0.0.0.0 | Address to listen on |
| `RELAY_SECRET` | (none) | Only apps with this secret can connect |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | (none) | PEM certificate and key, to serve `wss://` directly |
| `MAX_ROOMS` | 50 | Maximum concurrent hosts |
| `TRUST_PROXY` | 0 | Number of reverse proxies in front (1 behind Caddy, Nginx or cloudflared) |
| `AUTH_ROOM_FREE_FAILS` | 5 | Wrong PINs per Partner ID before lockouts start |
| `AUTH_IP_FREE_FAILS` | 10 | Wrong PINs per client IP before lockouts start (0 = off) |
| `CLIENT_JOINS_PER_MIN` | 30 | Connection attempts per IP per minute (0 = unlimited) |

See [`relay-server/README.md`](../relay-server/README.md) for how the relay works and its security model.
