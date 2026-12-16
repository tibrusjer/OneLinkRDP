# Browser viewer

`https://<relay>/web/` (for the default relay: https://relay.limadd.com/web/) controls a PC running OneLink
from any modern browser, phones included, with nothing installed. The relay serves two static files from
`relay-server/web/`; the page then talks to the same relay over WebSocket like the Windows viewer.

## What it does

- Partner ID + session PIN or unattended password (digits only = PIN, same rule as the app), and the
  authenticator code when the PC asks for one.
- Screen (change-only updates, monitor picker), mouse, wheel, keyboard (physical keys map to Windows
  virtual-key codes), Ctrl+Alt+Del, Windows key, view only, full screen, host notices and chat messages.
- Touch: tap = click, long press = right click, drag = left-button drag. **Keyboard** opens the phone's
  on-screen keyboard; typed characters are sent as US-layout key presses.

Not in the browser yet: clipboard, file transfer, recording, drawing, command prompt, restart, privacy mode.

## Security

- Same protocol as the app (`onelink-core.js`): SPAKE2-P256 keyed with PBKDF2 of the PIN or password,
  key confirmation both ways, then AES-256-CBC + HMAC-SHA256 with strict sequence numbers, all in
  WebCrypto/BigInt inside the page. The PIN or password never leaves the page; the relay only forwards.
- Served with a strict CSP (no third-party scripts, connections only to WebSocket endpoints,
  `frame-ancestors 'none'`), `nosniff`, no referrer.
- Browsers can't send the `X-Relay-Secret` header, so a relay with `RELAY_SECRET` set can't be used.
- The P-256 code is not constant-time (JavaScript BigInt). The secrets are per-session random values and
  the PIN-derived scalar, and an attacker would need timing measurements of the page's own CPU work.

## Tests

`relay-server/test/web-viewer.test.js` runs the page's protocol code against the real C# host
(`tests/WebViewerHost.cs`, built by `run-tests.ps1`): PIN login, unattended password login, an encrypted
request and answer, and a wrong PIN. `relay.test.js` checks that `/web/` is served with its headers.

## Deploying

The relay needs a redeploy (Render: Manual Deploy) to start serving `/web/`.
