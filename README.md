# OneLink RDP

A lightweight Windows app (`OneLinkRDP.exe`) for remote control over the internet. Share a **Partner ID** and a temporary **PIN**, and the other person sees and controls your desktop inside OneLink. No install, no router setup, no extra software on either PC.

## How it works

1. **On the PC that needs help:** open `OneLinkRDP.exe`. The **Allow Remote Control** panel shows **Your ID** (9 digits) and a temporary **PIN** (6 digits). Click **Copy ID & Password** and send them to your helper.
2. **On the helper's PC:** open `OneLinkRDP.exe`, type the Partner ID and PIN under **Control Remote Computer** (or copy the shared text and click **Paste & Go**), then click **Connect**.
3. The shared PC asks for permission (unless you turn off **Ask my permission before allowing remote control**), and the helper's live view opens in its own window with mouse and keyboard control. Stop at any time with **Stop Sharing** or by closing the viewer.

Both PCs connect outbound to a small relay server, so it works on Windows Home and Pro, behind home routers and on different networks.

## Security

- **End-to-end encrypted:** the two PCs agree on fresh session keys with a SPAKE2 key exchange that is authenticated by the PIN, then encrypt screen frames, mouse and keyboard events, clipboard and files with AES-256 and HMAC-SHA256. The relay only forwards opaque bytes, never sees the PIN, and can't brute-force it from recorded traffic.
- **Replay-proof:** every packet carries an authenticated counter, so a captured click or keystroke can't be replayed.
- **Wrong-PIN lockouts:** after 5 wrong PINs the host locks new attempts for 30 seconds, doubling up to 30 minutes, and the relay adds its own per-ID and per-IP lockouts.
- **The relay never sees your Partner ID:** the relay room name is a one-way hash of it.
- **Wrong PIN, no session:** packets that don't decrypt and verify are rejected.
- **Consent prompt** on the shared PC by default.
- **TLS required:** the app only talks to remote relays over `wss://`.
- **Verified updates:** the built-in updater checks GitHub Releases over HTTPS, then verifies the download's PE header and SHA-256 before replacing `OneLinkRDP.exe`.

## Other features

- **Admin prompts and the lock screen (optional):** click **Turn on** under *Allow Remote Control* to install a small background helper (needs administrator rights once). While OneLink is open and sharing, your partner can then click through UAC prompts, use programs running as administrator, unlock the PC and press **Ctrl+Alt+Del**. **Turn off** removes it again. See [`docs/uac-and-lock-screen.md`](docs/uac-and-lock-screen.md).
- **Windows RDP tab:** saved Microsoft Remote Desktop profiles (with `/admin`, NLA, RD Gateway and Windows Credential Manager "Remember me") for PCs you can already reach on your network or VPN.
- **Settings tab:** relay URL and optional relay secret, update feed and update checks.

## Relay server

The app uses `wss://relay.limadd.com` by default, with `wss://onelink-rdp-relay.onrender.com` as a fallback. To run your own relay (Docker, Fly.io, Render or a VPS), see [`relay-server/README.md`](relay-server/README.md) and enter its URL under **Settings**.

## Releasing a new version

Pushing a version tag is all a release needs:

```powershell
git tag v0.0.8
git push origin v0.0.8
```

or let the helper script check your working tree, do a local build, and push `main` plus the tag (it uses `v<AppVersion.Current>` unless you pass `-Tag`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\publish-to-github.ps1 -Tag v0.0.8
```

GitHub Actions (`.github/workflows/release.yml`) then stamps the version from the tag into `src\AppVersion.cs`, builds `OneLinkRDP.exe`, runs the unit, live relay and WPF smoke tests, and publishes the GitHub Release with the SHA-256 the updater checks. Existing users are offered the update on their next launch. To rebuild an existing release, run the workflow manually from the Actions tab with that tag.

Bumping `Current` in `src\AppVersion.cs` is optional, but keeps local builds showing the right version.

## Building and testing locally

Requires only the built-in Windows .NET Framework 4.x compiler (`csc.exe`) and Node.js (for the live relay test):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-tests.ps1
```
