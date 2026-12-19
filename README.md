# OneLink RDP

A lightweight Windows app for remote control over the internet. Share a **Partner ID** and a temporary **PIN**, and the other person sees and controls your desktop inside OneLink. No router setup, no admin rights, no extra software on either PC.

## Download

Get the latest release from the [Releases page](https://github.com/tibrusjer/OneLinkRDP/releases/latest):

- **`OneLinkSetup-<version>.exe` (recommended):** installs OneLink for your Windows user in a few seconds, without admin rights, adds it to the Start menu (and the desktop if you like) and opens it. Uninstall from **Settings → Apps**.
- **`OneLink-Portable-<version>.zip` (portable):** no install. Unzip it anywhere, for example a USB stick, and run `OneLinkRDP.exe`. Each PC still keeps its own Partner ID.
- **`OneLinkRDP.exe`:** the portable app as a bare file, without the zip.

Both update themselves from inside the app. OneLink isn't code-signed yet, so Windows may show **"Windows protected your PC"**: click **More info → Run anyway**. See [`docs/code-signing.md`](docs/code-signing.md) for what removing that warning would take.

The first time OneLink opens it asks one question, **"Get help on this PC"** or **"Help someone else"**, and then shows the steps for that choice. The **Help** button at the top brings this back.

## How it works

1. **On the PC that needs help:** open OneLink. The **Allow Remote Control** panel shows **Your ID** (9 digits) and a temporary **PIN** (6 digits). Click **Copy ID & Password** and send them to your helper.
2. **On the helper's PC:** open OneLink, type the Partner ID and PIN under **Control Remote Computer** (or copy the shared text and click **Paste & Go**), then click **Connect**.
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
- **Verified updates:** the built-in updater checks GitHub Releases over HTTPS, then verifies the download's PE header and SHA-256 before replacing `OneLinkRDP.exe` (it always downloads the app itself, never the installer).

## Other features

- **Admin prompts and the lock screen (optional):** click **Turn on** under *Allow Remote Control* to install a small background helper (needs administrator rights once). While OneLink is open and sharing, your partner can then click through UAC prompts, use programs running as administrator, unlock the PC and press **Ctrl+Alt+Del**. **Turn off** removes it again. See [`docs/uac-and-lock-screen.md`](docs/uac-and-lock-screen.md).
- **Unattended access (optional):** click **Set up** next to *Unattended access* to set a permanent password (needs administrator rights once). You can then reach this PC from anywhere with its Partner ID and that password, with nobody at it: at the sign-in screen after a restart, on the lock screen and with OneLink closed. Type the password where you'd type the PIN. For extra safety you can also require a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password). In such a session, **Restart PC** in the viewer restarts the remote PC and reconnects by itself when it's back, and **More > Restart in Safe Mode** does the same into Safe Mode with networking for one boot (for removing a driver or program that breaks normal Windows). See [`docs/unattended-access.md`](docs/unattended-access.md).
- **Recent & favorites:** every PC you connect to is listed under *Control Remote Computer* with its name and when you last used it. Star the ones you use often, rename them, and connect with one click. Unattended passwords can be remembered in Windows Credential Manager (PINs never are), so a saved PC connects straight away.
- **Chat:** click **Chat** in the viewer toolbar, or on the green session bar on the shared PC, to message the other person during a session. A new message opens the chat on the other side.
- **Pause control and view only:** the person at the shared PC can click **Pause control** on the session bar to stop the partner's mouse and keyboard for a moment (the partner still sees the screen and is told why). The viewer can switch on **More → View only** to watch without touching anything.
- **Privacy mode:** in a session opened with the unattended password, **More → Privacy mode** blacks out the remote PC's own monitors and ignores its local mouse and keyboard while you work; you still see the real desktop. Ctrl+Alt+Del always works locally, and it switches off when the session ends. Needs Windows 10 version 2004 or later and OneLink open on that PC.
- **Wake-on-LAN:** after you've connected to a PC once, **⋯ → Wake up** in *Recent & favorites* sends it a wake-up signal. This works when your PC is on the same network as the sleeping one and Wake-on-LAN is turned on in its BIOS and network adapter settings (wired connections work best).
- **Session recording:** in the viewer, **More → Record this session** saves the session to *Videos\OneLink Recordings* (`.onelinkrec`, about as big as the data the session used). The person at the other PC sees that they're being recorded. Play recordings with **Recordings** under *Recent & favorites*, or by double-clicking the file; the player can pause, seek and play at up to 8x.
- **Session permissions:** while someone controls your PC, **Allow ▾** on the session bar turns the shared clipboard and file transfer off or on for that session (next to **Pause control** for mouse and keyboard). The viewer is told what changed.
- **Draw on the partner's screen:** in the viewer, **More → Draw on the partner's screen** turns your mouse into a red pen; the person at the other PC sees your strokes on top of their screen (they fade after 30 seconds, or use **Clear drawings**). Turn it off in the same menu to control the PC again. Needs OneLink open on that PC.
- **Command prompt:** in a session opened with the unattended password, **More → Command prompt on the partner PC** opens a command window that runs there as the signed-in user (never as SYSTEM; at the sign-in screen it's refused). Pausing control or ending the session closes it, and the person at that PC sees that it was opened.
- **System info:** in the viewer, **More → System info of the partner PC** shows its Windows version, uptime, processor, memory, disks, IP addresses and who is signed in, with a *Copy all* button.
- **Browser viewer:** open `https://relay.limadd.com/web/` on any phone, tablet or computer to control a PC with its Partner ID and PIN or unattended password, nothing to install. Screen, mouse, touch, keyboard, Ctrl+Alt+Del, clipboard text and files (up to 512 MB) work there; the other extras need the Windows app. See [`docs/web-viewer.md`](docs/web-viewer.md).
- **Connection history:** **History** on the host card lists who connected to this PC and where you connected to, with times and durations. Unattended sessions, wrong passwords and remote restarts are recorded by the background helper in `C:\Program Files\OneLink\sessions.log`, which users can read but not change, so they show up even if OneLink was closed. Uninstalling the helper deletes that log.
- **Windows RDP tab:** saved Microsoft Remote Desktop profiles (with `/admin`, NLA, RD Gateway and Windows Credential Manager "Remember me") for PCs you can already reach on your network or VPN.
- **Settings tab:** relay URL and optional relay secret, update feed and update checks.

## Relay server

The app uses `wss://relay.limadd.com` by default, with `wss://onelink-rdp-relay.onrender.com` as a fallback. To host your own relay (one-line Linux installer, Docker, Render, or the standalone `OneLinkRelay.exe`), follow [`docs/self-hosting.md`](docs/self-hosting.md), then enter its URL under **Settings** or paste a setup code from another PC.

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

GitHub Actions (`.github/workflows/release.yml`) then stamps the version from the tag into `src\AppVersion.cs`, builds `OneLinkRDP.exe`, runs the unit, live relay and WPF smoke tests, builds `OneLinkSetup-<version>.exe` with Inno Setup and checks that it installs, starts and uninstalls cleanly, and publishes the GitHub Release with the installer, the portable zip, the bare exe and the SHA-256 the updater checks. Existing users are offered the update on their next launch. To rebuild an existing release, run the workflow manually from the Actions tab with that tag.

Bumping `Current` in `src\AppVersion.cs` is optional, but keeps local builds showing the right version.

## Building and testing locally

Requires only the built-in Windows .NET Framework 4.x compiler (`csc.exe`) and Node.js (for the live relay test):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-tests.ps1
```

To build the installer too, install [Inno Setup](https://jrsoftware.org/isdl.php) 6.3 or newer and run (add `-Test` to also install, launch and uninstall it):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-installer.ps1
```

Every pull request and push to `main` runs the same build, tests and installer check (`.github/workflows/build.yml`).
