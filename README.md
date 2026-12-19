# OneLink RDP

A lightweight Windows app for remote control over the internet. Share a **Partner ID** and a temporary **PIN**, and the other person sees and controls your desktop. No router setup, no admin rights, nothing else to install on either PC. Everything is end-to-end encrypted.

**[Download the latest release](https://github.com/tibrusjer/OneLinkRDP/releases/latest)** · [Quick start](#quick-start) · [How-to guides](#how-to-guides) · [Security](#security) · [Host your own relay](#relay-server)

## Features

| | |
| --- | --- |
| **Remote control** | Live screen, mouse and keyboard with a 9-digit Partner ID and a 6-digit PIN. Works behind home routers, on Windows Home and Pro. |
| **Clipboard & files** | Shared clipboard, and send files both ways (drag and drop onto the viewer). |
| **Multiple monitors** | Pick which of the partner's screens to watch. |
| **Unattended access** | A permanent password to reach your own PC with nobody at it, even at the sign-in screen after a restart. Optional authenticator-app code (2FA). |
| **Admin prompts & lock screen** | Click through UAC prompts, unlock the PC and press Ctrl+Alt+Del remotely. |
| **Game mode** | 60 fps H.264 video with hardware encoding, game sound, locked mouse for camera control, Xbox controllers, automatic quality and a direct connection that skips the relay when possible. |
| **Browser viewer** | Control a PC from any phone, tablet or computer at `https://relay.limadd.com/web/`, nothing to install. |
| **Recent & favorites** | Every PC you connected to, with one-click reconnect, names, stars and Wake-on-LAN. |
| **Chat & drawing** | Message the other person and draw on their screen to point things out. |
| **Privacy & control** | Optional consent prompt, pause control, view only, per-session clipboard/file permissions, privacy mode (blacks out the remote screen). |
| **Admin tools** | Restart and reconnect, remote command prompt, system info, connection history, session recording with a built-in player. |
| **Self-hosting** | Run your own relay with one click inside the app, a Linux one-liner, Docker or a standalone exe. |
| **Windows RDP profiles** | Saved Microsoft Remote Desktop connections for PCs on your network or VPN. |
| **Auto updates** | Verified updates from GitHub Releases. |

## Download

Get the latest release from the [Releases page](https://github.com/tibrusjer/OneLinkRDP/releases/latest):

- **`OneLinkSetup-<version>.exe` (recommended):** installs OneLink for your Windows user in a few seconds, without admin rights, adds it to the Start menu (and the desktop if you like) and opens it. Uninstall from **Settings → Apps**.
- **`OneLink-Portable-<version>.zip`:** no install. Unzip it anywhere, for example a USB stick, and run `OneLinkRDP.exe`. Each PC still keeps its own Partner ID.
- **`OneLinkRDP.exe`:** the portable app as a bare file.
- **`OneLinkRelay-<version>-windows-x64.exe` / `onelink-relay-<version>-linux-x64`:** the standalone relay server, only if you [host your own](docs/self-hosting.md).

OneLink updates itself from inside the app. It isn't code-signed yet, so Windows may show **"Windows protected your PC"**: click **More info → Run anyway**. See [`docs/code-signing.md`](docs/code-signing.md) for what removing that warning would take.

## Quick start

The first time OneLink opens it asks one question, **"Get help on this PC"** or **"Help someone else"**, and shows the steps for that choice. The **Help** button at the top brings this back.

1. **On the PC that needs help:** open OneLink. The **Allow Remote Control** panel shows **Your ID** (9 digits) and a temporary **PIN** (6 digits). Click **Copy ID & Password** and send them to your helper.
2. **On the helper's PC:** open OneLink, type the Partner ID and PIN under **Control Remote Computer** (or copy the shared text and click **Paste & Go**), then click **Connect**.
3. The ID and PIN are enough: the shared PC lets the helper in without anyone clicking Allow (turn on **Ask my permission before allowing remote control** to approve each session). The helper's live view opens in its own window. Stop at any time with **Stop Sharing** on the shared PC or **Disconnect** in the viewer.

Both PCs connect outbound to a small relay server, so it works across different networks without opening ports.

## How-to guides

### Use the viewer

The toolbar at the top of the viewer window has:

- **Quality:** *Smooth (720p)* for slow connections, *Balanced* (default) or *HD (Original)*.
- **Monitor picker:** appears when the partner PC has more than one screen.
- **Clipboard: On/Off**, **Send Files**, **Chat**, **Ctrl+Alt+Del**, **Fullscreen (F11)** and **Disconnect**.
- **More ▾:** view only, press the Windows key, drawing, system info, command prompt, recording, privacy mode and restart.

### Copy text and send files

- **Clipboard:** with **Clipboard: On** in the viewer, text you copy on one PC can be pasted on the other.
- **Send files:** click **Send Files** or drag files onto the viewer window. They are saved to **Downloads\OneLink Received** on the other PC. The person at the shared PC can send files back with **Send File** on their session bar.
- The person at the shared PC can turn clipboard and file transfer off for the session with **Allow ▾** on the green session bar.

### Reach your own PC when nobody is there (unattended access)

1. On the PC you want to reach, click **Set up** next to *Unattended access* (Windows asks for administrator rights once).
2. Choose a permanent password. For extra safety, tick **Also ask for a code from an authenticator app** and add the shown key to Google Authenticator, Microsoft Authenticator, 1Password or similar.
3. From any other PC, enter that PC's Partner ID and type the **password** where you'd type the PIN (a PIN is digits only; anything else counts as a password).

It works at the sign-in screen after a restart, on the lock screen and with OneLink closed. In these sessions **More → Restart the partner PC and reconnect** restarts it and reconnects by itself. Turn on **Remember unattended passwords on this PC** to keep the password in Windows Credential Manager so the PC connects in one click (PINs are never saved). After changing relay server, set up unattended access again. Details: [`docs/unattended-access.md`](docs/unattended-access.md).

### Control a PC that has no monitor

A PC without a monitor (a home server, for example) has no desktop for Windows to draw, so the viewer stays black and OneLink tells you why. Give it a virtual screen once:
- At that PC (or over Windows Remote Desktop): **Settings > Virtual Screen > Add a Virtual Screen**, and approve the Windows prompt.
- From your viewer, in a session opened with the PC's unattended access password: **More > Add a virtual screen**.

This installs the free, signed [Virtual Display Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver), which acts like a 1080p monitor. To remove it, uninstall it in Device Manager under **Display adapters**.

### Click through admin prompts and the lock screen

Click **Turn on** under *Allow Remote Control* to install a small background helper (administrator rights once). While OneLink is open and sharing, your partner can then answer UAC prompts, use programs running as administrator, unlock the PC and press **Ctrl+Alt+Del**. **Turn off** removes it. Unattended access includes this. Details: [`docs/uac-and-lock-screen.md`](docs/uac-and-lock-screen.md).

### Play games remotely (game mode)

1. Connect as usual, then click **Game mode** in the viewer toolbar. The partner PC switches to 60 fps H.264 video (hardware encoder when the graphics card has one).
2. **Sound** plays the partner PC's audio on your PC; click it to mute.
3. For games that use the mouse for the camera, click **Lock mouse** or press **Ctrl+Alt+M**. Press **Ctrl+Alt+M** again to get your mouse back.
4. **Controllers:** plug an Xbox-compatible controller into your PC. On the partner PC, install the free [ViGEmBus driver](https://github.com/nefarius/ViGEmBus/releases) once, and your controller shows up there as an Xbox 360 pad.

The picture quality adjusts itself to the connection. When both PCs can reach each other directly (same network, or a forwarded port), OneLink switches to a direct connection that skips the relay; the status pill then reads **Live (direct)**. Otherwise it stays on the relay.

### Control a PC from a phone or any browser

Open `https://relay.limadd.com/web/` (or `https://<your relay>/web/`), enter the Partner ID and the PIN or unattended password. Tap to click, long-press to right-click, drag to drag, and use **Keyboard** for the on-screen keyboard. Clipboard text, files up to 512 MB, chat and Ctrl+Alt+Del work in the browser; game mode, recording, drawing, command prompt, restart and privacy mode need the Windows app. Details: [`docs/web-viewer.md`](docs/web-viewer.md).

### Keep a list of your PCs

Every PC you connect to appears under **Recent & favorites** with its name and when you last used it. Star the ones you use often, rename them from the **⋯** menu (**Rename...**), and connect with one click.

**Wake a sleeping PC:** after connecting once, **⋯ → Wake up (Wake-on-LAN)** sends a Wake-on-LAN signal. This works when you're on the same network as the sleeping PC and Wake-on-LAN is turned on in its BIOS and network adapter (wired works best).

### Chat and draw on the partner's screen

- **Chat:** click **Chat** in the viewer, or on the session bar on the shared PC. A new message opens the chat on the other side.
- **Draw:** **More → Draw on the partner's screen** turns your mouse into a red pen; the strokes fade after 30 seconds or with **Clear drawings**. Pick the same menu item again to control the PC.

### Stay in control of your PC while it's shared

- Turn on **Ask my permission before allowing remote control** if you want to approve each new session. It's off by default, because the PIN already proves the helper is the person you gave it to.
- **Pause control** on the session bar stops the partner's mouse and keyboard for a moment; they still see the screen.
- **Allow ▾** turns clipboard and file transfer off or on for the session.
- **Stop Session** on the bar (or **Stop Sharing** in OneLink) ends the session.
- The viewer side can choose **More → View only** to watch without touching anything.

### Work privately on a remote PC (privacy mode)

In a session opened with the unattended password, **More → Privacy mode** blacks out the remote PC's own monitors and ignores its local mouse and keyboard; you still see the real desktop. Ctrl+Alt+Del always works locally, and privacy mode ends with the session. Needs Windows 10 version 2004 or later and OneLink open on that PC.

### Use the command prompt, system info and history

- **Command prompt:** in an unattended-password session, **More → Command prompt on the partner PC** opens a command window that runs as the signed-in user (never as SYSTEM, and not at the sign-in screen). The person at that PC is told it was opened.
- **System info:** **More → System info of the partner PC** shows Windows version, uptime, processor, memory, disks, IP addresses and signed-in user, with **Copy all**.
- **Connection history:** **History** on the host card lists who connected to this PC and where you connected to. Unattended sessions, wrong passwords and remote restarts are also logged by the background helper in `C:\Program Files\OneLink\sessions.log`, which users can read but not change.

### Record a session

In the viewer, **More → Record this session** saves to **Videos\OneLink Recordings** as a `.onelinkrec` file. The person at the other PC sees that they're being recorded. Play recordings with **Recordings** under *Recent & favorites* or by double-clicking the file; the player can pause, seek and play at up to 8x. Game-mode video isn't recorded yet.

### Host your own relay server

The quickest way is inside the app:

1. On a PC that stays on, go to **Settings → Host a Relay on This PC** and press **Start Hosting**. Windows asks once to add a firewall rule.
2. Press **Copy Setup Code for Other PCs** and send the code to the people who will connect.
3. On each other PC: **Settings → Paste Setup Code → Save & Reconnect**. **Check Relay** tests the connection.

If your router doesn't forward the port automatically (UPnP off, or a DMZ rule pointing at another device), add a manual port forward for the relay port to that PC. For Linux, Docker, Render, the standalone `OneLinkRelay.exe` and Cloudflare tunnels, see [`docs/self-hosting.md`](docs/self-hosting.md).

### Use saved Windows Remote Desktop connections

The **Windows RDP** tab keeps Microsoft Remote Desktop profiles (with `/admin`, NLA, RD Gateway and Credential Manager "Remember me") for PCs you can already reach on your network or VPN.

## Security

- **End-to-end encrypted:** the two PCs agree on fresh session keys with a SPAKE2 key exchange authenticated by the PIN or password, then encrypt screen, input, sound, clipboard and files with AES-256 and HMAC-SHA256. The relay only forwards opaque bytes, never sees the PIN and can't brute-force it from recorded traffic.
- **Replay-proof:** every packet carries an authenticated counter.
- **Wrong-PIN lockouts:** after 5 wrong PINs the host locks new attempts for 30 seconds, doubling up to 30 minutes, and the relay adds its own per-ID and per-IP lockouts.
- **The relay never sees your Partner ID:** the room name is a one-way hash of it.
- **Optional consent prompt:** the shared PC can ask before each session (**Ask my permission before allowing remote control**). Click **↻ New PIN** to change the PIN so an old one stops working.
- **TLS required:** the app only talks to remote relays over `wss://`. Self-hosted relays in the app pin their own certificate.
- **Verified updates:** the updater checks GitHub Releases over HTTPS and verifies the download's PE header and SHA-256 before replacing `OneLinkRDP.exe`.

## Relay server

The app uses `wss://relay.limadd.com` by default, with `wss://onelink-rdp-relay.onrender.com` as a fallback. The relay code is in [`relay-server/`](relay-server/); to run your own, follow [`docs/self-hosting.md`](docs/self-hosting.md). Bandwidth notes: [`docs/stream-bandwidth.md`](docs/stream-bandwidth.md).

## For developers

### Building and testing locally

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

### Releasing a new version

Pushing a version tag is all a release needs:

```powershell
git tag v1.2.3
git push origin v1.2.3
```

or let the helper script check your working tree, do a local build, and push `main` plus the tag (it uses `v<AppVersion.Current>` unless you pass `-Tag`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\publish-to-github.ps1 -Tag v1.2.3
```

GitHub Actions (`.github/workflows/release.yml`) then stamps the version from the tag into `src\AppVersion.cs`, builds `OneLinkRDP.exe`, runs the unit, live relay and WPF smoke tests, builds and checks the installer, and publishes the GitHub Release with the installer, the portable zip, the bare exe, the relay binaries and the SHA-256 files the updater checks. Existing users are offered the update on their next launch. To rebuild an existing release, run the workflow manually from the Actions tab with that tag.

## License

See [LICENSE](LICENSE).
