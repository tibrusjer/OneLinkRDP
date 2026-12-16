# OneLink RDP

A lightweight, zero-dependency native Windows desktop application (`OneLinkRDP.exe`) for **1-Step Share with a Link** and **Connect by Name** over **both LAN and the internet** — backed by hardened Windows Remote Desktop (`/admin`), Network Level Authentication (NLA), strict certificate verification, Windows Credential Manager ("Remember me") auto sign-in, and automatic GitHub Releases update checks.

## Features

- **1-Step Share Link (`srdp://`)**: Open `OneLinkRDP.exe` and click **Copy Share Link**. One link works on both LAN and the internet (auto-tries direct LAN first, falls back seamlessly to your encrypted `wss://` relay when remote).
- **Zero Extra Software on Either PC**: Includes a tiny, zero-dependency Node.js WebSocket relay (`relay-server/`) you can deploy once to Fly.io, Render, Railway, or a VPS.
- **Hardened Security by Default**:
  - Windows RDP `/admin` session + Network Level Authentication (NLA) enforced.
  - Share links **never** contain passwords (`password=` parameters are rejected).
  - Check **Remember me** once in Windows Security (or save in **Advanced Profiles & Vault**) for DPAPI-encrypted auto sign-in on future connects.
  - Least-privilege device redirection (drives, clipboard, printers disabled by default).
- **Automatic GitHub Releases Updater**: Checks `https://api.github.com/repos/tibrusjer/OneLinkRDP/releases/latest` on startup over HTTPS + TLS 1.2, verifies PE header and SHA-256 checksum, replaces `OneLinkRDP.exe`, and restarts cleanly.

## Quick Start

1. Download `OneLinkRDP.exe` from [GitHub Releases](https://github.com/tibrusjer/OneLinkRDP/releases/latest) (or build locally with `.\build.ps1`).
2. **Share a PC (1 Step):** Open `OneLinkRDP.exe` → click **Copy Share Link** (or click **Start Internet + LAN Sharing** after entering your `wss://` relay URL).
3. **Connect (1 Step):** Paste the link and click **Paste Link & Connect** (or double-click any discovered PC).

## Deploying the Self-Hosted Internet Relay (2 Minutes)

See [`relay-server/README.md`](relay-server/README.md) for Fly.io, Render, Railway, and Docker instructions.

## Publishing to GitHub & Releasing New Versions

1. Publish initial repo + release (opens browser OAuth login via GitHub CLI):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\publish-to-github.ps1 -Tag v0.0.3
   ```
2. For any future release (e.g. `v0.0.4`):
   - Bump `Current` and `AssemblyVersion` in `src\AppVersion.cs`
   - Commit and push a Git tag:
     ```powershell
     git tag v0.0.4
     git push origin main --tags
     ```
   - GitHub Actions (`.github/workflows/release.yml`) automatically builds `OneLinkRDP.exe`, runs all 73+ unit & E2E relay tests, computes SHA-256, and publishes the GitHub Release. Existing users are prompted to update automatically on next launch!

## Building & Testing Locally

Requires only built-in Windows .NET Framework 4.x (`csc.exe`) and Node.js (for the live E2E relay test):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-tests.ps1
```
