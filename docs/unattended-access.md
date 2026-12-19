# Unattended access

Status: **built, opt-in**. Lets you reach your own PC with its Partner ID and a permanent password, with
nobody at it: at the sign-in screen after a restart, on the lock screen, and with OneLink closed. This is
the feature RustDesk, AnyDesk, TeamViewer, Zoho Assist and Chrome Remote Desktop call unattended access.

## Using it

1. On the PC you want to reach, open OneLink. Under *Allow Remote Control*, next to **Unattended access**,
   click **Set up**.
2. Approve the Windows administrator prompt, then type a password twice (at least 8 characters, with at
   least one letter or symbol). OneLink installs the background helper if it isn't installed yet.
3. From any other PC, enter this PC's Partner ID and the password (instead of the PIN) under *Control
   Remote Computer*. There is no "Allow?" prompt for password sessions.

**Change password** and **Turn off** are next to it. Turning off the *Admin prompts & lock screen* helper also
turns off unattended access. The Session PIN keeps working as before while OneLink is open and sharing.

## How it works

```
OneLink Remote Access Helper (service, SYSTEM)
   └─ desktop agent (SYSTEM, console session, also at the sign-in screen)
        └─ unattended host: ScreenHostEngine for this Partner ID, always connected to the relay
             ▲  the OneLink window adds its Session PIN to the same host over the agent pipe
```

- The service normally starts the desktop agent only while someone is signed in. With unattended access on,
  it also starts it at the sign-in screen (`HostService.cs`, `EnsureAgent`).
- The agent loads `C:\Program Files\OneLink\unattended.json` and runs an always-on `ScreenHostEngine`
  (`UnattendedAccess.cs`, `UnattendedHost`) that reconnects to the relay by itself with backoff.
- The relay allows one host per room, so when the OneLink window starts sharing with the same Partner ID it
  adds its PIN to that host (`AgentConnection.Start` → `SetSessionPin`) instead of opening a second
  connection. Stop Sharing removes the PIN (and ends a session that used it); unattended sessions stay.
- The viewer decides what was typed: digits only (spaces and dashes allowed) is a PIN, anything else is the
  password. Passwords start the handshake with `ViewerSharePassword` (handshake type 5) instead of
  `ViewerShare` (1). A host without that credential answers `CredentialNotAvailable` (error 4).

## Security

- **Admin only.** Turning it on, changing the password and turning it off all run elevated
  (`--unattended-setup`, `--unattended-off`), behind a UAC prompt. The password is typed into a dialog inside
  that elevated process, never passed on a command line or through a file.
- **The password is not stored.** The config holds the SPAKE2 scalar derived from it (PBKDF2-SHA256, 20,000
  rounds, salted with the Partner ID), readable by SYSTEM and Administrators only. Normal users can see that
  the file exists (that's how the window shows "on") but can't read it. The scalar is password-equivalent for
  logging in, so the file ACL is what protects it.
- **Separate from the PIN.** The scalar is domain-separated (`"unattended-password:" + password`), so the
  password never opens a PIN session or the other way round. Passwords must contain a letter or symbol, so
  they can never be read as a PIN.
- **Same protections as PIN sessions:** SPAKE2 (the relay can't brute-force the password from traffic),
  AES-256 + HMAC session keys, replay protection, the relay's per-ID and per-IP lockouts, and a host-side
  wrong-password limiter (5 free attempts, then 30 s doubling to 30 minutes, separate from the PIN's).
- **No SYSTEM file access.** File transfer runs as the signed-in user. At the sign-in screen nobody is signed
  in, so file transfer is refused until someone signs in.

## Authenticator code (optional second factor)

In the setup dialog, tick **Also ask for a code from an authenticator app (recommended)**. The next page shows a key (and a
**Copy as otpauth:// link** button) to add to Google Authenticator, Microsoft Authenticator,
1Password or any other RFC 6238 app, and asks for one code to prove it was added. From then on the viewer
asks for the 6-digit code after the password is accepted.

- The code is checked on the host after SPAKE2 and the password: packets `TotpRequired` (34, host to viewer)
  and `TotpCode` (35, viewer to host, ASCII digits), both encrypted. HMAC-SHA1, 6 digits, 30 s steps, one
  step of clock drift either way (`src/Totp.cs`).
- A code can't be used twice: the host remembers the last accepted step and only accepts later ones.
- A wrong code counts as a failed attempt in the same limiter as a wrong password, and the limiter is only
  reset once the code is right, so the code can't be guessed by repeating the (known) password.
- PIN sessions are never asked for a code.
- The secret is stored base32 in `unattended.json` next to the scalar, under the same SYSTEM/Administrators
  ACL. Changing the password keeps the authenticator that is already set up unless the box is unticked.
  A corrupt secret makes the whole config invalid (fail closed).

## Command prompt

Unattended-password sessions can open a command prompt on the host (*More → Command prompt*). Command 0x26
opens it, packet 40 carries each typed line, packet 39 the output and packet 41 the end or refusal; 0x27
closes it. The unattended host starts `cmd.exe /Q /K chcp 65001` with `CreateProcessAsUser` and the
signed-in user's token (`src/RemoteShell.cs`), so it never runs as SYSTEM; with nobody signed in it is
refused. PIN sessions are refused. Pausing control, ending the session or closing the window kills the
process tree. The host's status line (and the helper's `sessions.log`) records that it was opened.

## Not covered yet

- **Clipboard and the session bar** need the OneLink window: with OneLink closed, an unattended session has
  screen, mouse, keyboard and Ctrl+Alt+Del only. Open OneLink on the PC (after signing in remotely) to get
  clipboard sync and the session bar.
- **Fallback relay.** The unattended host uses the relay that was set when it was turned on. After changing
  the relay under Settings, click **Change password** to move it.
- **Proxies.** The agent runs as SYSTEM and doesn't see the user's proxy settings.

## Restart and reconnect

In a session opened with the password, **Restart PC** in the viewer toolbar restarts the remote PC
(`ControlCommand 0x20`; the SYSTEM agent runs `shutdown /r /t 5`) and the viewer keeps trying to log in again
with the same password every 10 seconds for up to 6 minutes. The button is greyed out for PIN sessions, and
hosts refuse the command from them (`HostNotice` packet 33 tells the viewer why), because a PIN session
couldn't reconnect after a restart.

### Restart in Safe Mode

**More > Restart the partner PC in Safe Mode and reconnect** (`ControlCommand 0x29`, same password-only rule)
restarts the remote PC in *Safe Mode with networking*, which helps remove a driver or program that breaks
normal Windows. The SYSTEM agent (`src/SafeModeRestart.cs`):

1. registers the helper service under `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\OneLinkRemote`
   so it starts in Safe Mode and OneLink stays reachable there,
2. writes `C:\Program Files\OneLink\safeboot-pending.flag`, runs `bcdedit /set {current} safeboot network`
   and restarts in 5 seconds.

When the helper service starts again (now in Safe Mode) and finds the flag, it runs
`bcdedit /deletevalue {current} safeboot`, so only one boot is affected: the next restart (for example
**Restart PC** from the viewer) goes back to normal Windows, even if nobody reconnects. If `bcdedit` refuses
(BitLocker or policy), nothing is restarted and the viewer is told why. Uninstalling the helper removes the
Safe Mode registration and undoes a pending Safe Mode boot. In Safe Mode the screen is captured with the GDI
fallback (no GPU driver), so it may look lower resolution.

## Testing

- `run-tests.ps1` covers the credential rules, the password handshake, config round-trips, and a live host
  with password + PIN through the Node relay (PIN added and removed while the host runs).
- `tests/run-unattended-live-check.ps1` (manual, Windows, one UAC prompt): installs the helper with a test
  password, then checks as a normal user that the config isn't readable, a viewer gets in with OneLink
  closed, Ctrl+Alt+Del and the security screen work, the window's PIN joins the same host, Stop Sharing
  keeps the password working, and a wrong password is refused. It then turns everything off again.
- After a restart: sign in to nothing, connect from another PC with the ID and password, and check that the
  sign-in screen shows and you can sign in.
