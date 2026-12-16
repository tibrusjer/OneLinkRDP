# UAC prompts and the lock screen in Partner ID mode

Status: **not built**. This note records what OneLink would need so the person controlling a PC
can click through UAC prompts and unlock / log in on the remote PC, the way TeamViewer, AnyDesk or
RustDesk do.

## Why it doesn't work today

OneLink runs as a normal (medium integrity) program on the signed-in user's default desktop
(`winsta0\Default`). That blocks three things:

1. **UAC prompts** are shown on the *secure desktop* (`winsta0\Winlogon`). A program on the
   default desktop cannot capture it (the viewer sees a frozen or black screen) and cannot inject
   input into it.
2. **Elevated windows** (an admin Command Prompt, Task Manager running as admin, an installer)
   still show up, but Windows' UIPI rule silently drops `SendInput` from a lower-integrity process,
   so the mouse and keyboard don't work there.
3. **Lock screen, login screen and Ctrl+Alt+Del** also live on the Winlogon desktop. In addition,
   OneLink stops when the user logs off, and `SendInput` can never produce a real Ctrl+Alt+Del
   (the Secure Attention Sequence).

## What it would take

### 1. A Windows service running as LocalSystem

- Install a small `OneLink Remote` service (needs admin once, at install time).
- The service is what holds the relay connection and Partner ID, so the PC stays reachable at the
  login screen, while locked, and after a reboot.
- The current single portable .exe would need an installer (MSI or a self-installing
  `OneLinkRDP.exe --install-service`), and the binary should live in Program Files and be
  code-signed.

### 2. A helper process in the console session that follows the active desktop

- The service starts a helper in the active console session with a SYSTEM token:
  `WTSGetActiveConsoleSessionId` → `OpenProcessToken`/`DuplicateTokenEx` →
  `SetTokenInformation(TokenSessionId)` → `CreateProcessAsUser` with
  `lpDesktop = "winsta0\\winlogon"` (or `Default`).
- Before every capture and every injected input, the helper calls `OpenInputDesktop` and
  `SetThreadDesktop` so it is always attached to whichever desktop is showing: Default, Winlogon
  (UAC, lock screen, login), or the screensaver.
- Running as SYSTEM also gets past UIPI, so elevated windows receive input.
- The service watches session changes (`WTSRegisterSessionNotification` /
  `SERVICE_CONTROL_SESSIONCHANGE`) and restarts the helper in the new session after log off, user
  switching, or an RDP session taking over the console.
- The service and helper talk over a named pipe with an ACL that only allows SYSTEM.

### 3. Ctrl+Alt+Del

- Add a "Ctrl+Alt+Del" button in the viewer toolbar (like the existing "Win Key" button).
- The service calls `SendSAS(FALSE)` from `sas.dll`. This only works from a service, and only if
  the `SoftwareSASGeneration` policy (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`,
  value 1 or 3) allows it, so the installer would set it.

### 4. Screen capture on the Winlogon desktop

- The current GDI `CopyFromScreen` capture works once the thread is on the right desktop.
- If capture moves to DXGI Desktop Duplication later, it must recreate the duplication object on
  `DXGI_ERROR_ACCESS_LOST`, which happens on every desktop switch (every UAC prompt).

### 5. Things that need care

- **Security first.** A SYSTEM service reachable through the relay is a much bigger target than
  today's user-mode app. Before building this, the known auth gaps should be fixed: the session
  key is derived only from the 6-digit PIN (so it can be brute-forced offline from captured
  traffic), there is no replay protection, and the relay doesn't limit PIN attempts.
- **Consent and visibility.** Unattended access at the login screen means nobody is there to click
  "Allow". That needs its own opt-in (a separate, strong unattended password set by an admin, not
  the 6-digit PIN), and the session bar should also be drawn on the lock screen.
- **Clipboard and file transfer** stay tied to the signed-in user's helper (they make no sense on
  the Winlogon desktop), and received files must still be saved as that user, never as SYSTEM.
- **Don't turn off the secure desktop** (`PromptOnSecureDesktop = 0`) as a shortcut. It weakens
  the PC's security and still doesn't fix UIPI.

### Rough size

Service + installer + desktop-following helper + `SendSAS`: roughly 1,500–2,500 lines of C# plus
an installer, and testing on Windows 10 and 11 with and without UAC, fast user switching, and
reboots. The auth hardening above is a prerequisite and should be its own change.
