# UAC prompts and the lock screen in Partner ID mode

Status: **built, opt-in** (helper service + desktop agent). Unattended access after sign-out or a
reboot is **not** part of it yet; see "Not covered yet" below.

## Why a normal program can't do it

OneLink runs as a normal (medium integrity) program on the signed-in user's default desktop
(`winsta0\Default`):

1. **UAC prompts, the lock screen and the Ctrl+Alt+Del screen** are on the *secure desktop*
   (`winsta0\Winlogon`). A user program can't capture it (the viewer sees a frozen picture) or send
   input to it.
2. **Elevated windows** (admin Command Prompt, installers) are visible, but Windows' UIPI rule drops
   `SendInput` from a lower-integrity process.
3. `SendInput` can never produce a real Ctrl+Alt+Del (the Secure Attention Sequence).

## How it works

```
OneLink window (user)  --named pipe-->  desktop agent (SYSTEM, user's session)  --wss-->  relay  -->  viewer
                                               ^
                        OneLink Remote Access Helper service (SYSTEM) starts it, and sends Ctrl+Alt+Del
```

- **Turn on** (host card, under the consent checkbox) runs `OneLinkRDP.exe --install-service`
  elevated. It copies the exe to `C:\Program Files\OneLink\` (admin-only, because a SYSTEM service must
  never run from a user-writable folder), registers the `OneLinkRemote` service (auto start, restart on
  failure), and allows services to generate Ctrl+Alt+Del (`SoftwareSASGeneration`, only if it was off;
  the old value is restored on uninstall). **Turn off** runs `--uninstall-service`.
- **The service** (`--service`, `src/HostService.cs`) never touches the network. It keeps one
  *desktop agent* running in the active console session while someone is signed in
  (`WTSGetActiveConsoleSessionId` → duplicate its SYSTEM token → `SetTokenInformation(TokenSessionId)`
  → `CreateProcessAsUser` on `winsta0\default`), restarts it after sign-in, user switching and crashes,
  and calls `SendSAS` when the agent signals an event that only SYSTEM can open.
- **The desktop agent** (`--desktop-agent`, `src/HostAgent.cs`) waits on a named pipe
  (`OneLinkHostAgent-<session>`). When OneLink starts sharing and finds the agent (same version), it
  hands hosting over: the agent runs the very same `ScreenHostEngine` (relay, SPAKE2 PIN check,
  lockouts, encryption, streaming, input). Its capture and input threads call
  `OpenInputDesktop`/`SetThreadDesktop` before every capture and input event, so they follow the
  desktop that is showing; the capturer is rebuilt after each switch (Desktop Duplication also reports
  `ACCESS_LOST` then). Running as SYSTEM also gets past UIPI.
- The window keeps the UI: consent prompt, session bar, clipboard and file dialogs. Events and
  requests go over the pipe.
- **Ctrl+Alt+Del** button in the viewer toolbar (`ControlCommand 0x12`). Hosts without the helper
  ignore it and show a status line.

If the helper isn't installed, isn't running or is a different version, OneLink hosts in-process as
before and the host card says why.

## Security

- **Opt-in, admin only.** Nothing changes unless an administrator turns it on.
- **Only while sharing.** The agent hosts only while the OneLink window that asked for it stays
  connected to the pipe. Closing OneLink, Stop Sharing or a new PIN ends hosting.
- **Same authentication.** Viewers still need the Partner ID and PIN, pass the SPAKE2 check and the
  lockouts, and the consent prompt still appears (it is answered in the window; with nobody at the PC
  it times out after 2 minutes and denies).
- **Pipe ACL:** SYSTEM and the signed-in user only, network logons denied, and the client process must
  be in the same Windows session.
- **No SYSTEM file access.** File transfer runs while impersonating the signed-in user
  (`WTSQueryUserToken`), so the agent can only read and write what that user can. Received files go to
  the user's `Downloads\OneLink Received` as before.
- **Ctrl+Alt+Del** goes through a randomly named event that only SYSTEM can open.
- **Residual risk:** another program running as the same user could ask the agent to start sharing
  and read the PIN, just as it could read the PIN from the OneLink window today. With the helper on,
  a partner who has the PIN can also answer UAC prompts, so only turn it on for PCs where that is
  wanted. The secure desktop is never turned off (`PromptOnSecureDesktop` is untouched).

## Not covered yet

- **Unattended access** at the sign-in screen, after sign-out or after a reboot. That needs the
  service itself to hold the relay connection and a separate, strong unattended password (not the
  6-digit PIN).
- **Session bar on the lock screen.** The bar is drawn by the window on the normal desktop.
- **Proxies:** the agent runs as SYSTEM and doesn't see the user's proxy settings.
- **Code signing / installer:** the helper is installed from the portable exe; an MSI and a signed
  binary would avoid SmartScreen warnings.

## Testing

`tests/AgentLiveCheck.cs` is a manual Windows check (not CI): with the helper installed it connects to
the agent like the window does, joins as a viewer through a local relay, opens real UAC prompts,
checks the viewer keeps getting pictures and that Escape sent from the viewer cancels them, and sends
Ctrl+Alt+Del and closes the security screen with Escape.
