# Manual Windows check of the admin prompt & lock screen helper (see docs/uac-and-lock-screen.md).
# Builds, runs the normal test suite, installs the helper (ONE UAC prompt to approve), runs
# tests/AgentLiveCheck.cs as the normal user, then uninstalls the helper. Output: .\dist\agent-check\
$ErrorActionPreference = "Stop"
$src = Split-Path -Parent $PSScriptRoot
$out = Join-Path $src "dist\agent-check"
New-Item -ItemType Directory -Path $out -Force | Out-Null
Set-Location $src

Write-Host "== build"
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
if ($LASTEXITCODE -ne 0) { throw "build failed" }

Write-Host "== run-tests"
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-tests.ps1 *> (Join-Path $out "run-tests.log")
$testsExit = $LASTEXITCODE
Get-Content (Join-Path $out "run-tests.log") | Select-String "FAIL|Results|PASS\] OneLinkRDP|Agent pipe|FileAccessScope" | ForEach-Object { $_.Line }
Write-Host "run-tests exit: $testsExit"

Write-Host "== compile AgentLiveCheck"
$net = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
& "$net\csc.exe" /nologo /target:exe /platform:x64 "/r:$net\System.Numerics.dll" "/r:$net\System.Drawing.dll" "/r:$net\System.Runtime.Serialization.dll" "/r:$net\System.Web.Extensions.dll" "/r:$net\System.Xml.dll" "/r:$net\System.Core.dll" "/out:$src\dist\AgentLiveCheck.exe" `
  src\AppVersion.cs src\Models.cs src\RelayHelper.cs src\Spake2.cs src\RemoteProtocol.cs src\ScreenCapture.cs src\VideoCodec.cs src\AudioStream.cs src\DirectConnection.cs src\Gamepad.cs src\ScreenHostEngine.cs src\HostAgent.cs src\UnattendedAccess.cs src\SafeModeRestart.cs src\VirtualDisplay.cs src\ConnectionLog.cs src\Totp.cs src\WakeOnLan.cs src\SystemInfo.cs src\Annotation.cs src\RemoteShell.cs src\RemoteTransfer.cs tests\AgentLiveCheck.cs
if ($LASTEXITCODE -ne 0) { throw "AgentLiveCheck compile failed" }

# Local relay so the test doesn't depend on the internet relay
$env:PORT = "18946"; $env:HOST = "127.0.0.1"; $env:RELAY_SECRET = "agent-check-secret"
$relay = Start-Process node -ArgumentList "`"$src\relay-server\server.js`"" -NoNewWindow -PassThru
Start-Sleep -Milliseconds 800

$flag = Join-Path $out "check-done.flag"
$elevLog = Join-Path $out "elevated.log"
Remove-Item $flag, $elevLog -ErrorAction SilentlyContinue
$exe = Join-Path $src "dist\OneLinkRDP.exe"
$elevScript = @"
`$p = Start-Process -FilePath '$exe' -ArgumentList '--install-service' -Wait -PassThru
"install exit: `$(`$p.ExitCode)" | Out-File -FilePath '$elevLog' -Encoding ascii
(sc.exe query OneLinkRemote) | Out-File -FilePath '$elevLog' -Append -Encoding ascii
(Get-CimInstance Win32_Process -Filter "Name='OneLinkRDP.exe'" | ForEach-Object { `$o = Invoke-CimMethod -InputObject `$_ -MethodName GetOwner; "`$(`$_.ProcessId) session=`$(`$_.SessionId) user=`$(`$o.Domain)\`$(`$o.User) cmd=`$(`$_.CommandLine)" }) | Out-File -FilePath '$elevLog' -Append -Encoding ascii
"policy SoftwareSASGeneration=`$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).SoftwareSASGeneration)" | Out-File -FilePath '$elevLog' -Append -Encoding ascii
`$deadline = (Get-Date).AddMinutes(10)
while (-not (Test-Path '$flag') -and (Get-Date) -lt `$deadline) { Start-Sleep -Seconds 1 }
`$u = Start-Process -FilePath '$exe' -ArgumentList '--uninstall-service' -Wait -PassThru
"uninstall exit: `$(`$u.ExitCode)" | Out-File -FilePath '$elevLog' -Append -Encoding ascii
(sc.exe query OneLinkRemote 2>&1) | Out-File -FilePath '$elevLog' -Append -Encoding ascii
"program files copy left: `$(Test-Path 'C:\Program Files\OneLink\OneLinkRDP.exe')" | Out-File -FilePath '$elevLog' -Append -Encoding ascii
"@
$elevFile = Join-Path $out "elevated.ps1"
Set-Content -LiteralPath $elevFile -Value $elevScript -Encoding UTF8

Write-Host "== installing helper (UAC prompt: please approve)"
$elev = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$elevFile`"" -Verb RunAs -PassThru

# wait for the service + agent
$ok = $false
for ($i = 0; $i -lt 120; $i++) {
  if ((Test-Path $elevLog) -and ((Get-Content $elevLog -Raw) -match "install exit")) { $ok = $true; break }
  Start-Sleep -Seconds 1
}
if (-not $ok) { Write-Host "Helper install did not finish (UAC not approved?)" }
Start-Sleep -Seconds 5
Get-Content $elevLog -ErrorAction SilentlyContinue

Write-Host "== live agent check (opens UAC prompts and dismisses them itself)"
& "$src\dist\AgentLiveCheck.exe" "ws://127.0.0.1:18946" "agent-check-secret" $out *> (Join-Path $out "agent-check.log")
$checkExit = $LASTEXITCODE
Get-Content (Join-Path $out "agent-check.log")
Write-Host "agent check exit: $checkExit"

New-Item -ItemType File -Path $flag -Force | Out-Null
$elev.WaitForExit(120000) | Out-Null
Write-Host "== after uninstall"
Get-Content $elevLog
if ($relay -and -not $relay.HasExited) { Stop-Process -Id $relay.Id -Force }
