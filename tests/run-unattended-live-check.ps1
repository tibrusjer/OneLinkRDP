# Manual Windows check of unattended access (see docs/unattended-access.md).
# Builds, writes a test unattended config and installs the helper (ONE UAC prompt to approve), runs
# tests/UnattendedLiveCheck.cs as the normal user against a local relay, then turns it all off again
# (if the helper was installed before, it stays installed with unattended access off).
# Output: .\dist\unattended-check\
$ErrorActionPreference = "Stop"
$src = Split-Path -Parent $PSScriptRoot
$out = Join-Path $src "dist\unattended-check"
New-Item -ItemType Directory -Path $out -Force | Out-Null
Set-Location $src

Write-Host "== build"
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
if ($LASTEXITCODE -ne 0) { throw "build failed" }

Write-Host "== compile UnattendedLiveCheck"
$net = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
& "$net\csc.exe" /nologo /target:exe /platform:x64 "/r:$net\System.Numerics.dll" "/r:$net\System.Drawing.dll" "/r:$net\System.Runtime.Serialization.dll" "/r:$net\System.Web.Extensions.dll" "/r:$net\System.Xml.dll" "/r:$net\System.Core.dll" "/out:$src\dist\UnattendedLiveCheck.exe" `
  src\AppVersion.cs src\Models.cs src\RelayHelper.cs src\Spake2.cs src\RemoteProtocol.cs src\ScreenCapture.cs src\VideoCodec.cs src\AudioStream.cs src\DirectConnection.cs src\Gamepad.cs src\ScreenHostEngine.cs src\HostAgent.cs src\UnattendedAccess.cs src\SafeModeRestart.cs src\VirtualDisplay.cs src\ConnectionLog.cs src\Totp.cs src\WakeOnLan.cs src\SystemInfo.cs src\Annotation.cs src\RemoteShell.cs src\RemoteTransfer.cs tests\UnattendedLiveCheck.cs
if ($LASTEXITCODE -ne 0) { throw "UnattendedLiveCheck compile failed" }

$relayUrl = "ws://127.0.0.1:18947"
$secret = "unattended-check-secret"
$env:PORT = "18947"; $env:HOST = "127.0.0.1"; $env:RELAY_SECRET = $secret; $env:CLIENT_JOINS_PER_MIN = "0"
$relay = Start-Process node -ArgumentList "`"$src\relay-server\server.js`"" -NoNewWindow -PassThru
Start-Sleep -Milliseconds 800

$wasInstalled = [bool](Get-Service OneLinkRemote -ErrorAction SilentlyContinue)
$partnerId = "{0}" -f (Get-Random -Minimum 100000000 -Maximum 999999999)
$password = "Check#" + [guid]::NewGuid().ToString("N").Substring(0, 10)

$flag = Join-Path $out "check-done.flag"
$elevLog = Join-Path $out "elevated.log"
Remove-Item $flag, $elevLog -ErrorAction SilentlyContinue
$exe = Join-Path $src "dist\OneLinkRDP.exe"
$checkExe = Join-Path $src "dist\UnattendedLiveCheck.exe"
$cleanup = if ($wasInstalled) { "--unattended-off" } else { "--uninstall-service" }
$elevScript = @"
& '$checkExe' --write-config $partnerId '$relayUrl' '$secret' '$password' 2>&1 | Out-File -FilePath '$elevLog' -Append -Encoding ascii
`$p = Start-Process -FilePath '$exe' -ArgumentList '--install-service' -Wait -PassThru
"install exit: `$(`$p.ExitCode)" | Out-File -FilePath '$elevLog' -Append -Encoding ascii
(icacls 'C:\Program Files\OneLink\unattended.json') | Out-File -FilePath '$elevLog' -Append -Encoding ascii
(Get-CimInstance Win32_Process -Filter "Name='OneLinkRDP.exe'" | ForEach-Object { "`$(`$_.ProcessId) session=`$(`$_.SessionId) cmd=`$(`$_.CommandLine)" }) | Out-File -FilePath '$elevLog' -Append -Encoding ascii
`$deadline = (Get-Date).AddMinutes(10)
while (-not (Test-Path '$flag') -and (Get-Date) -lt `$deadline) { Start-Sleep -Seconds 1 }
`$u = Start-Process -FilePath '$exe' -ArgumentList '$cleanup' -Wait -PassThru
"cleanup ($cleanup) exit: `$(`$u.ExitCode)" | Out-File -FilePath '$elevLog' -Append -Encoding ascii
"config left: `$(Test-Path 'C:\Program Files\OneLink\unattended.json')" | Out-File -FilePath '$elevLog' -Append -Encoding ascii
(sc.exe query OneLinkRemote 2>&1 | Out-String) | Out-File -FilePath '$elevLog' -Append -Encoding ascii
"@
$elevFile = Join-Path $out "elevated.ps1"
Set-Content -LiteralPath $elevFile -Value $elevScript -Encoding UTF8

Write-Host "== turning on unattended access with a test password (UAC prompt: please approve)"
$elev = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$elevFile`"" -Verb RunAs -PassThru

$ok = $false
for ($i = 0; $i -lt 120; $i++) {
  if ((Test-Path $elevLog) -and ((Get-Content $elevLog -Raw) -match "install exit")) { $ok = $true; break }
  Start-Sleep -Seconds 1
}
if (-not $ok) { Write-Host "Setup did not finish (UAC not approved?)" }
Start-Sleep -Seconds 8   # agent starts and the unattended host registers on the relay
Get-Content $elevLog -ErrorAction SilentlyContinue

Write-Host "== live unattended check"
& $checkExe $relayUrl $secret $out $partnerId $password *> (Join-Path $out "unattended-check.log")
$checkExit = $LASTEXITCODE
Get-Content (Join-Path $out "unattended-check.log")
Write-Host "unattended check exit: $checkExit"

New-Item -ItemType File -Path $flag -Force | Out-Null
$elev.WaitForExit(120000) | Out-Null
Write-Host "== after cleanup"
Get-Content $elevLog
if ($relay -and -not $relay.HasExited) { Stop-Process -Id $relay.Id -Force }
