$ErrorActionPreference = "Stop"

$netDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$csc    = Join-Path $netDir "csc.exe"
$srcDir = Join-Path $PSScriptRoot "src"
$outExe = Join-Path $PSScriptRoot "dist\RunTests.exe"

if (-not (Test-Path (Join-Path $PSScriptRoot "dist"))) {
    New-Item -ItemType Directory -Path (Join-Path $PSScriptRoot "dist") -Force | Out-Null
}

& $csc /nologo /target:exe /platform:x64 /warn:4 `
    "/r:$netDir\System.Numerics.dll" `
    "/r:$netDir\System.Drawing.dll" `
    "/r:$netDir\System.Runtime.Serialization.dll" `
    "/r:$netDir\System.Web.Extensions.dll" `
    "/r:$netDir\System.Xml.dll" `
    "/r:$netDir\System.Core.dll" `
    "/r:$netDir\System.Drawing.dll" `
    "/out:$outExe" `
    (Join-Path $srcDir "AppVersion.cs") `
    (Join-Path $srcDir "Models.cs") `
    (Join-Path $srcDir "SecurityGuard.cs") `
    (Join-Path $srcDir "CredentialVault.cs") `
    (Join-Path $srcDir "AddressBook.cs") `
    (Join-Path $srcDir "RdpConfigBuilder.cs") `
    (Join-Path $srcDir "ProfileStore.cs") `
    (Join-Path $srcDir "PeerDiscovery.cs") `
    (Join-Path $srcDir "HostDiscoveryHelper.cs") `
    (Join-Path $srcDir "UpdateChecker.cs") `
    (Join-Path $srcDir "InstallInfo.cs") `
    (Join-Path $srcDir "RelayHelper.cs") `
    (Join-Path $srcDir "EmbeddedRelay.cs") `
    (Join-Path $srcDir "RelayHosting.cs") `
    (Join-Path $srcDir "Spake2.cs") `
    (Join-Path $srcDir "RemoteProtocol.cs") `
    (Join-Path $srcDir "ScreenCapture.cs") `
    (Join-Path $srcDir "VideoCodec.cs") `
    (Join-Path $srcDir "AudioStream.cs") `
    (Join-Path $srcDir "DirectConnection.cs") `
    (Join-Path $srcDir "Gamepad.cs") `
    (Join-Path $srcDir "ScreenHostEngine.cs") `
    (Join-Path $srcDir "HostAgent.cs") `
    (Join-Path $srcDir "UnattendedAccess.cs") `
    (Join-Path $srcDir "SafeModeRestart.cs") `
    (Join-Path $srcDir "VirtualDisplay.cs") `
    (Join-Path $srcDir "ConnectionLog.cs") `
    (Join-Path $srcDir "Totp.cs") `
    (Join-Path $srcDir "WakeOnLan.cs") `
    (Join-Path $srcDir "SystemInfo.cs") `
    (Join-Path $srcDir "Annotation.cs") `
    (Join-Path $srcDir "RemoteShell.cs") `
    (Join-Path $srcDir "SessionRecording.cs") `
    (Join-Path $srcDir "RemoteTransfer.cs") `
    (Join-Path $PSScriptRoot "tests\RunTests.cs")

if ($LASTEXITCODE -ne 0) {
    throw "Test compilation failed."
}

# Test host for the browser viewer's protocol check (relay-server/test/web-viewer.test.js)
$webHostExe = Join-Path $PSScriptRoot "dist\WebViewerHost.exe"
& $csc /nologo /target:exe /platform:x64 /warn:4 `
    "/r:$netDir\System.Numerics.dll" `
    "/r:$netDir\System.Drawing.dll" `
    "/r:$netDir\System.Runtime.Serialization.dll" `
    "/r:$netDir\System.Web.Extensions.dll" `
    "/r:$netDir\System.Xml.dll" `
    "/r:$netDir\System.Core.dll" `
    "/r:$netDir\System.Drawing.dll" `
    "/out:$webHostExe" `
    (Join-Path $srcDir "AppVersion.cs") `
    (Join-Path $srcDir "Models.cs") `
    (Join-Path $srcDir "SecurityGuard.cs") `
    (Join-Path $srcDir "CredentialVault.cs") `
    (Join-Path $srcDir "AddressBook.cs") `
    (Join-Path $srcDir "RdpConfigBuilder.cs") `
    (Join-Path $srcDir "ProfileStore.cs") `
    (Join-Path $srcDir "PeerDiscovery.cs") `
    (Join-Path $srcDir "HostDiscoveryHelper.cs") `
    (Join-Path $srcDir "UpdateChecker.cs") `
    (Join-Path $srcDir "InstallInfo.cs") `
    (Join-Path $srcDir "RelayHelper.cs") `
    (Join-Path $srcDir "EmbeddedRelay.cs") `
    (Join-Path $srcDir "RelayHosting.cs") `
    (Join-Path $srcDir "Spake2.cs") `
    (Join-Path $srcDir "RemoteProtocol.cs") `
    (Join-Path $srcDir "ScreenCapture.cs") `
    (Join-Path $srcDir "VideoCodec.cs") `
    (Join-Path $srcDir "AudioStream.cs") `
    (Join-Path $srcDir "DirectConnection.cs") `
    (Join-Path $srcDir "Gamepad.cs") `
    (Join-Path $srcDir "ScreenHostEngine.cs") `
    (Join-Path $srcDir "HostAgent.cs") `
    (Join-Path $srcDir "UnattendedAccess.cs") `
    (Join-Path $srcDir "SafeModeRestart.cs") `
    (Join-Path $srcDir "VirtualDisplay.cs") `
    (Join-Path $srcDir "ConnectionLog.cs") `
    (Join-Path $srcDir "Totp.cs") `
    (Join-Path $srcDir "WakeOnLan.cs") `
    (Join-Path $srcDir "SystemInfo.cs") `
    (Join-Path $srcDir "Annotation.cs") `
    (Join-Path $srcDir "RemoteShell.cs") `
    (Join-Path $srcDir "SessionRecording.cs") `
    (Join-Path $srcDir "RemoteTransfer.cs") `
    (Join-Path $PSScriptRoot "tests\WebViewerHost.cs")
if ($LASTEXITCODE -ne 0) {
    throw "Web viewer test host compilation failed."
}

# Spin up local relay-server for live end-to-end WebSocket tunnel integration test in the same session
$relayPort = 18945
$relaySecret = "e2e-test-secret-9988"
$env:PORT = "$relayPort"
$env:HOST = "127.0.0.1"
$env:RELAY_SECRET = $relaySecret
# The live tests open more viewer connections than a real person would; per-IP join limits are covered by the relay's own node tests.
$env:CLIENT_JOINS_PER_MIN = "0"
$relayServerJs = Join-Path $PSScriptRoot "relay-server\server.js"
$relayProc = Start-Process -FilePath "node" -ArgumentList "`"$relayServerJs`"" -NoNewWindow -PassThru
# Wait until the relay accepts connections (a fixed sleep was too short on busy CI runners)
$relayReady = $false
for ($i = 0; $i -lt 75 -and -not $relayReady; $i++) {
    try {
        $probe = New-Object System.Net.Sockets.TcpClient
        $probe.Connect("127.0.0.1", $relayPort)
        $probe.Close()
        $relayReady = $true
    } catch {
        Start-Sleep -Milliseconds 200
    }
}
if (-not $relayReady) { Write-Warning "Local relay did not start listening on port $relayPort within 15 s" }

try {
    & $outExe "ws://127.0.0.1:$relayPort" $relaySecret
    $testExit = $LASTEXITCODE
}
finally {
    if ($relayProc -and -not $relayProc.HasExited) {
        Stop-Process -Id $relayProc.Id -Force -ErrorAction SilentlyContinue
    }
}

if ($testExit -ne 0) {
    throw "Unit/E2E tests failed with exit code $testExit"
}

Write-Host ""
Write-Host "Running relay-server tests and the browser viewer protocol check (node --test) ..."
$env:ONELINK_TEST_HOST = $webHostExe
& node --test (Join-Path $PSScriptRoot "relay-server\test\relay.test.js") (Join-Path $PSScriptRoot "relay-server\test\web-viewer.test.js")
if ($LASTEXITCODE -ne 0) {
    throw "Relay server tests failed with exit code $LASTEXITCODE"
}

Write-Host ""
Write-Host "Running WPF UI smoke test on OneLinkRDP.exe ..."
$appExe = Join-Path $PSScriptRoot "dist\OneLinkRDP.exe"
$proc = Start-Process -FilePath $appExe -ArgumentList "--smoke-test" -Wait -PassThru
if ($proc.ExitCode -ne 0) {
    throw "WPF smoke test failed with exit code $($proc.ExitCode)"
}
Write-Host "  [PASS] OneLinkRDP.exe WPF startup & layout smoke test passed (exit code 0)"

# Remove temporary test binary so dist/ stays clean
Remove-Item $outExe -Force -ErrorAction SilentlyContinue
