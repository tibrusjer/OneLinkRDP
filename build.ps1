param(
    [string]$OutDir = "$PSScriptRoot\dist"
)

$ErrorActionPreference = "Stop"

$netDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$csc    = Join-Path $netDir "csc.exe"
$wpfDir = Join-Path $netDir "WPF"

if (-not (Test-Path $csc)) {
    throw "Could not find .NET Framework compiler at $csc"
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$outExe = Join-Path $OutDir "OneLinkRDP.exe"
$srcDir = Join-Path $PSScriptRoot "src"

$sources = @(
    (Join-Path $srcDir "AppVersion.cs"),
    (Join-Path $srcDir "Models.cs"),
    (Join-Path $srcDir "SecurityGuard.cs"),
    (Join-Path $srcDir "CredentialVault.cs"),
    (Join-Path $srcDir "AddressBook.cs"),
    (Join-Path $srcDir "RdpConfigBuilder.cs"),
    (Join-Path $srcDir "ProfileStore.cs"),
    (Join-Path $srcDir "PeerDiscovery.cs"),
    (Join-Path $srcDir "HostDiscoveryHelper.cs"),
    (Join-Path $srcDir "UpdateChecker.cs"),
    (Join-Path $srcDir "InstallInfo.cs"),
    (Join-Path $srcDir "RelayHelper.cs"),
    (Join-Path $srcDir "EmbeddedRelay.cs"),
    (Join-Path $srcDir "RelayHosting.cs"),
    (Join-Path $srcDir "Spake2.cs"),
    (Join-Path $srcDir "RemoteProtocol.cs"),
    (Join-Path $srcDir "RemoteTransfer.cs"),
    (Join-Path $srcDir "ScreenCapture.cs"),
    (Join-Path $srcDir "VideoCodec.cs"),
    (Join-Path $srcDir "AudioStream.cs"),
    (Join-Path $srcDir "DirectConnection.cs"),
    (Join-Path $srcDir "Gamepad.cs"),
    (Join-Path $srcDir "ScreenHostEngine.cs"),
    (Join-Path $srcDir "HostAgent.cs"),
    (Join-Path $srcDir "UnattendedAccess.cs"),
    (Join-Path $srcDir "SafeModeRestart.cs"),
    (Join-Path $srcDir "ConnectionLog.cs"),
    (Join-Path $srcDir "Totp.cs"),
    (Join-Path $srcDir "WakeOnLan.cs"),
    (Join-Path $srcDir "SystemInfo.cs"),
    (Join-Path $srcDir "Annotation.cs"),
    (Join-Path $srcDir "AnnotationOverlay.cs"),
    (Join-Path $srcDir "RemoteShell.cs"),
    (Join-Path $srcDir "ShellWindow.cs"),
    (Join-Path $srcDir "SessionRecording.cs"),
    (Join-Path $srcDir "RecordingPlayerWindow.cs"),
    (Join-Path $srcDir "UnattendedSetupWindow.cs"),
    (Join-Path $srcDir "HostService.cs"),
    (Join-Path $srcDir "VirtualDisplay.cs"),
    (Join-Path $srcDir "HostSessionBar.cs"),
    (Join-Path $srcDir "RemoteViewerWindow.cs"),
    (Join-Path $srcDir "SafeClipboard.cs"),
    (Join-Path $srcDir "UiTheme.cs"),
    (Join-Path $srcDir "ChatPanel.cs"),
    (Join-Path $srcDir "PrivacyMode.cs"),
    (Join-Path $srcDir "MainWindow.cs"),
    (Join-Path $srcDir "WelcomeScreen.cs"),
    (Join-Path $srcDir "App.cs")
)

$refs = @(
    "/r:$wpfDir\PresentationFramework.dll",
    "/r:$wpfDir\PresentationCore.dll",
    "/r:$wpfDir\WindowsBase.dll",
    "/r:$netDir\System.Xaml.dll",
    "/r:$netDir\System.Drawing.dll",
    "/r:$netDir\System.Numerics.dll",
    "/r:$netDir\System.Runtime.Serialization.dll",
    "/r:$netDir\System.Web.Extensions.dll",
    "/r:$netDir\System.Xml.dll",
    "/r:$netDir\System.Core.dll",
    "/r:$netDir\System.ServiceProcess.dll"
)

$argsList = @(
    "/nologo",
    "/target:winexe",
    "/platform:x64",
    "/optimize+",
    "/warn:4",
    "/out:$outExe"
) + $refs + $sources

Write-Host "Building $outExe ..."
& $csc @argsList
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

$info = Get-Item $outExe
Write-Host ("Build succeeded: {0} ({1:N0} bytes)" -f $info.FullName, $info.Length)
