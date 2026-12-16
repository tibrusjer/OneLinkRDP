param(
    # Version to stamp into the installer, e.g. 0.0.9. Defaults to AppVersion.Current.
    [string]$Version = "",
    [string]$DistDir = "$PSScriptRoot\dist",
    # Also install silently, run the installed app's smoke test, then uninstall (used by CI).
    [switch]$Test
)

# Builds dist\OneLinkSetup-<version>.exe from dist\OneLinkRDP.exe with Inno Setup.
# Run build.ps1 first. Installs Inno Setup with Chocolatey if it isn't found (CI runners).

$ErrorActionPreference = "Stop"

if (-not $Version) {
    $verFile = Join-Path $PSScriptRoot "src\AppVersion.cs"
    $m = [regex]::Match((Get-Content -LiteralPath $verFile -Raw), 'public const string Current = "([^"]+)";')
    if (-not $m.Success) { throw "Could not read AppVersion.Current from $verFile" }
    $Version = $m.Groups[1].Value
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Version '$Version' is not like 0.0.9"
}

$appExe = Join-Path $DistDir "OneLinkRDP.exe"
if (-not (Test-Path -LiteralPath $appExe)) {
    throw "$appExe not found. Run build.ps1 first."
}

function Find-Iscc {
    $candidates = @()
    foreach ($root in @(${env:ProgramFiles(x86)}, $env:ProgramFiles, (Join-Path $env:LOCALAPPDATA "Programs"))) {
        if (-not $root) { continue }
        foreach ($name in @("Inno Setup 7", "Inno Setup 6")) {
            $candidates += (Join-Path (Join-Path $root $name) "ISCC.exe")
        }
    }
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

$iscc = Find-Iscc
if (-not $iscc) {
    if (-not (Get-Command choco -ErrorAction SilentlyContinue)) {
        throw "Inno Setup (ISCC.exe) not found. Install it from https://jrsoftware.org/isdl.php"
    }
    Write-Host "Inno Setup not found; installing it with Chocolatey ..."
    & choco install innosetup -y --no-progress | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "choco install innosetup failed with exit code $LASTEXITCODE" }
    $iscc = Find-Iscc
    if (-not $iscc) { throw "Inno Setup was installed but ISCC.exe was not found." }
}

$iss = Join-Path $PSScriptRoot "installer\OneLink.iss"
Write-Host "Building installer $Version with $iscc ..."
& $iscc "/DAppVersion=$Version" "/O$DistDir" "/Q" $iss
if ($LASTEXITCODE -ne 0) {
    throw "Installer build failed with exit code $LASTEXITCODE"
}

$setup = Join-Path $DistDir ("OneLinkSetup-{0}.exe" -f $Version)
if (-not (Test-Path -LiteralPath $setup)) { throw "Expected $setup was not produced." }
$info = Get-Item -LiteralPath $setup
Write-Host ("Installer built: {0} ({1:N0} bytes)" -f $info.FullName, $info.Length)

if ($Test) {
    $installDir = Join-Path $env:LOCALAPPDATA "Programs\OneLink"
    $installedExe = Join-Path $installDir "OneLinkRDP.exe"

    Write-Host "Installing silently for the current user ..."
    $p = Start-Process -FilePath $setup -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Silent install failed with exit code $($p.ExitCode)" }
    if (-not (Test-Path -LiteralPath $installedExe)) { throw "Installed app not found at $installedExe" }

    $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{6F1D3C52-8B7E-4C1A-9E35-2B0D7A4F9C61}_is1"
    $reg = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
    if (-not $reg) { throw "Uninstall entry $key was not created" }
    if ($reg.DisplayVersion -ne $Version) { throw "Uninstall entry shows version '$($reg.DisplayVersion)', expected '$Version'" }

    Write-Host "Running smoke test on the installed app ..."
    $p = Start-Process -FilePath $installedExe -ArgumentList "--smoke-test" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Installed app smoke test failed with exit code $($p.ExitCode)" }

    Write-Host "Uninstalling silently ..."
    $uninstaller = Join-Path $installDir "unins000.exe"
    $p = Start-Process -FilePath $uninstaller -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Silent uninstall failed with exit code $($p.ExitCode)" }
    # The uninstaller hands off to a temp copy of itself; give it a moment to finish.
    for ($i = 0; $i -lt 40 -and ((Test-Path -LiteralPath $installedExe) -or (Test-Path -LiteralPath $key)); $i++) { Start-Sleep -Milliseconds 250 }
    if (Test-Path -LiteralPath $installedExe) { throw "Uninstall left $installedExe behind" }
    if (Test-Path -LiteralPath $key) { throw "Uninstall left registry key $key behind" }
    Write-Host "  [PASS] Installer installs, launches and uninstalls cleanly"
}
