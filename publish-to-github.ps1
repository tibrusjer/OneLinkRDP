param(
    [string]$Repo = "tibrusjer/OneLinkRDP",
    [string]$Tag = "v0.0.4"
)

$ErrorActionPreference = "Stop"

function Test-NativeCommand {
    param([scriptblock]$Command)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Command *>$null
        return ($LASTEXITCODE -eq 0)
    }
    finally {
        $ErrorActionPreference = $prev
    }
}

# Ensure gh is on PATH even in the same terminal right after winget install
$ghBin = "C:\Program Files\GitHub CLI\gh.exe"
if (-not (Get-Command gh -ErrorAction SilentlyContinue) -and (Test-Path $ghBin)) {
    $env:PATH = "C:\Program Files\GitHub CLI;" + $env:PATH
}

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "GitHub CLI (gh) not found. Install it via: winget install --id GitHub.cli -e"
}

Write-Host "1/4 Checking GitHub CLI authentication..."
if (-not (Test-NativeCommand { gh auth status })) {
    Write-Host "Opening secure browser login for GitHub (OAuth — no password stored)..."
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    gh auth login --web --git-protocol https
    $loginExit = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($loginExit -ne 0) { throw "GitHub authentication cancelled or failed." }
}

Write-Host "2/4 Building latest OneLinkRDP.exe..."
powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "build.ps1")
if ($LASTEXITCODE -ne 0) { throw "Build failed; aborting publish." }

$exePath = Join-Path $PSScriptRoot "dist\OneLinkRDP.exe"
$sha256 = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
"$sha256  OneLinkRDP.exe" | Set-Content -LiteralPath (Join-Path $PSScriptRoot "dist\OneLinkRDP.exe.sha256.txt") -Encoding UTF8

Write-Host "3/4 Creating public GitHub repository $Repo and pushing main..."
$prev = $ErrorActionPreference
$ErrorActionPreference = "Continue"
if (-not (Test-NativeCommand { gh repo view $Repo })) {
    gh repo create $Repo --public --source $PSScriptRoot --remote origin --push --description "1-Step Share Link & Secure Admin RDP Launcher (LAN + Internet)"
    if ($LASTEXITCODE -ne 0) { $ErrorActionPreference = $prev; throw "Failed to create/push GitHub repository." }
} else {
    if (-not (Test-NativeCommand { git -C $PSScriptRoot remote get-url origin })) {
        git -C $PSScriptRoot remote add origin "https://github.com/$Repo.git"
    }
    git -C $PSScriptRoot push -u origin main
    if ($LASTEXITCODE -ne 0) { $ErrorActionPreference = $prev; throw "Failed to push to GitHub." }
}
$ErrorActionPreference = $prev

Write-Host "4/4 Creating GitHub Release $Tag with OneLinkRDP.exe attached..."
$notes = @"
## OneLink RDP $Tag

Standalone native Windows x64 executable (`OneLinkRDP.exe`) with 1-step LAN + Internet share links, hardened Windows RDP (`/admin`), NLA, Windows Credential Manager reuse, and automatic GitHub Release update checks.

SHA256: $sha256
"@

if (-not (Test-NativeCommand { gh release view $Tag --repo $Repo })) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    gh release create $Tag `
        $exePath `
        (Join-Path $PSScriptRoot "dist\OneLinkRDP.exe.sha256.txt") `
        --repo $Repo `
        --title "OneLink RDP $Tag" `
        --notes $notes
    $relExit = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($relExit -ne 0) { throw "Failed to create GitHub Release $Tag." }
} else {
    Write-Host "Release $Tag already exists on $Repo."
}

Write-Host ""
Write-Host "Published! https://github.com/$Repo/releases/tag/$Tag"
