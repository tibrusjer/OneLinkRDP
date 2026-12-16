param(
    [string]$Repo = "Varizo/OneLinkRDP",
    [string]$Tag = "v1.0.0"
)

$ErrorActionPreference = "Stop"

# Ensure gh is on PATH even in the same terminal right after winget install
$ghBin = "C:\Program Files\GitHub CLI\gh.exe"
if (-not (Get-Command gh -ErrorAction SilentlyContinue) -and (Test-Path $ghBin)) {
    $env:PATH = "C:\Program Files\GitHub CLI;" + $env:PATH
}

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "GitHub CLI (gh) not found. Install it via: winget install --id GitHub.cli -e"
}

Write-Host "1/4 Checking GitHub CLI authentication..."
gh auth status 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Opening secure browser login for GitHub (OAuth — no password stored)..."
    gh auth login --web --git-protocol https
    if ($LASTEXITCODE -ne 0) { throw "GitHub authentication cancelled or failed." }
}

Write-Host "2/4 Building latest OneLinkRDP.exe..."
powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "build.ps1")

$exePath = Join-Path $PSScriptRoot "dist\OneLinkRDP.exe"
$sha256 = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
"$sha256  OneLinkRDP.exe" | Set-Content -LiteralPath (Join-Path $PSScriptRoot "dist\OneLinkRDP.exe.sha256.txt") -Encoding UTF8

Write-Host "3/4 Creating public GitHub repository $Repo and pushing main..."
gh repo view $Repo 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    gh repo create $Repo --public --source $PSScriptRoot --remote origin --push --description "1-Step Share Link & Secure Admin RDP Launcher (LAN + Internet)"
} else {
    if (-not (git -C $PSScriptRoot remote get-url origin 2>$null)) {
        git -C $PSScriptRoot remote add origin "https://github.com/$Repo.git"
    }
    git -C $PSScriptRoot push -u origin main
}

Write-Host "4/4 Creating GitHub Release $Tag with OneLinkRDP.exe attached..."
$notes = @"
## OneLink RDP $Tag

Standalone native Windows x64 executable (`OneLinkRDP.exe`) with 1-step LAN + Internet share links, hardened Windows RDP (`/admin`), NLA, Windows Credential Manager reuse, and automatic GitHub Release update checks.

SHA256: $sha256
"@

gh release view $Tag --repo $Repo 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    gh release create $Tag `
        $exePath `
        (Join-Path $PSScriptRoot "dist\OneLinkRDP.exe.sha256.txt") `
        --repo $Repo `
        --title "OneLink RDP $Tag" `
        --notes $notes
} else {
    Write-Host "Release $Tag already exists on $Repo."
}

Write-Host ""
Write-Host "Published! https://github.com/$Repo/releases/tag/$Tag"
