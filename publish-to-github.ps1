<#
    Releases OneLink RDP by pushing a version tag.

    The GitHub Actions workflow (.github/workflows/release.yml) does the rest when the tag
    arrives: it stamps the version, builds OneLinkRDP.exe, runs the tests and publishes the
    GitHub Release with the SHA-256 the in-app updater checks. This script never creates the
    release itself, so it cannot clash with the workflow.

    Usage:
      .\publish-to-github.ps1                 # tag = v<AppVersion.Current>
      .\publish-to-github.ps1 -Tag v0.0.8     # explicit tag
      .\publish-to-github.ps1 -SkipBuild      # skip the local build sanity check
#>
param(
    [string]$Tag = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

function Invoke-Git {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & git -C $PSScriptRoot @args
        if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed (exit $LASTEXITCODE)." }
    }
    finally {
        $ErrorActionPreference = $prev
    }
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "git not found on PATH."
}

if (-not $Tag) {
    $verFile = Join-Path $PSScriptRoot "src\AppVersion.cs"
    $m = [regex]::Match((Get-Content -LiteralPath $verFile -Raw), 'public const string Current = "([^"]+)";')
    if (-not $m.Success) { throw "Could not read AppVersion.Current from $verFile" }
    $Tag = "v" + $m.Groups[1].Value
}
if ($Tag -notmatch '^v\d+\.\d+\.\d+$') {
    throw "Tag must look like v0.0.8 (got '$Tag')."
}

Write-Host "1/3 Checking working tree..."
$dirty = & git -C $PSScriptRoot status --porcelain
if ($dirty) { throw "You have uncommitted changes. Commit or stash them before releasing." }

$existing = & git -C $PSScriptRoot ls-remote --tags origin "refs/tags/$Tag"
if ($existing) { throw "Tag $Tag already exists on GitHub. Bump the version and try again." }

if (-not $SkipBuild) {
    Write-Host "2/3 Local build sanity check..."
    powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "build.ps1")
    if ($LASTEXITCODE -ne 0) { throw "Build failed; not tagging." }
} else {
    Write-Host "2/3 Skipping local build."
}

Write-Host "3/3 Pushing main and tag $Tag..."
Invoke-Git push origin HEAD
Invoke-Git tag -a $Tag -m "OneLink RDP $Tag"
Invoke-Git push origin $Tag

$repoUrl = (& git -C $PSScriptRoot remote get-url origin) -replace '\.git$', ''
Write-Host ""
Write-Host "Tag $Tag pushed. GitHub Actions is now building and publishing the release:"
Write-Host "  $repoUrl/actions"
Write-Host "  $repoUrl/releases/tag/$Tag (appears when the workflow finishes)"
