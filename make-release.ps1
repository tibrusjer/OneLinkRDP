param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [string]$DownloadUrl,

    [string]$ReleaseUrl = "",
    [string]$Notes = "",
    [string]$DefaultFeedUrl = ""
)

$ErrorActionPreference = "Stop"

if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Version must be semantic 3-part format like 1.1.0"
}
if ($DownloadUrl -notmatch '^https://') {
    throw "DownloadUrl must start with https://"
}
if ($ReleaseUrl -and $ReleaseUrl -notmatch '^https://') {
    throw "ReleaseUrl must start with https://"
}
if ($DefaultFeedUrl -and $DefaultFeedUrl -notmatch '^https://') {
    throw "DefaultFeedUrl must start with https://"
}

$verFile = Join-Path $PSScriptRoot "src\AppVersion.cs"
$content = Get-Content -LiteralPath $verFile -Raw
$content = [regex]::Replace($content, 'AssemblyVersion\("[^"]+"\)', "AssemblyVersion(`"$Version.0`")")
$content = [regex]::Replace($content, 'AssemblyFileVersion\("[^"]+"\)', "AssemblyFileVersion(`"$Version.0`")")
$content = [regex]::Replace($content, 'public const string Current = "[^"]+";', "public const string Current = `"$Version`";")
if ($DefaultFeedUrl) {
    $escapedFeed = $DefaultFeedUrl.Replace('\', '\\').Replace('"', '\"')
    $content = [regex]::Replace($content, 'public const string DefaultUpdateFeedUrl = "[^"]*";', "public const string DefaultUpdateFeedUrl = `"$escapedFeed`";")
}
Set-Content -LiteralPath $verFile -Value $content -Encoding UTF8

& (Join-Path $PSScriptRoot "build.ps1")

$exePath = Join-Path $PSScriptRoot "dist\OneLinkRDP.exe"
$sha256 = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()

$manifestObj = [ordered]@{
    version     = $Version
    downloadUrl = $DownloadUrl
    releaseUrl  = $(if ($ReleaseUrl) { $ReleaseUrl } else { $DownloadUrl })
    sha256      = $sha256
    notes       = $Notes
}

$manifestPath = Join-Path $PSScriptRoot "dist\latest.json"
$manifestObj | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $manifestPath -Encoding UTF8

Write-Host ""
Write-Host "Release v$Version ready!"
Write-Host "  Binary  : $exePath"
Write-Host "  SHA-256 : $sha256"
Write-Host "  Manifest: $manifestPath"
Write-Host "Upload both OneLinkRDP.exe and latest.json to your HTTPS host (or push a Git tag v$Version to trigger GitHub Actions)."
