# Builds and runs tools\StreamBench.cs: measures screen-stream data use (still + busy desktop)
# and checks that the GDI fallback captures every monitor.
# Usage: .\tools\stream-bench.ps1 [-Seconds 10] [-Gdi]
param(
    [int]$Seconds = 10,
    [switch]$Gdi,
    [string]$OutDir = "$PSScriptRoot\..\dist\stream-bench"
)

$ErrorActionPreference = "Stop"
$netDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$csc    = Join-Path $netDir "csc.exe"
$wpfDir = Join-Path $netDir "WPF"
$root   = Split-Path $PSScriptRoot -Parent

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$exe = Join-Path $OutDir "StreamBench.exe"

$sources = @(Get-ChildItem (Join-Path $root "src") -Filter *.cs | ForEach-Object { $_.FullName }) + (Join-Path $PSScriptRoot "StreamBench.cs")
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
    "/r:$netDir\System.Windows.Forms.dll"
)

& $csc /nologo /target:exe /platform:x64 /optimize+ /warn:4 /main:StreamBench "/out:$exe" @refs @sources
if ($LASTEXITCODE -ne 0) { throw "StreamBench build failed" }

$benchArgs = @($OutDir, $Seconds)
if ($Gdi) { $benchArgs += "--gdi" }
& $exe @benchArgs
exit $LASTEXITCODE
