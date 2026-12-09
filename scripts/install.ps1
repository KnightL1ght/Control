# Elevated 1-click installer for Control
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$candidates = @(
    (Join-Path $repoRoot "Control.exe"),
    (Join-Path $scriptDir "Control.exe"),
    (Join-Path $repoRoot "target\release\control.exe"),
    (Join-Path $repoRoot "target\debug\control.exe")
)

$bin = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $bin) {
    Write-Error "Control.exe / control.exe not found. Build first with: cargo build --workspace --release"
    exit 1
}

Write-Host "Installing Control from $bin ..."
& $bin install
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
Write-Host "Done. Dashboard: http://127.0.0.1:47821"
