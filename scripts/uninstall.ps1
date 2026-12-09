# Elevated uninstaller for Control (refuses if any lockout is active)
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

$installedBin = Join-Path $env:ProgramFiles "Control\control.exe"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$candidates = @(
    $installedBin,
    (Join-Path $repoRoot "Control.exe"),
    (Join-Path $repoRoot "target\release\control.exe")
)

$bin = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $bin) {
    Write-Error "control.exe not found."
    exit 1
}

& $bin uninstall
exit $LASTEXITCODE
