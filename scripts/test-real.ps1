# Elevated 1-click REAL-ENFORCEMENT tester for Control (includes DEV Unlock safety button)
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell -Verb RunAs -ArgumentList "-NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$bin = Join-Path $repoRoot "Control-TestMode.exe"
if (-not (Test-Path $bin)) {
    Write-Error "Control-TestMode.exe not found at $bin"
    exit 1
}

$testData = Join-Path $env:ProgramData "ControlTest"
Write-Host "Starting Control (REAL Windows enforcement + DEV Unlock safety button)..." -ForegroundColor Cyan
Write-Host "Data dir: $testData"
Write-Host "Emergency reset anytime: .\scripts\reset-test.ps1 or click 'DEV Unlock (Bypass)' in UI." -ForegroundColor Yellow
& $bin launch --data-dir $testData
