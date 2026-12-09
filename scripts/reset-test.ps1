# Elevated emergency reset for Control-TestMode (clears all test locks, WFP, hosts, IFEO, browser policies)
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$bin = Join-Path $repoRoot "Control-TestMode.exe"
$testData = Join-Path $env:ProgramData "ControlTest"
$defaultData = Join-Path $env:ProgramData "Control"

if (Test-Path $bin) {
    & $bin dev-unlock --data-dir $testData
    if (Test-Path $defaultData) {
        & $bin dev-unlock --data-dir $defaultData
    }
}
Get-Process -Name "Control-TestMode","Control" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
if (Test-Path $bin) {
    & $bin dev-unlock --data-dir $testData
    if (Test-Path $defaultData) {
        & $bin dev-unlock --data-dir $defaultData
    }
}
Write-Host "Control test environment unlocked & cleaned (Task Manager & IFEO keys restored)." -ForegroundColor Green
