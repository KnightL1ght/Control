<#
.SYNOPSIS
  Generates a permanent Google Play Upload Keystore (control-upload-key.jks) locally
  and prints the 4 GitHub Repository Secrets needed for CI to build signed .aab bundles.
.NOTES
  KEEP control-upload-key.jks AND ITS PASSWORDS SAFE (backed up offline).
  It is gitignored (*.jks) and must NEVER be committed to GitHub.
#>
param(
    [string]$KeystoreFile = "control-upload-key.jks",
    [string]$Alias = "control-upload"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command keytool -ErrorAction SilentlyContinue)) {
    Write-Error "keytool not found in PATH. Ensure JDK 17+ is installed."
    exit 1
}

if (Test-Path $KeystoreFile) {
    Write-Warning "$KeystoreFile already exists! Reusing existing file to avoid overwriting your Play upload key."
} else {
    $storePass = Read-Host "Enter a strong Keystore Password (save this!)"
    if ($storePass.Length -lt 8) {
        Write-Error "Password must be at least 8 characters."
        exit 1
    }
    keytool -genkeypair -v `
        -keystore $KeystoreFile `
        -keyalg RSA -keysize 2048 -validity 10000 `
        -alias $Alias `
        -storepass $storePass `
        -keypass $storePass `
        -dname "CN=Control, OU=OpenSource, O=Control, L=Earth, ST=NA, C=US"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path $KeystoreFile)))
$b64File = "$KeystoreFile.base64.txt"
Set-Content -Path $b64File -Value $b64 -NoNewline

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "  Upload Keystore Ready: $KeystoreFile" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "Add these 4 Repository Secrets in GitHub:"
Write-Host "  GitHub -> Settings -> Secrets and variables -> Actions -> New repository secret"
Write-Host ""
Write-Host "  1. ANDROID_KEYSTORE_BASE64   -> contents of $b64File (delete that txt after pasting!)"
Write-Host "  2. ANDROID_KEYSTORE_PASSWORD -> the password you just entered"
Write-Host "  3. ANDROID_KEY_ALIAS         -> $Alias"
Write-Host "  4. ANDROID_KEY_PASSWORD      -> same password"
Write-Host ""
Write-Host "Once added, push any commit (or re-run CI) to get a Play-Store-signed app-release.aab!"
