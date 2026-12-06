# Rusty Hermes - Reproduzierbarer Linux-Build via Docker (x86_64-unknown-linux-gnu)
# Erzeugt .\bin\linux\hermes-installer-linux-x86_64 (+ -v<VERSION>), .\bin\linux\rusty-hermes_<VERSION>_amd64.deb
# sowie die Linux-Einzelbinaries (hermes-desktop, hermes-cli, hermes) + SHA256SUMS.txt.

param(
    [ValidateSet("Standard", "TL", "Both")]
    [string]$Variant = "Standard"
)

$ErrorActionPreference = "Stop"

$projectRoot = $PSScriptRoot
Set-Location $projectRoot

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "   Rusty Hermes Linux-Build (Docker)      " -ForegroundColor Yellow
Write-Host "==========================================" -ForegroundColor Cyan

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "Fehler: docker wurde nicht auf dem PATH gefunden. Bitte Docker Desktop installieren/starten." -ForegroundColor Red
    exit 1
}

$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& docker info 2>&1 | Out-Null
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($dockerExit -ne 0) {
    Write-Host "Fehler: Docker Daemon reagiert nicht. Bitte Docker Desktop starten und erneut ausfuehren." -ForegroundColor Red
    exit $dockerExit
}

$imageTag = "rusty-hermes-linux-builder:latest"
$emptyCtx = Join-Path $projectRoot "scripts"
Write-Host "`n[Docker] Baue/Pruefe Builder-Image ($imageTag)..." -ForegroundColor Cyan
docker build -f "$projectRoot\Dockerfile.linux-build" -t $imageTag $emptyCtx
if ($LASTEXITCODE -ne 0) {
    Write-Host "Fehler: docker build fehlgeschlagen (Exit $LASTEXITCODE)." -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "`n[Docker] Starte Linux Release-Build + .deb Paketierung (Variante: $Variant)..." -ForegroundColor Cyan
$tlCandidates = @(
    (Join-Path $projectRoot "local-tl"),
    (Join-Path (Split-Path $projectRoot -Parent) "Hermes_releases\local-tl")
)
$tlHostDir = $tlCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$dockerArgs = @(
    "run", "--rm",
    "-e", "HERMES_LINUX_VARIANT=$($Variant.ToLower())",
    "-v", "${projectRoot}:/work",
    "-v", "hermes-linux-cargo-registry:/usr/local/cargo/registry",
    "-v", "hermes-linux-target:/target-linux"
)
if ($tlHostDir) {
    $dockerArgs += @("-v", "${tlHostDir}:/local-tl:ro", "-e", "HERMES_TL_DIR=/local-tl")
}
$dockerArgs += @($imageTag, "bash", "/work/scripts/build-linux-inner.sh")
& docker @dockerArgs

if ($LASTEXITCODE -ne 0) {
    Write-Host "Fehler: Linux-Build im Container fehlgeschlagen (Exit $LASTEXITCODE)." -ForegroundColor Red
    exit $LASTEXITCODE
}

$linuxOutDir = Join-Path $projectRoot "bin\linux"
$linuxManifest = Join-Path $linuxOutDir "SHA256SUMS.txt"
if ($env:HERMES_SIGNING_KEY -and $env:HERMES_SIGNING_KEY.Trim().Length -gt 0 -and (Test-Path $linuxManifest)) {
    $devToolsExe = Join-Path $projectRoot "bin\hermes-dev-tools.exe"
    if (Test-Path $devToolsExe) {
        & $devToolsExe sign-file --key $env:HERMES_SIGNING_KEY --file $linuxManifest
    } else {
        & cargo run --quiet --release -p hermes-dev-tools --target x86_64-pc-windows-gnu -- sign-file --key $env:HERMES_SIGNING_KEY --file $linuxManifest
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Fehler: Ed25519-Signierung von bin\linux\SHA256SUMS.txt fehlgeschlagen (Exit $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "  [OK] Signatur: $linuxManifest.sig" -ForegroundColor Green
}
Write-Host "`n[OK] Linux-Installer & Pakete abholbereit unter: $linuxOutDir" -ForegroundColor Green
if (Test-Path $linuxOutDir) {
    Get-ChildItem $linuxOutDir | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
}
