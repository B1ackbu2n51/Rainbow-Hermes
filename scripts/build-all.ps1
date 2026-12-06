<#
.SYNOPSIS
    Orchestriert den kompletten Rainbow-Hermes-Release-Ablauf über alle bestehenden Skripte:
    bump-version.ps1 -> Stale-EXE-Schutz -> build.ps1 -> (optional) build-linux.ps1 ->
    verify-release-v0.4.0.ps1 -> Publish & Ed25519-Signierung nach C:\AI\Hermes_releases\v<VER>\{windows,linux}.

.EXAMPLE
    .\scripts\build-all.ps1 -Version Skip -DryRun
    .\scripts\build-all.ps1 -Version patch
    .\scripts\build-all.ps1 -Version 0.4.5 -Variant Standard -SkipLinux -NoSign -NoClean
#>
param(
    [string]$Version = "Skip",
    [ValidateSet("Standard", "TL", "Both")]
    [string]$Variant = "Both",
    [switch]$SkipLinux,
    [switch]$SkipVerify,
    [switch]$NoSign,
    [switch]$CleanAfter,
    [switch]$NoClean,
    [switch]$DryRun,
    [string]$ReleaseRoot = "C:\AI\Hermes_releases",
    [string]$SigningKeyPath = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot
$env:CARGO_INCREMENTAL = "0"
$target = "x86_64-pc-windows-gnu"

function Read-WorkspaceVersion {
    $raw = Get-Content -Path (Join-Path $repoRoot "Cargo.toml") -Raw -Encoding UTF8
    $m = [regex]::Match($raw, '(?ms)^\[workspace\.package\][^\[]*?^\s*version\s*=\s*"(?<ver>\d+\.\d+\.\d+)"')
    if (-not $m.Success) {
        throw "Konnte [workspace.package] version nicht aus Cargo.toml lesen."
    }
    return $m.Groups['ver'].Value
}

function Write-Sha256Manifest {
    param(
        [Parameter(Mandatory = $true)][string]$Dir,
        [string]$KeyPath,
        [bool]$SignEnabled
    )
    $manifest = Join-Path $Dir "SHA256SUMS.txt"
    $files = Get-ChildItem -Path $Dir -File | Where-Object {
        $_.Name -ne "SHA256SUMS.txt" -and $_.Name -ne "SHA256SUMS.txt.sig"
    } | Sort-Object Name
    if ($files.Count -eq 0) {
        Write-Host "  [SKIP] Keine Release-Dateien in $Dir" -ForegroundColor DarkGray
        return
    }
    $lines = foreach ($f in $files) {
        ((Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()) + "  " + $f.Name
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($manifest, ($lines -join "`n") + "`n", $utf8NoBom)
    Write-Host "  [OK] SHA256SUMS.txt erstellt: $manifest ($($files.Count) Datei(en))" -ForegroundColor Cyan

    if ($SignEnabled) {
        $devToolsExe = Join-Path $repoRoot "bin\hermes-dev-tools.exe"
        if (Test-Path $devToolsExe) {
            & $devToolsExe sign-file --key $KeyPath --file $manifest
        } else {
            & cargo run --quiet --release -p hermes-dev-tools --target $target -- sign-file --key $KeyPath --file $manifest
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Ed25519-Signierung fehlgeschlagen fuer $manifest (Exit $LASTEXITCODE)."
        }
        Write-Host "  [OK] Signatur erstellt: $manifest.sig" -ForegroundColor Green
    }
}

# 0. Signing-Key Preflight (Fail-Closed bevor Stunden an Build-Zeit investiert werden)
$resolvedKey = $SigningKeyPath.Trim()
if ([string]::IsNullOrWhiteSpace($resolvedKey) -and $env:HERMES_SIGNING_KEY) {
    $resolvedKey = $env:HERMES_SIGNING_KEY.Trim()
}
if ([string]::IsNullOrWhiteSpace($resolvedKey)) {
    $resolvedKey = Join-Path $ReleaseRoot ".signing\ed25519-release.key"
}
$signEnabled = (-not $NoSign)
if ($signEnabled -and (-not $DryRun) -and (-not (Test-Path $resolvedKey))) {
    throw "Ed25519-Signing-Key fehlt (Fail-Closed): $resolvedKey. Nutze -SigningKeyPath <pfad>, setze HERMES_SIGNING_KEY oder uebergib explizit -NoSign."
}

$doCleanAfter = if ($NoClean) { $false } elseif ($CleanAfter) { $true } else { $true }
$initialVer = Read-WorkspaceVersion
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Rainbow Hermes Release-Orchestrator (build-all.ps1)     " -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Aktuelle Version : v$initialVer"
Write-Host "  Bump-Ziel        : $Version"
Write-Host "  Variante         : $Variant"
Write-Host "  Linux-Build      : $(if ($SkipLinux) { 'uebersprungen' } else { 'aktiv (Docker Desktop Auto-Start)' })"
Write-Host "  Verify-Gate      : $(if ($SkipVerify) { 'Schnell-Gate (Clippy + UI)' } else { 'Vollstaendig (verify-release-v0.4.0.ps1)' })"
Write-Host "  Signierung       : $(if ($signEnabled) { $resolvedKey } else { 'DEAKTIVIERT (-NoSign)' })"
Write-Host "  Cargo Clean      : $(if ($doCleanAfter) { 'aktiv (Standard, aus mit -NoClean)' } else { 'uebersprungen (-NoClean)' })"
Write-Host "  Release-Ziel     : $ReleaseRoot"
if ($DryRun) {
    Write-Host "`n[DryRun] Planung abgeschlossen — keine Skripte ausgefuehrt." -ForegroundColor Yellow
    if ($Version -ne "Skip") {
        & (Join-Path $PSScriptRoot "bump-version.ps1") $Version -DryRun
    }
    exit 0
}

if ($signEnabled) {
    $env:HERMES_SIGNING_KEY = $resolvedKey
} else {
    Remove-Item Env:HERMES_SIGNING_KEY -ErrorAction SilentlyContinue
}

# 1. Optionaler Versions-Bump
if ($Version -ne "Skip") {
    Write-Host "`n[1/6] Versions-Bump ($Version)..." -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot "bump-version.ps1") $Version
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "`n[1/6] Versions-Bump uebersprungen (bleibt v$initialVer)." -ForegroundColor DarkGray
}
$appVersion = Read-WorkspaceVersion
Write-Host "  -> Zielversion: v$appVersion" -ForegroundColor Green

# 2. Stale-EXE-Schutz (behebt build.ps1:70-Falle bei unveraenderten Release-EXEs nach Version-Bump)
Write-Host "`n[2/6] Stale-EXE-Schutz fuer Payload-Snapshot..." -ForegroundColor Cyan
$releaseTargetDir = Join-Path $repoRoot "target\$target\release"
foreach ($exe in @("hermes-desktop.exe", "hermes-cli.exe", "hermes-installer.exe")) {
    $stale = Join-Path $releaseTargetDir $exe
    if (Test-Path $stale) {
        Remove-Item $stale -Force -ErrorAction SilentlyContinue
        Write-Host "  [CLEAN] Entfernt: $stale" -ForegroundColor DarkGray
    }
}

# 3. Windows-Build & lokaler Deploy
Write-Host "`n[3/6] Windows Release-Build (.\build.ps1 -Release -Variant $Variant)..." -ForegroundColor Cyan
& (Join-Path $repoRoot "build.ps1") -Release -Variant $Variant
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

function Test-DockerReady {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & docker info 2>&1 | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

# 4. Linux-Build (Docker, inkl. automatischem Docker-Desktop-Start falls beendet)
$linuxBuilt = $false
if ($SkipLinux) {
    Write-Host "`n[4/6] Linux-Build uebersprungen (-SkipLinux)." -ForegroundColor DarkGray
} else {
    Write-Host "`n[4/6] Pruefe Docker fuer Linux-Build..." -ForegroundColor Cyan
    $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
    $dockerOk = $false
    if ($dockerCmd) {
        $dockerOk = Test-DockerReady
        if (-not $dockerOk) {
            Write-Host "  [DOCKER] Daemon inaktiv — starte Docker Desktop (docker desktop start)..." -ForegroundColor Yellow
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                & docker desktop start 2>&1 | Out-Null
            } catch { } finally {
                $ErrorActionPreference = $prevEap
            }
            $dockerOk = Test-DockerReady
            if (-not $dockerOk) {
                $dockerDesktopExe = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
                if (Test-Path $dockerDesktopExe) {
                    Start-Process -FilePath $dockerDesktopExe | Out-Null
                }
                $deadline = (Get-Date).AddSeconds(120)
                while ((Get-Date) -lt $deadline) {
                    Start-Sleep -Seconds 3
                    if (Test-DockerReady) {
                        $dockerOk = $true
                        break
                    }
                }
            }
            if ($dockerOk) {
                Write-Host "  [DOCKER] Daemon bereit." -ForegroundColor Green
            }
        }
    }
    if (-not $dockerOk) {
        throw "Docker Daemon nicht aktiv (auch nach Auto-Start-Versuch). Starte Docker Desktop oder uebergib explizit -SkipLinux."
    } else {
        & (Join-Path $repoRoot "build-linux.ps1") -Variant $Variant
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $linuxBuilt = $true
    }
}

# 5. Verifikations-Gate
if ($SkipVerify) {
    Write-Host "`n[5/6] Schnell-Verify (-SkipVerify): Clippy + Desktop UI CSP/Controller-Tests..." -ForegroundColor Cyan
    cargo clippy --workspace --all-targets --target $target -- -D warnings
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    node (Join-Path $repoRoot "crates\hermes-desktop\tests\ui_controllers_test.mjs")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "`n[5/6] Vollstaendiges Verify-Gate (verify-release-v0.4.0.ps1)..." -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot "verify-release-v0.4.0.ps1")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 6. Publish & Signierung nach $ReleaseRoot\v<VER>\{windows,linux}
Write-Host "`n[6/6] Publish & Signierung nach $ReleaseRoot\v$appVersion..." -ForegroundColor Cyan
$verRoot = Join-Path $ReleaseRoot ("v" + $appVersion)
$winReleaseDir = Join-Path $verRoot "windows"
$linReleaseDir = Join-Path $verRoot "linux"
New-Item -ItemType Directory -Path $winReleaseDir -Force | Out-Null

$winCandidates = Get-ChildItem -Path (Join-Path $repoRoot "bin") -Filter "hermes-installer-v$appVersion*.exe" -File -ErrorAction SilentlyContinue
if (-not $winCandidates -or $winCandidates.Count -eq 0) {
    throw "Keine Windows-Installer fuer v$appVersion in .\bin\ gefunden."
}
foreach ($f in $winCandidates) {
    Copy-Item $f.FullName (Join-Path $winReleaseDir $f.Name) -Force
    Write-Host "  [PUBLISH][Win] $($f.Name)" -ForegroundColor Green
}
Write-Sha256Manifest -Dir $winReleaseDir -KeyPath $resolvedKey -SignEnabled $signEnabled

if ($linuxBuilt) {
    $linSrcDir = Join-Path $repoRoot "bin\linux"
    if (Test-Path $linSrcDir) {
        New-Item -ItemType Directory -Path $linReleaseDir -Force | Out-Null
        $linPatterns = @("hermes-installer-linux-x86_64-v${appVersion}*", "rusty-hermes_${appVersion}*.deb")
        foreach ($pat in $linPatterns) {
            Get-ChildItem -Path $linSrcDir -Filter $pat -File -ErrorAction SilentlyContinue | ForEach-Object {
                Copy-Item $_.FullName (Join-Path $linReleaseDir $_.Name) -Force
                Write-Host "  [PUBLISH][Linux] $($_.Name)" -ForegroundColor Green
            }
        }
        Write-Sha256Manifest -Dir $linReleaseDir -KeyPath $resolvedKey -SignEnabled $signEnabled
    }
}

if ($doCleanAfter) {
    Write-Host "`n[CLEAN] Fuehre cargo clean aus..." -ForegroundColor Cyan
    cargo clean
}

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "  [OK] Release v$appVersion fertig unter: $verRoot" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "Naechste Git-Schritte (manuell — kein Auto-Push):" -ForegroundColor Yellow
Write-Host "  git status"
Write-Host "  git tag -a v$appVersion -m `"Release v$appVersion`""
Write-Host "  git push origin main v$appVersion"
