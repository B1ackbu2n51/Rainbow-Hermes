# Hermes Rust - Automatisches Build- und Bereitstellungsskript
# Baut alle Crates und kopiert die fertigen Executables direkt in den Projektordner (.\bin\)
param(
    [switch]$Release = $true,
    [string]$Target = "x86_64-pc-windows-gnu",
    [ValidateSet("Standard", "TL", "Both")]
    [string]$Variant = "Standard"
)

$ErrorActionPreference = "Stop"
$frontPathDirs = @(
    (Join-Path $env:USERPROFILE ".cargo\bin"),
    "C:\msys64\mingw64\bin"
) | Where-Object { $_ -and (Test-Path $_) }
if ($frontPathDirs.Count -gt 0) {
    $env:PATH = ($frontPathDirs -join ";") + ";" + $env:PATH
}
if (Test-Path "C:\msys64\usr\bin") {
    $env:PATH = $env:PATH + ";C:\msys64\usr\bin"
}

$projectRoot = $PSScriptRoot
Set-Location $projectRoot

$tlRoot = $null
if ($Variant -eq "TL" -or $Variant -eq "Both") {
    $tlCandidates = @(
        (Join-Path $projectRoot "local-tl"),
        (Join-Path (Split-Path $projectRoot -Parent) "Hermes_releases\local-tl")
    )
    $tlRoot = $tlCandidates | Where-Object { (Test-Path (Join-Path $_ "skills")) -or (Test-Path (Join-Path $_ "default-state-skills")) } | Select-Object -First 1
    if (-not $tlRoot) {
        Write-Host "Fehler: -Variant $Variant gewaehlt, aber weder local-tl/ noch ..\Hermes_releases\local-tl existiert." -ForegroundColor Red
        exit 1
    }
}
if ($Variant -eq "TL") {
    $env:HERMES_BUILD_VARIANT = "tl"
    $env:HERMES_TL_DIR = $tlRoot
} else {
    $env:HERMES_BUILD_VARIANT = "standard"
    Remove-Item Env:HERMES_TL_DIR -ErrorAction SilentlyContinue
}

$cargoTomlRaw = Get-Content (Join-Path $projectRoot "Cargo.toml") -Raw -Encoding UTF8
$verMatch = [regex]::Match($cargoTomlRaw, '(?ms)^\[workspace\.package\][^\[]*?^\s*version\s*=\s*"(?<ver>\d+\.\d+\.\d+)"')
if (-not $verMatch.Success) {
    Write-Host "Fehler: Konnte [workspace.package] version nicht aus Cargo.toml lesen." -ForegroundColor Red
    exit 1
}
$appVersion = $verMatch.Groups['ver'].Value

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "   Rusty Hermes v$appVersion Kompilierung " -ForegroundColor Yellow
Write-Host "==========================================" -ForegroundColor Cyan

$buildArgs = @("build", "--workspace", "--target", $Target)
if ($Release) {
    $buildArgs += "--release"
}

Write-Host "Führe aus: cargo $($buildArgs -join ' ')..." -ForegroundColor Gray

# WP-9.1: Komponenten-Garantie NUR fuer saubere Trees - hermes-installer hat
# KEINE Dep-Kante zu desktop/cli; ohne Vor-Build koennte der Scheduler den
# Installer vor den EXEs platzieren (include_bytes! wuerde leergehen).
# Forensisch belegt in WP-9.1: tauri_build laesst hermes-desktop pro cargo-Prozess
# neu validieren, daher ist target/ innerhalb eines Laufs keine zuverlässige
# Einbettquelle - das folgende Payload-Snapshot (einmalig vor dem Build) loest das auf.
$syncSubDir = if ($Release) { "release" } else { "debug" }
$targetBinDirEarly = Join-Path $projectRoot ("target\$Target\$syncSubDir")
$exesPresent = (Test-Path (Join-Path $targetBinDirEarly "hermes-desktop.exe")) -and (Test-Path (Join-Path $targetBinDirEarly "hermes-cli.exe"))
if ($exesPresent) {
    Write-Host 'Komponenten aktuell — Pre-Build übersprungen.' -ForegroundColor DarkGray
} else {
    Write-Host 'EXEs fehlen (Clean-Tree?) — baue Komponenten (workspace ohne installer)...' -ForegroundColor Cyan
    $preArgs = @("build", "--workspace", "--exclude", "hermes-installer", "--target", $Target)
    if ($Release) { $preArgs += "--release" }
    & cargo @preArgs
}

# WP-9.1: Payload-Snapshot (Single Source of Truth pro Lauf): target/ → payload/.
# Installer-Embedding UND bin/-Kopien speisen aus demselben Snapshot — dadurch ist
# die eingebettete Payload pro Lauf deterministisch und konsistent, egal ob cargo
# Komponenten im selben Run relinkt. Ersetzt den früheren Race-Guard vollständig.
$payloadDir = Join-Path $projectRoot "crates\hermes-installer\payload"
New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null
foreach ($exe in @("hermes-desktop.exe", "hermes-cli.exe")) {
    $srcExe = Join-Path $targetBinDirEarly $exe
    $dstExe = Join-Path $payloadDir $exe
    if (-not (Test-Path $srcExe)) { Write-Host "  [WARN] Payloadquelle fehlt: $srcExe" -ForegroundColor DarkYellow; continue }
    if ((Test-Path $dstExe) -and ((Get-FileHash $dstExe -Algorithm SHA256).Hash -eq (Get-FileHash $srcExe -Algorithm SHA256).Hash)) {
        Write-Host "  [SKIP] Payload aktuell: $exe" -ForegroundColor DarkGray
    } else {
        Copy-Item $srcExe $dstExe -Force
        Write-Host "  [SYNC] Payload aktualisiert: $exe" -ForegroundColor Cyan
    }
}

& cargo @buildArgs
if ($LASTEXITCODE -ne 0) {
    # F-03: Build-Fehler müssen den Lauf abbrechen — sonst kopiert das Skript veraltete Binaries und meldet [OK].
    Write-Host "Fehler: cargo build fehlgeschlagen (Exit $LASTEXITCODE) - keine Kopie ausgefuehrt." -ForegroundColor Red
    exit $LASTEXITCODE
}

$subDir = if ($Release) { "release" } else { "debug" }
$targetBinDir = Join-Path $projectRoot "target\$Target\$subDir"
$projectBinDir = Join-Path $projectRoot "bin"
$appDataBinDir = "$env:LOCALAPPDATA\Rusty_Hermes\bin"

if (-not (Test-Path $projectBinDir)) {
    New-Item -ItemType Directory -Path $projectBinDir -Force | Out-Null
}
if (-not (Test-Path $appDataBinDir)) {
    New-Item -ItemType Directory -Path $appDataBinDir -Force | Out-Null
}

# WP-9.4: Post-Sync — das Pre-Sync schützt nur das include_bytes!-Race VOR dem Build.
# Wenn cargo im Lauf Crates neu kompiliert (z.B. geändertes build.rs -> neue Stempel-Env),
# ist target/ nach dem Build aktueller als payload/: hash-gesteuert noch einmal ausgleichen,
# damit Installer-Payload, bin/ UND AppData-Kopien dieselbe Quelle abbilden.
$postSynced = $false
foreach ($exe in @("hermes-desktop.exe", "hermes-cli.exe")) {
    $srcExe = Join-Path $targetBinDirEarly $exe
    $dstExe = Join-Path $payloadDir $exe
    if (-not (Test-Path $srcExe)) { continue }
    if ((Get-FileHash $dstExe -Algorithm SHA256).Hash -ne (Get-FileHash $srcExe -Algorithm SHA256).Hash) {
        Copy-Item $srcExe $dstExe -Force
        $postSynced = $true
        Write-Host "  [POST-SYNC] Payload nachgezogen: $exe" -ForegroundColor Yellow
    } else {
        Write-Host "  [OK] Payload aktuell (post): $exe" -ForegroundColor DarkGray
    }
}
if ($postSynced) {
    Write-Host "  [SYNC] Installer-Payload geaendert — baue hermes-installer neu..." -ForegroundColor Cyan
    $instArgs = @("build", "-p", "hermes-installer", "--target", $Target)
    if ($Release) { $instArgs += "--release" }
    & cargo @instArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Fehler: hermes-installer Rebuild fehlgeschlagen (Exit $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

Write-Host "`nKopiere Binaries in Projektordner ($projectBinDir)..." -ForegroundColor Cyan

# Alte versionierte Installer-Kopien passend zur gewählten Variante aus bin/ entfernen,
# sodass -Variant TL niemals eine vorhandene hermes-installer-v$appVersion.exe überschreibt oder löscht.
if ($Variant -eq "TL") {
    Get-ChildItem -Path $projectBinDir -Filter "hermes-installer-v*-TL.exe" -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
} elseif ($Variant -eq "Standard") {
    Get-ChildItem -Path $projectBinDir -Filter "hermes-installer-v*.exe" -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike "*-TL.exe" } | Remove-Item -Force -ErrorAction SilentlyContinue
} else {
    Get-ChildItem -Path $projectBinDir -Filter "hermes-installer-v*.exe" -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
}

$installerVersionedName = if ($Variant -eq "TL") { "hermes-installer-v$appVersion-TL.exe" } else { "hermes-installer-v$appVersion.exe" }

$binaries = @(
    # WP-9.1: desktop/cli kommen aus dem Payload-Snapshot (dieselbe Quelle wie das Installer-Embedding)
    @{ Src = "hermes-desktop.exe";   Dests = @("rusty-hermes-desktop.exe", "hermes-desktop.exe"); SrcDir = $payloadDir },
    # CLI wird bewusst als rusty_hermes.exe (+ hermes-cli.exe) ausgerollt — kein hermes.exe, damit Upstream Python/Electron Hermes kollisionsfrei bleibt.
    @{ Src = "hermes-cli.exe";       Dests = @("rusty_hermes.exe", "hermes-cli.exe"); SrcDir = $payloadDir },
    @{ Src = "hermes-installer.exe"; Dests = @("hermes-installer.exe", "hermes-uninstaller.exe", "hermes-remote-agent.exe"); VersionedProjDest = $installerVersionedName },
    # F-17: dev-tools war bisher nur manuell in bin\ — jetzt Teil des Build-Laufs.
    @{ Src = "hermes-dev-tools.exe"; Dests = @("hermes-dev-tools.exe") },
    # WP-9.2-Fix: WebView2Loader.dll (Repo-Kopie in dlls/) — ohne sie startet das Desktop-Fenster nicht.
    @{ Src = "WebView2Loader.dll"; Dests = @("WebView2Loader.dll"); SrcDir = (Join-Path $projectRoot 'dlls\x86_64-pc-windows-msvc') }
)

# Altlast hermes.exe sowie entsperrte *.old Hot-Swap-Reste in Projekt-/AppData-Deployordner entfernen
foreach ($legacyDir in @($projectBinDir, $appDataBinDir)) {
    $legacyCli = Join-Path $legacyDir "hermes.exe"
    if (Test-Path $legacyCli) {
        Remove-Item $legacyCli -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $legacyDir) {
        Get-ChildItem -Path $legacyDir -Filter "*.old" -File -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
        }
    }
}

function Copy-WithHotSwap {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination,
        [Parameter(Mandatory = $true)][string]$Tag,
        [ConsoleColor]$OkColor = [ConsoleColor]::Green
    )
    try {
        Copy-Item $Source $Destination -Force -ErrorAction Stop
        Write-Host "  [OK] [$Tag] $Destination" -ForegroundColor $OkColor
        return
    } catch {
        if (-not (Test-Path $Destination)) {
            Write-Host "  [BUSY] [$Tag] $Destination ($($_.Exception.Message))" -ForegroundColor Yellow
            return
        }
        $oldPath = "$Destination.old"
        if (Test-Path $oldPath) {
            Remove-Item $oldPath -Force -ErrorAction SilentlyContinue
            if (Test-Path $oldPath) {
                $oldPath = "$Destination.$(Get-Date -Format 'yyyyMMddHHmmss').old"
            }
        }
        try {
            Move-Item -Path $Destination -Destination $oldPath -Force -ErrorAction Stop
            Copy-Item $Source $Destination -Force -ErrorAction Stop
            Write-Host "  [OK][HotSwap] [$Tag] $Destination (laufende Altdatei -> $(Split-Path -Leaf $oldPath); Neustart aktiviert v$appVersion)" -ForegroundColor Cyan
        } catch {
            if ((Test-Path $oldPath) -and (-not (Test-Path $Destination))) {
                Move-Item -Path $oldPath -Destination $Destination -Force -ErrorAction SilentlyContinue
            }
            Write-Host "  [BUSY] [$Tag] $Destination (Prozess läuft gerade)" -ForegroundColor Yellow
        }
    }
}

foreach ($b in $binaries) {
    $srcBase = if ($b.SrcDir) { $b.SrcDir } else { $targetBinDir }
    $srcPath = Join-Path $srcBase $b.Src
    if (Test-Path $srcPath) {
        foreach ($destName in $b.Dests) {
            $destProj = Join-Path $projectBinDir $destName
            Copy-WithHotSwap -Source $srcPath -Destination $destProj -Tag "Projekt" -OkColor Green

            $destApp = Join-Path $appDataBinDir $destName
            Copy-WithHotSwap -Source $srcPath -Destination $destApp -Tag "AppData" -OkColor Gray
        }
        if ($b.VersionedProjDest) {
            $verProj = Join-Path $projectBinDir $b.VersionedProjDest
            Copy-WithHotSwap -Source $srcPath -Destination $verProj -Tag "Release" -OkColor Green
        }
    } else {
        Write-Host "  [WARN] Nicht gefunden: $srcPath" -ForegroundColor DarkYellow
    }
}

# Windows Apps & Features DisplayVersion synchron halten, falls Rusty Hermes bereits registriert ist
$uninstallReg = Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall" -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -like "*Rusty*" -or $_.PSChildName -like "*Hermes*" }
foreach ($regItem in $uninstallReg) {
    $props = Get-ItemProperty $regItem.PSPath -ErrorAction SilentlyContinue
    if ($props -and $props.InstallLocation -and ($props.InstallLocation.TrimEnd('\') -ieq $appDataBinDir.TrimEnd('\'))) {
        Set-ItemProperty -Path $regItem.PSPath -Name "DisplayVersion" -Value $appVersion -ErrorAction SilentlyContinue
    }
}

Write-Host ""
if ($Variant -eq "Both") {
    Write-Host "Baue zusaetzliche TL-Variante (mit Timeline-Skills aus $tlRoot)..." -ForegroundColor Cyan
    $env:HERMES_BUILD_VARIANT = "tl"
    $env:HERMES_TL_DIR = $tlRoot
    $tlInstArgs = @("build", "-p", "hermes-installer", "--target", $Target)
    if ($Release) { $tlInstArgs += "--release" }
    & cargo @tlInstArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Fehler: TL hermes-installer Build fehlgeschlagen (Exit $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }
    $tlSrc = Join-Path $targetBinDir "hermes-installer.exe"
    $tlDst = Join-Path $projectBinDir "hermes-installer-v$appVersion-TL.exe"
    Copy-Item $tlSrc $tlDst -Force
    Write-Host "  [OK] [Release-TL] $tlDst" -ForegroundColor Green
    Write-Host ""
}
$env:HERMES_BUILD_VARIANT = "standard"
Remove-Item Env:HERMES_TL_DIR -ErrorAction SilentlyContinue
# WP-9.3: SHA-256-Manifest fuer den Update-/Distributions-Flow (+ optionale Ed25519-Signatur via HERMES_SIGNING_KEY).
$manifest = Join-Path $projectBinDir "SHA256SUMS.txt"
Get-ChildItem -Path $projectBinDir -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' -and $_.Name -ne 'SHA256SUMS.txt.sig' } | ForEach-Object {
    (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower() + "  " + $_.Name
} | Set-Content $manifest -Encoding ascii
Write-Host "  [OK] Manifest: $manifest" -ForegroundColor Cyan
if ($env:HERMES_SIGNING_KEY -and $env:HERMES_SIGNING_KEY.Trim().Length -gt 0) {
    $devToolsExe = Join-Path $projectBinDir "hermes-dev-tools.exe"
    if (Test-Path $devToolsExe) {
        & $devToolsExe sign-file --key $env:HERMES_SIGNING_KEY --file $manifest
    } else {
        & cargo run --quiet --release -p hermes-dev-tools --target $Target -- sign-file --key $env:HERMES_SIGNING_KEY --file $manifest
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Fehler: Ed25519-Signierung von SHA256SUMS.txt fehlgeschlagen (Exit $LASTEXITCODE)." -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "  [OK] Signatur: $manifest.sig" -ForegroundColor Green
}

Write-Host "[OK] Alle gebauten Dateien liegen abholbereit im Projektordner: $projectBinDir" -ForegroundColor Yellow
Write-Host ""
