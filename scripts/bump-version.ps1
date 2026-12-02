<#
.SYNOPSIS
    Erhöht oder setzt die Rusty-Hermes-Version (Single Source of Truth: Cargo.toml [workspace.package]).
.EXAMPLE
    .\scripts\bump-version.ps1 patch -DryRun
    .\scripts\bump-version.ps1 minor
    .\scripts\bump-version.ps1 0.3.0
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Target,
    [switch]$DryRun,
    [switch]$NoChangelog
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoTomlPath = Join-Path $repoRoot "Cargo.toml"
$tauriConfPath = Join-Path $repoRoot "crates\hermes-desktop\tauri.conf.json"
$changelogPath = Join-Path $repoRoot "CHANGELOG.md"

if (-not (Test-Path $cargoTomlPath)) { throw "Cargo.toml nicht gefunden: $cargoTomlPath" }
if (-not (Test-Path $tauriConfPath)) { throw "tauri.conf.json nicht gefunden: $tauriConfPath" }

$cargoRaw = Get-Content -Path $cargoTomlPath -Raw -Encoding UTF8
$wsMatch = [regex]::Match($cargoRaw, '(?ms)^\[workspace\.package\][^\[]*?^\s*version\s*=\s*"(?<ver>\d+\.\d+\.\d+)"')
if (-not $wsMatch.Success) {
    throw "Konnte [workspace.package] version = `"X.Y.Z`" nicht in Cargo.toml finden."
}

$currentVer = $wsMatch.Groups['ver'].Value
$parts = $currentVer.Split('.') | ForEach-Object { [int]$_ }
$major = $parts[0]; $minor = $parts[1]; $patch = $parts[2]

switch ($Target.ToLowerInvariant()) {
    "patch" { $nextVer = "$major.$minor.$($patch + 1)" }
    "minor" { $nextVer = "$major.$($minor + 1).0" }
    "major" { $nextVer = "$($major + 1).0.0" }
    default {
        if ($Target -notmatch '^\d+\.\d+\.\d+$') {
            throw "Ungueltiges Versionsziel '$Target'. Erlaubt: patch | minor | major | X.Y.Z"
        }
        $nextVer = $Target
    }
}

Write-Host "Version: $currentVer -> $nextVer" -ForegroundColor Cyan
if ($DryRun) {
    Write-Host "[DryRun] Keine Dateien geaendert." -ForegroundColor Yellow
    exit 0
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# 1. Cargo.toml ([workspace.package] version)
$verGroup = $wsMatch.Groups['ver']
$updatedCargo = $cargoRaw.Substring(0, $verGroup.Index) + $nextVer + $cargoRaw.Substring($verGroup.Index + $verGroup.Length)
[System.IO.File]::WriteAllText($cargoTomlPath, $updatedCargo, $utf8NoBom)
Write-Host "  [OK] Cargo.toml -> $nextVer" -ForegroundColor Green

# 2. crates/hermes-desktop/tauri.conf.json ("version")
$tauriRaw = Get-Content -Path $tauriConfPath -Raw -Encoding UTF8
$updatedTauri = [regex]::Replace($tauriRaw, '("version"\s*:\s*")\d+\.\d+\.\d+(")', "`${1}$nextVer`${2}", 1)
[System.IO.File]::WriteAllText($tauriConfPath, $updatedTauri, $utf8NoBom)
Write-Host "  [OK] tauri.conf.json -> $nextVer" -ForegroundColor Green

# 3. CHANGELOG.md
if (-not $NoChangelog -and (Test-Path $changelogPath)) {
    $clRaw = Get-Content -Path $changelogPath -Raw -Encoding UTF8
    if ($clRaw -notmatch [regex]::Escape("## [$nextVer]")) {
        $today = Get-Date -Format "yyyy-MM-dd"
        $entry = "## [$nextVer] - $today`r`n`r`n### Added`r`n- ...`r`n`r`n### Changed`r`n- ...`r`n`r`n### Fixed`r`n- ...`r`n`r`n"
        $clUpdated = [regex]::Replace($clRaw, '(?m)^(?=## \[)', $entry, 1)
        [System.IO.File]::WriteAllText($changelogPath, $clUpdated, $utf8NoBom)
        Write-Host "  [OK] CHANGELOG.md -> Abschnitt [$nextVer] vorbereitet" -ForegroundColor Green
    }
}

# 4. Cargo.lock synchronisieren (falls cargo verfuegbar)
$cargoExe = Get-Command cargo -ErrorAction SilentlyContinue
if ($cargoExe) {
    Push-Location $repoRoot
    try {
        & cargo metadata --format-version 1 *> $null
        Write-Host "  [OK] Cargo.lock aktualisiert" -ForegroundColor Green
    } finally {
        Pop-Location
    }
}

Write-Host "`nNaechste Schritte:" -ForegroundColor Yellow
Write-Host "  1. CHANGELOG.md ausfuellen"
Write-Host "  2. .\build.ps1 && .\build-linux.ps1"
Write-Host "  3. git tag v$nextVer"
