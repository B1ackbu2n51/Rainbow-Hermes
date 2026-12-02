# Rainbow Hermes v0.4.0 — External Reproducible Security & Reliability Verification Script
# Usage (PowerShell from repo root):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-release-v0.4.0.ps1
# Optional flags:
#   -IncludeOptionalCoverage   Runs cargo-llvm-cov (branch/line coverage) if installed
#   -IncludeOptionalMutants    Runs cargo-mutants (mutation testing on security modules) if installed

param(
    [switch]$IncludeOptionalCoverage,
    [switch]$IncludeOptionalMutants
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot
$env:CARGO_INCREMENTAL = "0"
$target = "x86_64-pc-windows-gnu"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Rainbow Hermes v0.4.0 — Reproducible Verification Run   " -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan

Write-Host "`n[1/7] Strict Clippy (-D warnings across all workspace targets)..." -ForegroundColor Cyan
cargo clippy --workspace --all-targets --target $target -- -D warnings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n[2/7] Desktop UI CSP, AST-Fuzzing, Injection & DOMPurify Audit..." -ForegroundColor Cyan
node crates/hermes-desktop/tests/ui_controllers_test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n[3/7] Automated Security Regression Report & unsafe Inventory..." -ForegroundColor Cyan
cargo run -p hermes-dev-tools --target $target -- security-report `
    --json reports/verification/security-regression-latest.json `
    --markdown reports/verification/security-regression-latest.md
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n[4/7] Memory (Q1-Q6), Multi-Agent (R1-R7), Fuzz, Differential & Red-Team Suites..." -ForegroundColor Cyan
cargo test -p hermes-agent --target $target `
    --test memory_and_multiagent_reliability_suite `
    --test security_fuzz_differential_redteam_suite `
    --test adversarial_redteam_suite `
    --test alignment_gate `
    --test soak_endurance_suite `
    --no-fail-fast
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n[5/7] Gateway Critical Boundaries & Windows Sandbox Matrix..." -ForegroundColor Cyan
cargo test -p hermes-gateway --target $target --test critical_boundaries_audit --no-fail-fast
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test -p hermes-tools --target $target --test windows_sandbox_and_security_matrix --no-fail-fast
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n[6/7] Test Controller Reproducibility & 120-Turn Multi-Profile Soak..." -ForegroundColor Cyan
cargo run -p hermes-dev-tools --target $target -- test-controller --verify-repro
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo run -p hermes-dev-tools --target $target -- soak --max-turns 120 --profiles 3 --concurrency 3 --restart-every 12
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n[7/7] Full Workspace Unit & Integration Suite..." -ForegroundColor Cyan
cargo test --workspace --target $target --no-fail-fast
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($IncludeOptionalCoverage) {
    if (Get-Command cargo-llvm-cov -ErrorAction SilentlyContinue) {
        Write-Host "`n[OPT] Running cargo llvm-cov (line/region coverage)..." -ForegroundColor Cyan
        cargo llvm-cov --workspace --summary-only --output-path reports/verification/coverage-summary.txt
    } else {
        Write-Host "`n[OPT] cargo-llvm-cov not installed (install via: cargo install cargo-llvm-cov)" -ForegroundColor Yellow
    }
}

if ($IncludeOptionalMutants) {
    if (Get-Command cargo-mutants -ErrorAction SilentlyContinue) {
        Write-Host "`n[OPT] Running cargo mutants on security guards..." -ForegroundColor Cyan
        cargo mutants -p hermes-agent --file crates/hermes-agent/src/prompt_guard.rs --file crates/hermes-agent/src/untrusted_shield.rs
    } else {
        Write-Host "`n[OPT] cargo-mutants not installed (install via: cargo install cargo-mutants)" -ForegroundColor Yellow
    }
}

Write-Host "`n[OK] All v0.4.0 reproducible verification gates PASSED." -ForegroundColor Green
