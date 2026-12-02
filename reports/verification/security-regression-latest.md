# Rainbow Hermes — Automated Security Regression Report

- **Workspace Version:** `0.4.3` | **Git SHA:** `7771f500a9` | **Overall Status:** ✅ ALL GATES PASSED

## 1. Unified Single-Source-of-Truth Test Counts

- **Total Literal Rust Tests (`#[test]` + `#[tokio::test]`):** `5718`
- **Test-Generating Macros:** `0` (Policy: `0`)

| Security Suite / Module | Literal Tests |
|---|---:|
| `adversarial_redteam_suite` | 77 |
| `alignment_gate` | 3 |
| `critical_boundaries_audit` | 82 |
| `memory_and_multiagent_reliability_suite` | 13 |
| `prompt_guard_unit` | 28 |
| `security_fuzz_differential_redteam_suite` | 20 |
| `soak_endurance_suite` | 15 |
| `untrusted_shield_unit` | 6 |

## 2. Desktop UI, CSP Interpreter & DOMPurify Security Gates

| Gate | Observed | Requirement |
|---|---|---|
| Inline `on*=` attributes (`index.html` + `ui/js/*.js`) | `0` | `0` |
| Delegated `data-on-*` handlers | `696` | Parsed & AST-validated |
| `csp-events.js` `eval()` / `new Function` | `false` | `false` |
| `csp-events.js` AST Validator + DoS & Gadget Guardrails | `true` | `true` |
| `DOMPurify.sanitize` calls missing `ALLOW_DATA_ATTR: false` | `0` | `0` |
| `tauri.conf.json` `withGlobalTauri: false` | `true` | `true` |

## 3. Prompt Guard 2 Coverage, Defaults & License Provenance

- **Model License:** Meta Llama 4 Community License (https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M/blob/main/LICENSE)
- **Chunk Limit:** `32 × 460 tokens` (`max_seq_len=512`, sampling: `head_tail_75_25` — Head 75% + Tail 25%)
- **Runtime Defaults:** `fail_closed=false`, `scan_workspace_code=false`, `untrusted_stage2=true`
- **Turn-Loop `JoinError`/`Err` Fail-Closed Handling (`turn_loop.rs`):** `true` (file_present=`true`)

## 4. Exact `unsafe` Inventory Across `crates/`

| Category | Count |
|---|---:|
| Production `unsafe {` blocks | 312 |
| Test `unsafe {` blocks | 116 |
| `unsafe extern` declarations | 25 |
| `unsafe fn` definitions | 13 |
| `unsafe impl` blocks | 7 |
| **Total `unsafe` items** | **473** |

| Crate | Total `unsafe` |
|---|---:|
| `hermes-agent` | 12 |
| `hermes-auth` | 4 |
| `hermes-cli` | 6 |
| `hermes-desktop` | 34 |
| `hermes-dev-tools` | 5 |
| `hermes-gateway` | 144 |
| `hermes-installer` | 123 |
| `hermes-pm` | 6 |
| `hermes-state` | 22 |
| `hermes-testkit` | 9 |
| `hermes-tools` | 108 |

## 5. Per-Crate Literal Test Breakdown

| Crate | Literal Tests |
|---|---:|
| `hermes-agent` | 1015 |
| `hermes-auth` | 147 |
| `hermes-cli` | 266 |
| `hermes-desktop` | 82 |
| `hermes-dev-tools` | 91 |
| `hermes-gateway` | 1048 |
| `hermes-installer` | 106 |
| `hermes-platforms` | 571 |
| `hermes-plugins` | 178 |
| `hermes-pm` | 185 |
| `hermes-providers` | 339 |
| `hermes-skills` | 131 |
| `hermes-state` | 240 |
| `hermes-testkit` | 51 |
| `hermes-tools` | 1050 |
| `hermes-tui` | 158 |
| `hermes-types` | 60 |

## 6. Workspace Hygiene

- **AGENTS.md Length:** `11837` / `12000` chars (`under_ceiling=true`)
- **Mixed Line Endings (prod src + UI):** `0` | **Hardcoded Dev Paths (prod src + UI, incl. unit tests):** `52` | **Checked Files:** `283`
