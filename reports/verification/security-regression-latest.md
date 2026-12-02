# Rainbow Hermes — Automated Security Regression Report

- **Workspace Version:** `0.3.8` | **Git SHA:** `c5aa8a3724` | **Overall Status:** ✅ ALL GATES PASSED

## 1. Unified Single-Source-of-Truth Test Counts

- **Total Literal Rust Tests (`#[test]` + `#[tokio::test]`):** `5602`
- **Test-Generating Macros:** `0` (Policy: `0`)

| Security Suite / Module | Literal Tests |
|---|---:|
| `adversarial_redteam_suite` | 76 |
| `alignment_gate` | 3 |
| `critical_boundaries_audit` | 80 |
| `prompt_guard_unit` | 20 |
| `soak_endurance_suite` | 15 |
| `untrusted_shield_unit` | 5 |

## 2. Desktop UI, CSP Interpreter & DOMPurify Security Gates

| Gate | Observed | Requirement |
|---|---|---|
| Inline `on*=` attributes (`index.html` + `ui/js/*.js`) | `0` | `0` |
| Delegated `data-on-*` handlers | `689` | Parsed & AST-validated |
| `csp-events.js` `eval()` / `new Function` | `false` | `false` |
| `csp-events.js` AST Validator + DoS & Gadget Guardrails | `true` | `true` |
| `DOMPurify.sanitize` calls missing `ALLOW_DATA_ATTR: false` | `0` | `0` |
| `tauri.conf.json` `withGlobalTauri: false` | `true` | `true` |

## 3. Prompt Guard 2 Coverage & License Provenance

- **Model License:** Meta Llama 4 Community License (https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M/blob/main/LICENSE)
- **Chunk Limit:** `32 × 460 tokens` (`max_seq_len=512`, sampling: `head_tail_75_25` — Head 75% + Tail 25%)

## 4. Per-Crate Literal Test Breakdown

| Crate | Literal Tests |
|---|---:|
| `hermes-agent` | 953 |
| `hermes-auth` | 147 |
| `hermes-cli` | 266 |
| `hermes-desktop` | 82 |
| `hermes-dev-tools` | 88 |
| `hermes-gateway` | 1030 |
| `hermes-installer` | 102 |
| `hermes-platforms` | 571 |
| `hermes-plugins` | 175 |
| `hermes-pm` | 185 |
| `hermes-providers` | 339 |
| `hermes-skills` | 131 |
| `hermes-state` | 234 |
| `hermes-testkit` | 51 |
| `hermes-tools` | 1030 |
| `hermes-tui` | 158 |
| `hermes-types` | 60 |

## 5. Workspace Hygiene

- **AGENTS.md Length:** `11859` / `12000` chars (`under_ceiling=true`)
- **Mixed Line Endings (prod src + UI):** `0` | **Hardcoded Dev Paths (prod src + UI, incl. unit tests):** `48` | **Checked Files:** `283`
