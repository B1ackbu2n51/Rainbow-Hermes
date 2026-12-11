# Third-Party Notices & Runtime Documentation

**Rainbow Hermes / Rusty Hermes** is a **fork and Rust rewrite** based on the MIT-licensed *Hermes Agent* by Nous Research, preserving core workflows and skills while adding native Rust components and extensions. This document lists the bundled third-party libraries, native binaries, optional external runtimes, optional security/voice models, and Rust crate licenses used in the workspace.

---

## 1. Upstream Attribution

- **Hermes Agent** — Copyright (c) 2025 Nous Research (MIT License)
- **Rainbow Hermes / Rusty Hermes Extensions & Rust Port** — Copyright (c) 2026 B1ackbu2n51 (MIT License)

---

## 2. Embedded Frontend Vendor Libraries (`crates/hermes-desktop/ui/vendor/`)

| File | Project / Version | Copyright / Author | License |
|---|---|---|---|
| `purify.min.js` | DOMPurify `3.5.1` | Cure53 and contributors | Apache-2.0 OR MPL-2.0 |
| `highlight.min.js`, `github-dark.min.css` | Highlight.js `11.12.0` | Ivan Sagalaev & contributors | BSD-3-Clause |
| `marked.min.js` | marked `18.4.1` | Copyright (c) 2011-2026, Christopher Jeffrey | MIT |
| `xterm.min.js`, `xterm.css`, `xterm-addon-fit.min.js` | xterm.js | Copyright (c) 2014 The xterm.js authors / Christopher Jeffrey | MIT |
| `qrcode.min.js` | QR Code Generator for JavaScript | Kazuhiko Arase | MIT |

### Offline Sandbox Preview Libraries (`crates/hermes-desktop/ui/preview-libs/`)

Served read-only under `/api/artifacts/preview-libs/<boot_nonce>/<file>` exclusively as `<script>` resources for isolated opaque-origin `<iframe sandbox="allow-scripts">` artifact previews (with `connect-src 'none'` and exact-host/path-scoped `script-src`):

| File | Project / Version | Copyright / Author | License & Source |
|---|---|---|---|
| `three.module.min.js`, `three.core.min.js`, `OrbitControls.js` | Three.js `r187` (`0.187.0`) | Mr.doob & Three.js authors | MIT (`OrbitControls.js` and `three.module.min.js` local relative module specifiers adjusted for offline bundle) |
| `mermaid.min.js` | Mermaid `12.4.1` | Knut Sveidqvist & Mermaid contributors | MIT |
| `p5.min.js` | p5.js `2.4.0` | Processing Foundation & p5.js contributors | **LGPL-2.1-only** (unmodified upstream build loaded dynamically as a standalone browser script inside the isolated preview iframe; full license text shipped in [`licenses/LGPL-2.1.txt`](licenses/LGPL-2.1.txt); corresponding upstream source code: <https://github.com/processing/p5.js/releases/tag/v2.4.0>) |

---

## 3. Bundled Native DLLs / System Bridges

| Component | Purpose | License / Terms |
|---|---|---|
| `WebView2Loader.dll` | Microsoft Edge WebView2 SDK loader for `tao`/`wry` desktop shell (`dlls/x86_64-pc-windows-msvc/`) | Microsoft Edge WebView2 SDK Redistribution License |
| `liblzma-5.dll` | XZ Utils / liblzma compression runtime (`bin/`) | 0BSD (Public Domain / BSD Zero Clause) |

---

## 4. External & Optional Runtimes / Tools

Depending on selected installer options or user configuration, Rainbow Hermes interacts with or installs the following external runtimes:

| Runtime / Tool | Usage in Rainbow Hermes | License |
|---|---|---|
| **Rust / Cargo Toolchain** | Native compilation of the 17-crate workspace | MIT / Apache-2.0 |
| **Microsoft Edge WebView2 Runtime** | Desktop GUI rendering engine on Windows | Microsoft WebView2 Runtime License |
| **Python 3.14.11** (`cp314` wheel parity for `onnxruntime`/`faster-whisper`/`piper-tts`, SHA-256 + Authenticode verified) | Optional `.venv` for `execute_code` kernel, Faster-Whisper STT, Graphify MCP & Python plugin bridge | PSF-2.0 |
| **Node.js** (Active LTS fallback `v26.15.0`) | Optional external MCP servers (`npx`) and UI controller test runner (`ui_controllers_test.mjs`) | MIT |
| **SQLite** (bundled via `rusqlite` / `libsqlite3-sys`) | Local WAL + FTS5 session, memory, and configuration storage | Public Domain |
| **Faster-Whisper** & **PyAV** | Optional local speech-to-text transcription (`--with-voice`) | MIT (`faster-whisper`), BSD-3-Clause (`av`) |
| **Piper TTS** & **Thorsten-Voice** (`de_DE-thorsten-medium`) | Optional local offline German text-to-speech (`--with-voice`, SHA-256 verified) | MIT (`piper-tts`), CC0-1.0 (`de_DE-thorsten-medium` / Thorsten-Voice) |
| **Edge TTS** (`edge-tts`) | Optional cloud neural TTS inside the isolated voice Python `.venv` (`--with-voice`) | LGPL-3.0 (external Python package, not linked into Rust binaries) |
| **Graphify** & **MCP Python SDK** | Optional knowledge-graph analysis and MCP stdio server (`--with-graphify`) | MIT |
| **Wireshark / tshark** & **Ghidra** | Optional standalone security/reverse-engineering tools (`--with-wireshark`, `--with-ghidra`) | GPL-2.0 (`Wireshark`), Apache-2.0 (`Ghidra`) — external user-opted installs, never linked into Rainbow Hermes |
| **Docker / Podman & Alpine Linux (`alpine:3.23`)** | Optional container sandbox runtime (`Dockerfile.sandbox` → `hermes-sandbox:dev`/`minimal`, built locally via `rusty_hermes sandbox build-image --activate` or `--build-sandbox-image`) | Apache-2.0 (`Docker`/`Podman`), MIT & respective APK package licenses (`Alpine Linux`) — never bundled into Rust binaries |
| **Local LLM Backends** (optional, user-installed) | LM Studio (Proprietary / Freeware), Ollama (MIT), vLLM (Apache-2.0) | Respective vendor licenses |

---

## 5. Optional Neural Security Models — Llama Prompt Guard 2 (License & Download Sources)

Rainbow Hermes does **not** bundle Prompt Guard 2 model weights inside its MIT-licensed source code or release archives. Model weights (`config.json`, `tokenizer.json`, `model.safetensors`) are downloaded on demand via `rusty_hermes security prompt-guard download`, the Desktop UI (`Einstellungen → Sicherheit → Prompt Guard 2`), or the installer (`--with-prompt-guard`).

| Model | License | Primary Official Source (requires `HF_TOKEN` + Meta license acceptance) | Public Un-Gated Fallback Mirror (no token required) |
|---|---|---|---|
| **Llama-Prompt-Guard-2-86M** (mDeBERTa-v2, multilingual, ~1,063 MB F32 Safetensors) | **Meta Llama 4 Community License** ([LICENSE](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M/blob/main/LICENSE)) | `https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M` | `https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-86M-onnx` |
| **Llama-Prompt-Guard-2-22M** (DeBERTa-v2, lightweight, ~270 MB F32 Safetensors) | **Meta Llama 4 Community License** ([LICENSE](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M/blob/main/LICENSE)) | `https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M` | `https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-22M-onnx` |

- **Download Priority:** When `HF_TOKEN` or `HUGGING_FACE_HUB_TOKEN` is set in the environment, Rainbow Hermes downloads from Meta's official HuggingFace repository first (`meta-llama/Llama-Prompt-Guard-2-{22M,86M}`). Without a token (or if the official repo returns 401/403), it falls back to the public un-gated Safetensors mirror (`gravitee-io/Llama-Prompt-Guard-2-{22M,86M}-onnx`), which hosts the identical F32 DeBERTa-v2/mDeBERTa-v2 weights.
- **Compliance Notice:** Regardless of which download mirror is used, the model weights remain subject to Meta's **Llama 4 Community License** (including attribution requirements and monthly active user thresholds for commercial deployments). Organizations requiring strict provenance controls should set `HF_TOKEN` after accepting Meta's license on HuggingFace and verify SHA-256 checksums of local `model.safetensors` files.

---

## 6. Rust Workspace Crates (`Cargo.lock`) License Audit

Audited via `cargo metadata --format-version 1` across all workspace dependencies:

- **100% permissive / weak-copyleft-compatible licenses:** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `MPL-2.0`, `0BSD`, `CC0-1.0`, `Unlicense`.
- **`r-efi` (`5.3.0`, `6.0.0`):** Triple-licensed `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (used under `MIT` / `Apache-2.0`).
- **Zero** GPL-only or AGPL-only Rust dependencies.
