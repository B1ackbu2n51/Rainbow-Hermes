# Third-Party Notices & Runtime Documentation

**Rainbow Hermes / Rusty Hermes** is a native Rust implementation based on the MIT-licensed *Hermes Agent* by Nous Research. This document lists the bundled third-party libraries, native binaries, optional external runtimes, and Rust crate licenses used in the workspace.

---

## 1. Upstream Attribution

- **Hermes Agent** — Copyright (c) 2025 Nous Research (MIT License)
- **Rainbow Hermes / Rusty Hermes Extensions & Rust Port** — Copyright (c) 2026 B1ackbu2n51 (MIT License)

---

## 2. Embedded Frontend Vendor Libraries (`crates/hermes-desktop/ui/vendor/`)

| File | Project / Version | Copyright / Author | License |
|---|---|---|---|
| `purify.min.js` | DOMPurify `3.5.0` | Cure53 and contributors | Apache-2.0 OR MPL-2.0 |
| `highlight.min.js`, `github-dark.min.css` | Highlight.js `11.9.0` | Ivan Sagalaev & contributors | BSD-3-Clause |
| `marked.min.js` | marked `12.0.2` | Copyright (c) 2011-2024, Christopher Jeffrey | MIT |
| `xterm.min.js`, `xterm.css`, `xterm-addon-fit.min.js` | xterm.js | Copyright (c) 2014 The xterm.js authors / Christopher Jeffrey | MIT |
| `qrcode.min.js` | QR Code Generator for JavaScript | Kazuhiko Arase | MIT |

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
| **Python 3.14** | Optional `.venv` for `execute_code` kernel, Faster-Whisper STT, Graphify MCP & Python plugin bridge | PSF-2.0 |
| **Node.js** (Active LTS fallback `v26.13.1`) | Optional external MCP servers (`npx`) and UI controller test runner (`ui_controllers_test.mjs`) | MIT |
| **SQLite** (bundled via `rusqlite` / `libsqlite3-sys`) | Local WAL + FTS5 session, memory, and configuration storage | Public Domain |
| **Faster-Whisper** & **PyAV** | Optional local speech-to-text transcription | MIT (`faster-whisper`), BSD-3-Clause (`av`) |
| **Graphify** & **MCP Python SDK** | Optional knowledge-graph analysis and MCP stdio server | MIT |
| **Local LLM Backends** (optional, user-installed) | LM Studio (Proprietary / Freeware), Ollama (MIT), vLLM (Apache-2.0) | Respective vendor licenses |

---

## 5. Rust Workspace Crates (`Cargo.lock`) License Audit

Audited via `cargo metadata --format-version 1` across all workspace dependencies:

- **100% permissive / weak-copyleft-compatible licenses:** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `MPL-2.0`, `0BSD`, `CC0-1.0`, `Unlicense`.
- **`r-efi` (`5.3.0`, `6.0.0`):** Triple-licensed `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (used under `MIT` / `Apache-2.0`).
- **Zero** GPL-only or AGPL-only Rust dependencies.
