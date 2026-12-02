# Rainbow Hermes `v0.4.0` — `unsafe` Audit Inventory & Soundness Report

- **Date:** 2026-12-02
- **Workspace Version:** `0.4.0`
- **Scope:** Full lexical & manual soundness audit of all `unsafe` constructs across `crates/` (excluding `target/`), tracked automatically via `hermes-dev-tools security-report`.

---

## 1. Automated Inventory Summary (`hermes-dev-tools security-report`)

| Category | Count | Notes |
|---|---:|---|
| Production `unsafe {` blocks | `274` | Win32 GUI/ConPTY/PDH/JobObject/DPAPI & POSIX `libc::kill`/PTY/Landlock FFI |
| Test `unsafe {` blocks | `114` | Rust 2024 `std::env::set_var` / `remove_var` in unit/integration tests + `hermes-testkit` Win32 cleanup |
| `unsafe extern` FFI blocks | `23` | Win32 `kernel32`/`user32`/`gdi32`/`comctl32`/`shell32`/`ole32`/`crypt32`/`advapi32`/`pdh` & POSIX `libc` |
| `unsafe fn` definitions | `13` | Win32 `wnd_proc` callback, FFI string/handle helpers |
| `unsafe impl` blocks | `6` | `Send`/`Sync` wrappers for OS handles (`RawHandle`, Job Objects, PDH) |

**Crates with `0` production `unsafe`:** `hermes-agent`, `hermes-cli`, `hermes-platforms`, `hermes-plugins`, `hermes-pm`, `hermes-providers`, `hermes-skills`, `hermes-tui`, `hermes-types` (`hermes-dev-tools` has `0` production `unsafe`; the `5` hits in the automated scanner are string-fixture unit tests inside `hermes-dev-tools/src/main.rs`).

---

## 2. High & Medium Soundness / UB Findings Fixed in `v0.4.0`

| # | Severity | Location | Finding | Fix Applied in `v0.4.0` |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **HIGH (ABI UB)** | `crates/hermes-desktop/src/shell.rs` (`flash_window`) | `GetProcAddress("FlashWindow")` transmuted to a 1-arg fn pointer instead of Win32's 2-arg `BOOL FlashWindow(HWND, BOOL)`; leaked `LoadLibraryW` refcount per call. | Corrected signature to `unsafe extern "system" fn(*mut c_void, i32) -> i32`, called `flash(hwnd, 1)`, switched to `GetModuleHandleW` (with `LoadLibraryW`+`FreeLibrary` fallback), added `// SAFETY:`. |
| 2 | **HIGH (Aliasing / UAF UB)** | `crates/hermes-installer/src/gui.rs` (`wnd_proc`) | Held `&mut GuiState` across re-entrant modal Win32 calls (`SHBrowseForFolderW`, `MessageBoxW`, `DestroyWindow` -> `WM_DESTROY` `Box::from_raw`); risked double-free on `CreateWindowExW == NULL` and lacked `l_param != 0` guard. | Extracted needed locals in short scoped blocks before any modal/re-entrant Win32 call, re-verified `GWLP_USERDATA != 0` afterward, added `l_param != 0` guard, cleared `GWLP_USERDATA` before `Box::from_raw`, and tracked ownership transfer via `AtomicBool`. |
| 3 | **HIGH (Aliasing UB / UAF / ConPTY)** | `crates/hermes-gateway/src/pty_api.rs` | Passed immutable `&[u16]` `.as_ptr() as *mut u16` to `CreateProcessW` (mutates `lpCommandLine` in-place); allocated ConPTY `attr_list` as 1-byte-aligned `Vec<u8>` and passed `&h_pc` instead of `h_pc`; watcher called `CloseHandle(h_process)` while `kill()` could still `TerminateProcess`; leaked `pi.hThread`. | Changed to `let mut cmd_wide` + `.as_mut_ptr()`; pointer-aligned `Vec<usize>` `attr_list` + `h_pc as *const c_void`; closed `pi.hThread` + early-return handle cleanup; moved `h_process` to `Option<isize>` taken atomically under lock before `CloseHandle`. |
| 4 | **MEDIUM (OOB Slice / Unbounded Scan)** | `crates/hermes-gateway/src/lm_monitor.rs` | `slice::from_raw_parts` on `PdhFmtCounterValueItemW` did not verify `item_count * size_of::<T>() <= buf_bytes`; `from_wide_ptr` scanned without upper bound; leaked Job handle on `SetInformationJobObject` failure. | Added `checked_mul` byte-bounds check before both `from_raw_parts` calls, capped `from_wide_ptr` at `4096` UTF-16 code units, closed job handle on error. |
| 5 | **MEDIUM (PID Cast Overflow)** | `crates/hermes-tools/src/{sandbox.rs, browser_session.rs}`, `crates/hermes-auth/src/store.rs` | Unchecked `pid as i32` before `libc::kill` risked signaling `0` (process group) or `-1` (all user processes). | Enforced `i32::try_from(pid)` + `pid_i32 > 0` (+ `!= 1` for process-group kill) with `// SAFETY:` comments. |
| 6 | **LOW (Secret Hygiene)** | `crates/hermes-state/src/secrets.rs` | Win32 DPAPI decrypted plaintext buffer freed via `LocalFree` without zeroization. | Added `std::ptr::write_bytes(..., 0, len)` + `SeqCst` compiler fence prior to `LocalFree` and documented all 6 `unsafe` blocks with `// SAFETY:`. |

---

## 3. Remaining Audit Scope & Honest Status

- **Win32 GUI & ConPTY/PDH FFI surfaces** (`hermes-installer/src/gui.rs`, `hermes-gateway/src/pty_api.rs`, `hermes-gateway/src/lm_monitor.rs`, `hermes-desktop/src/shell.rs`, `hermes-tools/src/sandbox.rs`) still contain raw Win32/POSIX FFI calls where complete formal verification (e.g. Miri across Win32 syscalls or independent third-party FFI audit) has **not** yet been performed.
- All newly audited/modified sites now carry explicit `// SAFETY:` invariants; remaining undocumented Win32 boilerplate blocks in `gui.rs`, `lm_monitor.rs`, `shell.rs`, and `sandbox.rs` remain on the external audit checklist in [`external-audit-scope.md`](external-audit-scope.md).
- Every release tracks exact `unsafe` counts in [`security-regression-latest.json`](security-regression-latest.json) so unintended `unsafe` growth is immediately visible in CI.
