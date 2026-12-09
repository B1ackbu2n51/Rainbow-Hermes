//! Optional local at-rest protection for sensitive config keys and vault secrets using Windows DPAPI.

use anyhow::Result;

pub const DPAPI_PREFIX: &str = "enc:dpapi:v1:";
pub const AEAD_PREFIX: &str = "enc:aead:v1:";

/// Returns true when a persisted value uses a supported ciphertext envelope (DPAPI or AEAD).
pub fn is_encrypted_value(v: &str) -> bool {
    v.starts_with(DPAPI_PREFIX) || v.starts_with(AEAD_PREFIX)
}

/// Returns true when at-rest secret encryption is supported on the current host platform.
/// (Windows uses DPAPI; Linux/macOS use ChaCha20-Poly1305 AEAD with `HERMES_MASTER_KEY` or `.master.key`).
pub fn dpapi_supported() -> bool {
    true
}

pub fn encryption_supported() -> bool {
    true
}

/// Identifies config keys holding credentials/pins/tokens while excluding flags & numeric budgets.
pub fn is_sensitive_config_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("permissions.")
        || trimmed == "security.encrypt_secrets"
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("max_tokens") || lower.contains("context_length") {
        return false;
    }
    if lower == "webaccess.pin"
        || lower == "webhook_routes"
        || lower == "webhooks.outbound"
        || (lower.contains("webhook") && (lower.contains("secret") || lower.contains("outbound")))
        || matches!(
            lower.as_str(),
            "api_key"
                | "refresh_token"
                | "oauth_token"
                | "access_token"
                | "client_secret"
                | "private_key"
        )
    {
        return true;
    }
    if lower.starts_with("connector.") && (lower.ends_with(".key") || lower.ends_with(".secret")) {
        return true;
    }
    if lower.ends_with("_api_key")
        || lower.ends_with("_token")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_private_key")
    {
        return true;
    }
    lower.ends_with(".api_key")
        || lower.ends_with(".bot_token")
        || lower.ends_with(".app_token")
        || lower.ends_with(".access_token")
        || lower.ends_with(".refresh_token")
        || lower.ends_with(".client_secret")
        || lower.ends_with(".signing_secret")
        || lower.ends_with(".secret")
        || lower.ends_with(".password")
        || lower.ends_with(".passphrase")
        || lower.ends_with(".private_key")
        || lower.ends_with(".token")
}

#[cfg(windows)]
mod win_dpapi {
    use super::DPAPI_PREFIX;
    use anyhow::{Result, anyhow};
    use base64::Engine;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *const core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *const core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hmem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    pub fn protect_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
        let in_blob = DataBlob {
            cb_data: u32::try_from(bytes.len())
                .map_err(|_| anyhow!("Secret exceeds maximum DPAPI payload length"))?,
            pb_data: bytes.as_ptr().cast_mut(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        // SAFETY: `in_blob` points to valid `bytes` for the duration of this call;
        // optional parameters are null as permitted by Win32 `CryptProtectData`, and `out_blob`
        // receives a LocalAlloc-owned ciphertext buffer freed below.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(anyhow!(
                "CryptProtectData failed ({})",
                std::io::Error::last_os_error()
            ));
        }
        let cipher = if out_blob.cb_data == 0 || out_blob.pb_data.is_null() {
            Vec::new()
        } else {
            // SAFETY: `CryptProtectData` succeeded and allocated `out_blob.pb_data` with
            // `out_blob.cb_data` valid initialized ciphertext bytes owned until `LocalFree`.
            unsafe {
                std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
            }
        };
        if !out_blob.pb_data.is_null() {
            // SAFETY: `out_blob.pb_data` was allocated by `CryptProtectData` via `LocalAlloc` and
            // is freed exactly once here after copying the ciphertext bytes.
            unsafe {
                LocalFree(out_blob.pb_data.cast());
            }
        }
        Ok(cipher)
    }

    pub fn unprotect_bytes(cipher: &[u8]) -> Result<Vec<u8>> {
        let in_blob = DataBlob {
            cb_data: u32::try_from(cipher.len())
                .map_err(|_| anyhow!("DPAPI payload exceeds u32 length"))?,
            pb_data: cipher.as_ptr().cast_mut(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        // SAFETY: `in_blob` points to valid `cipher` bytes for the duration of this call;
        // optional parameters are null as permitted by Win32 `CryptUnprotectData`, and `out_blob`
        // receives a LocalAlloc-owned plaintext buffer zeroized and freed below.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                core::ptr::null_mut(),
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(anyhow!(
                "CryptUnprotectData failed ({})",
                std::io::Error::last_os_error()
            ));
        }
        let plain_bytes = if out_blob.cb_data == 0 || out_blob.pb_data.is_null() {
            Vec::new()
        } else {
            // SAFETY: `CryptUnprotectData` succeeded and allocated `out_blob.pb_data` with
            // `out_blob.cb_data` valid initialized plaintext bytes owned until `LocalFree`.
            unsafe {
                std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
            }
        };
        if !out_blob.pb_data.is_null() {
            // SAFETY: `out_blob.pb_data` is a non-null writable `LocalAlloc` buffer of
            // `out_blob.cb_data` bytes owned by us; zeroize plaintext before `LocalFree`.
            unsafe {
                if out_blob.cb_data > 0 {
                    std::ptr::write_bytes(out_blob.pb_data, 0, out_blob.cb_data as usize);
                    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                }
                LocalFree(out_blob.pb_data.cast());
            }
        }
        Ok(plain_bytes)
    }

    #[cfg_attr(windows, allow(dead_code))]
    pub fn protect(plain: &str) -> Result<String> {
        let cipher = protect_bytes(plain.as_bytes())?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(cipher);
        Ok(format!("{DPAPI_PREFIX}{encoded}"))
    }

    pub fn unprotect(encoded_payload: &str) -> Result<String> {
        let cipher = base64::engine::general_purpose::STANDARD
            .decode(encoded_payload.trim())
            .map_err(|e| anyhow!("Ungültige Base64-DPAPI-Daten: {e}"))?;
        let plain_bytes = unprotect_bytes(&cipher)?;
        String::from_utf8(plain_bytes).map_err(|e| anyhow!("DPAPI-Klartext ist kein UTF-8: {e}"))
    }
}

mod aead_box {
    use super::AEAD_PREFIX;
    use anyhow::{Result, anyhow};
    use base64::Engine;
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    use ring::digest;
    use ring::rand::{SecureRandom, SystemRandom};
    use std::collections::HashMap;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{LazyLock, Mutex};

    const KEYFILE_DPAPI_PREFIX: &str = "DPAPI:";
    const MASTER_KEY_KDF_SALT: &[u8] = b"rusty-hermes-master-key-v2";
    const MASTER_KEY_KDF_ITERATIONS: u32 = 100_000;

    static KEY_CACHE: LazyLock<Mutex<HashMap<PathBuf, [u8; 32]>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static KEY_LOAD_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
    type CachedEnvKey = ([u8; 32], [u8; 32]);
    static ENV_KEY_CACHE: LazyLock<Mutex<Option<CachedEnvKey>>> =
        LazyLock::new(|| Mutex::new(None));

    pub(super) fn derive_env_master_key_legacy_sha256(passphrase: &str) -> [u8; 32] {
        let d = digest::digest(&digest::SHA256, passphrase.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    fn derive_env_master_key_v2(passphrase: &str) -> [u8; 32] {
        let fp = derive_env_master_key_legacy_sha256(passphrase);
        let cached = *ENV_KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_fp, cached_key)) = cached
            && cached_fp == fp
        {
            return cached_key;
        }
        let mut out = [0u8; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(MASTER_KEY_KDF_ITERATIONS)
                .expect("PBKDF2 iteration count must be non-zero"),
            MASTER_KEY_KDF_SALT,
            passphrase.as_bytes(),
            &mut out,
        );
        *ENV_KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((fp, out));
        out
    }

    /// Anchors multi-profile subpaths (`<home>/profiles/<name>`) back to `<home>` so
    /// AEAD secrets stay decryptable across `POST /api/profiles/switch` (unscoped `SwappedDb`)
    /// and `X-Hermes-Profile` / `RUSTY_HERMES_PROFILE` (scoped `TASK_PROFILE_DB`), while keeping
    /// the isolated keystore strictly outside `<home>`.
    fn keystore_anchor_root(state_root: &Path) -> PathBuf {
        if let Some(parent) = state_root.parent()
            && parent.file_name().and_then(|s| s.to_str()) == Some("profiles")
            && let Some(base) = parent.parent()
            && !base.as_os_str().is_empty()
        {
            return base.to_path_buf();
        }
        state_root.to_path_buf()
    }

    fn legacy_master_key_path() -> PathBuf {
        keystore_anchor_root(&crate::StateDb::state_root_dir()).join(".master.key")
    }

    fn state_root_tag(root: &Path) -> String {
        let d = digest::digest(&digest::SHA256, root.to_string_lossy().as_bytes());
        d.as_ref()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn isolated_keystore_path_for(root: &Path) -> PathBuf {
        if let Ok(explicit) = std::env::var("HERMES_KEYSTORE_PATH")
            && !explicit.trim().is_empty()
        {
            return PathBuf::from(explicit.trim());
        }
        let tag = state_root_tag(root);
        if std::env::var("RUSTY_HERMES_HOME")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
            && let Some(parent) = root.parent()
        {
            return parent
                .join(format!(".rusty-hermes-keystore-{tag}"))
                .join("master.key");
        }
        #[cfg(windows)]
        {
            if let Ok(local_app) = std::env::var("LOCALAPPDATA")
                && !local_app.trim().is_empty()
            {
                return PathBuf::from(local_app.trim())
                    .join("rusty-hermes-keystore")
                    .join(format!("master-{tag}.key"));
            }
        }
        #[cfg(not(windows))]
        {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
                && !xdg.trim().is_empty()
            {
                return PathBuf::from(xdg.trim())
                    .join("rusty-hermes-keystore")
                    .join(format!("master-{tag}.key"));
            }
            if let Ok(home) = std::env::var("HOME")
                && !home.trim().is_empty()
            {
                return PathBuf::from(home.trim())
                    .join(".config")
                    .join("rusty-hermes-keystore")
                    .join(format!("master-{tag}.key"));
            }
        }
        root.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!(".rusty-hermes-keystore-{tag}"))
            .join("master.key")
    }

    /// Isolierter Keystore-Pfad AUSSERHALB von `<state_root>` (getrennt von `hermes.db`).
    pub fn isolated_keystore_path() -> PathBuf {
        let anchor = keystore_anchor_root(&crate::StateDb::state_root_dir());
        isolated_keystore_path_for(&anchor)
    }

    fn os_keyring_enabled() -> bool {
        if cfg!(test) {
            return false;
        }
        if std::env::var("HERMES_DISABLE_OS_KEYRING")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        {
            return false;
        }
        if std::env::var("RUSTY_HERMES_HOME")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return false;
        }
        if std::env::var("HERMES_KEYSTORE_PATH")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .ok()
                .is_some_and(|v| !v.trim().is_empty())
        }
        #[cfg(target_os = "macos")]
        {
            true
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            false
        }
    }

    fn decode_key_b64(raw: &str) -> Option<[u8; 32]> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw.trim())
            .ok()?;
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Some(out)
    }

    /// Reads either a Windows DPAPI-wrapped keyfile (`DPAPI:<b64>`) or a legacy plain base64
    /// keyfile. Returns `(key_bytes, is_legacy_plain)`.
    fn decode_key_file(raw: &str) -> Option<([u8; 32], bool)> {
        let trimmed = raw.trim();
        if let Some(b64) = trimmed.strip_prefix(KEYFILE_DPAPI_PREFIX) {
            #[cfg(windows)]
            {
                let cipher = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .ok()?;
                let mut plain = super::win_dpapi::unprotect_bytes(&cipher).ok()?;
                if plain.len() != 32 {
                    plain.fill(0);
                    return None;
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(&plain);
                plain.fill(0);
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                return Some((out, false));
            }
            #[cfg(not(windows))]
            {
                let _ = b64;
                return None;
            }
        }
        decode_key_b64(trimmed).map(|k| (k, true))
    }

    fn try_read_os_keyring(account: &str) -> Option<[u8; 32]> {
        if !os_keyring_enabled() {
            return None;
        }
        #[cfg(target_os = "linux")]
        {
            let out = std::process::Command::new("secret-tool")
                .args(["lookup", "service", "rusty-hermes", "account", account])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            return decode_key_b64(&String::from_utf8_lossy(&out.stdout));
        }
        #[cfg(target_os = "macos")]
        {
            let out = std::process::Command::new("security")
                .args([
                    "find-generic-password",
                    "-s",
                    "rusty-hermes",
                    "-a",
                    account,
                    "-w",
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            return decode_key_b64(&String::from_utf8_lossy(&out.stdout));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = account;
            None
        }
    }

    fn try_load_os_keyring(account: &str) -> Option<[u8; 32]> {
        try_read_os_keyring(account)
    }

    pub(super) fn verify_keyring_store_outcome(
        exit_ok: bool,
        stderr: &[u8],
        expected_key: &[u8; 32],
        readback: Option<[u8; 32]>,
    ) -> bool {
        if !exit_ok || !stderr.trim_ascii().is_empty() {
            return false;
        }
        readback.as_ref() == Some(expected_key)
    }

    fn try_store_os_keyring(account: &str, key: &[u8; 32]) -> bool {
        if !os_keyring_enabled() {
            return false;
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        #[cfg(target_os = "linux")]
        {
            let Ok(mut child) = std::process::Command::new("secret-tool")
                .args([
                    "store",
                    "--label=Rusty Hermes Master Key",
                    "service",
                    "rusty-hermes",
                    "account",
                    account,
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
            else {
                return false;
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(encoded.as_bytes());
            }
            let Ok(out) = child.wait_with_output() else {
                return false;
            };
            verify_keyring_store_outcome(
                out.status.success(),
                &out.stderr,
                key,
                try_load_os_keyring(account),
            )
        }
        #[cfg(target_os = "macos")]
        {
            // Pass secret via `security -i` stdin so the master key never appears in `ps` argv.
            // Note: `security -i` can exit 0 even when the subcommand fails on stderr, so we
            // MUST check both empty stderr AND a live `try_load_os_keyring(account)` readback
            // matching `key` before reporting success!
            let safe_acct = account.replace(['"', '\\', '\n', '\r'], "");
            let safe_enc = encoded.replace(['"', '\\', '\n', '\r'], "");
            let script = format!(
                "add-generic-password -U -s \"rusty-hermes\" -a \"{safe_acct}\" -w \"{safe_enc}\"\n"
            );
            let Ok(mut child) = std::process::Command::new("security")
                .arg("-i")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
            else {
                return false;
            };
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(script.as_bytes()).is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
            let Ok(out) = child.wait_with_output() else {
                return false;
            };
            verify_keyring_store_outcome(
                out.status.success(),
                &out.stderr,
                key,
                try_load_os_keyring(account),
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (
                account,
                encoded,
                try_load_os_keyring as fn(&str) -> Option<[u8; 32]>,
                verify_keyring_store_outcome as fn(bool, &[u8], &[u8; 32], Option<[u8; 32]>) -> bool,
            );
            false
        }
    }

    fn write_isolated_key_file(path: &Path, key: &[u8; 32]) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        let encoded = {
            #[cfg(windows)]
            {
                match super::win_dpapi::protect_bytes(key) {
                    Ok(cipher) => format!(
                        "{KEYFILE_DPAPI_PREFIX}{}",
                        base64::engine::general_purpose::STANDARD.encode(cipher)
                    ),
                    Err(e) => {
                        tracing::warn!(
                            "Windows DPAPI wrapping of master.key failed ({e}); falling back to plain base64"
                        );
                        base64::engine::general_purpose::STANDARD.encode(key)
                    }
                }
            }
            #[cfg(not(windows))]
            {
                base64::engine::general_purpose::STANDARD.encode(key)
            }
        };
        let fname = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("master.key");
        let tmp_path = path.with_file_name(format!(
            "{fname}.tmp-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let write_res: Result<()> = (|| {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            writeln!(f, "{encoded}")?;
            f.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    fn scrub_and_remove_file(path: &Path) {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
            let _ = f.write_all(&[0u8; 64]);
            let _ = f.sync_all();
        }
        let _ = std::fs::remove_file(path);
    }

    fn load_or_create_key_bytes() -> Result<[u8; 32]> {
        if let Ok(env_key) = std::env::var("HERMES_MASTER_KEY")
            && !env_key.trim().is_empty()
        {
            return Ok(derive_env_master_key_v2(env_key.trim()));
        }

        let _load_guard = KEY_LOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let anchor = keystore_anchor_root(&crate::StateDb::state_root_dir());
        let keystore_path = isolated_keystore_path_for(&anchor);
        let legacy_path = legacy_master_key_path();
        let account = format!("master-key-{}", state_root_tag(&anchor));

        // 1. Legacy-Migration: altes `<state_root>/.master.key` zuerst migrieren und sicher löschen.
        if legacy_path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&legacy_path)
            && let Some((legacy_key, _)) = decode_key_file(&raw)
        {
            let stored_keyring = try_store_os_keyring(&account, &legacy_key);
            let stored_file = write_isolated_key_file(&keystore_path, &legacy_key).is_ok()
                && std::fs::read_to_string(&keystore_path)
                    .ok()
                    .and_then(|s| decode_key_file(&s))
                    .map(|(k, _)| k)
                    .as_ref()
                    == Some(&legacy_key);
            if stored_keyring || stored_file {
                scrub_and_remove_file(&legacy_path);
            }
            KEY_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(keystore_path, legacy_key);
            return Ok(legacy_key);
        }

        // 2. In-Process Cache (vermeidet wiederholte Keyring-/Disk-Aufrufe).
        if let Some(&cached) = KEY_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&keystore_path)
        {
            return Ok(cached);
        }

        // 3. OS-Keyring (Linux secret-tool / macOS Keychain).
        if let Some(kr_key) = try_read_os_keyring(&account) {
            KEY_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(keystore_path, kr_key);
            return Ok(kr_key);
        }

        // 4. Isolierte Keystore-Datei außerhalb von <state_root>.
        if let Ok(raw) = std::fs::read_to_string(&keystore_path)
            && let Some((file_key, is_legacy_plain)) = decode_key_file(&raw)
        {
            #[cfg(windows)]
            if is_legacy_plain
                && let Err(e) = write_isolated_key_file(&keystore_path, &file_key)
            {
                tracing::warn!("Failed to upgrade legacy plaintext master.key to DPAPI: {e}");
            }
            #[cfg(not(windows))]
            let _ = is_legacy_plain;
            let _ = try_store_os_keyring(&account, &file_key);
            KEY_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(keystore_path, file_key);
            return Ok(file_key);
        }

        // 5. Neuen 256-Bit-Key generieren: in OS-Keyring UND isoliertem Keystore (0o700/0o600 bzw. Windows DPAPI) sichern,
        // damit Wechsel zwischen Desktop-D-Bus und headless SSH/systemd keinen Split-Brain-Key erzeugen.
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| anyhow!("SystemRandom failed generating master key"))?;
        let stored_kr = try_store_os_keyring(&account, &key);
        if let Err(e) = write_isolated_key_file(&keystore_path, &key)
            && !stored_kr
        {
            return Err(e);
        }
        KEY_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(keystore_path, key);
        Ok(key)
    }

    #[cfg(test)]
    pub fn clear_cache_for_test() {
        KEY_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        *ENV_KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn open_aead_payload(key_bytes: &[u8; 32], nonce_arr: [u8; 12], ct: &[u8]) -> Result<String> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
            .map_err(|_| anyhow!("Invalid AEAD key"))?;
        let key = LessSafeKey::new(unbound);
        let mut buf = ct.to_vec();
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("AEAD-Entschlüsselung fehlgeschlagen (falscher Key oder manipuliert)"))?;
        String::from_utf8(plain.to_vec()).map_err(|e| anyhow!("AEAD-Klartext ist kein UTF-8: {e}"))
    }

    #[cfg_attr(windows, allow(dead_code))]
    pub fn protect(plain: &str) -> Result<String> {
        let key_bytes = load_or_create_key_bytes()?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
            .map_err(|_| anyhow!("Invalid AEAD key"))?;
        let key = LessSafeKey::new(unbound);
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| anyhow!("SystemRandom failed generating nonce"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plain.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| anyhow!("AEAD seal failed"))?;
        let mut blob = Vec::with_capacity(12 + in_out.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&in_out);
        Ok(format!(
            "{AEAD_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(blob)
        ))
    }

    pub fn unprotect(encoded_payload: &str) -> Result<String> {
        let key_bytes = load_or_create_key_bytes()?;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(encoded_payload.trim())
            .map_err(|e| anyhow!("Ungültige Base64-AEAD-Daten: {e}"))?;
        if blob.len() < 12 + 16 {
            return Err(anyhow!("AEAD-Payload zu kurz"));
        }
        let (nonce_bytes, ct) = blob.split_at(12);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce_bytes);
        match open_aead_payload(&key_bytes, nonce_arr, ct) {
            Ok(plain) => Ok(plain),
            Err(primary_err) => {
                // Backward compatibility: pre-v0.5.9 HERMES_MASTER_KEY secrets used raw SHA-256
                // instead of PBKDF2-HMAC-SHA256. Transparently fall back on decrypt only.
                if let Ok(env_key) = std::env::var("HERMES_MASTER_KEY")
                    && !env_key.trim().is_empty()
                {
                    let legacy_key = derive_env_master_key_legacy_sha256(env_key.trim());
                    if let Ok(plain) = open_aead_payload(&legacy_key, nonce_arr, ct) {
                        return Ok(plain);
                    }
                }
                // Backward compatibility: pre-v0.5.9 Linux/macOS profiles launched via
                // `RUSTY_HERMES_PROFILE` or scoped requests may have stored a key under
                // the un-anchored `<home>/profiles/<name>` tag. Read-only fallback only.
                let raw_root = crate::StateDb::state_root_dir();
                let anchor_root = keystore_anchor_root(&raw_root);
                if raw_root != anchor_root {
                    let legacy_profile_ks = isolated_keystore_path_for(&raw_root);
                    if let Ok(raw_ks) = std::fs::read_to_string(&legacy_profile_ks)
                        && let Some((legacy_profile_key, _)) = decode_key_file(&raw_ks)
                        && let Ok(plain) = open_aead_payload(&legacy_profile_key, nonce_arr, ct)
                    {
                        return Ok(plain);
                    }
                    let legacy_profile_account = format!("master-key-{}", state_root_tag(&raw_root));
                    if let Some(legacy_kr_key) = try_read_os_keyring(&legacy_profile_account)
                        && let Ok(plain) = open_aead_payload(&legacy_kr_key, nonce_arr, ct)
                    {
                        return Ok(plain);
                    }
                }
                Err(primary_err)
            }
        }
    }
}

/// Returns the isolated AEAD keystore path (always outside `<state_root>`).
pub fn isolated_keystore_path() -> std::path::PathBuf {
    aead_box::isolated_keystore_path()
}

/// Encrypts a plaintext secret for at-rest storage (Windows: DPAPI, Unix: ChaCha20-Poly1305 AEAD).
pub fn protect_secret(plain: &str) -> Result<String> {
    #[cfg(windows)]
    {
        win_dpapi::protect(plain)
    }
    #[cfg(not(windows))]
    {
        aead_box::protect(plain)
    }
}

/// Decrypts a stored secret (`enc:dpapi:v1:` or `enc:aead:v1:`), passing plaintext through.
pub fn unprotect_secret(stored: &str) -> Result<String> {
    if let Some(payload) = stored.strip_prefix(AEAD_PREFIX) {
        return aead_box::unprotect(payload);
    }
    let Some(payload) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_string());
    };
    #[cfg(windows)]
    {
        win_dpapi::unprotect(payload)
    }
    #[cfg(not(windows))]
    {
        let _ = payload;
        Err(anyhow::anyhow!(
            "Cannot decrypt Windows DPAPI secret on non-Windows host"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_AEAD_ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn aead_box_roundtrip_and_tamper_rejection() {
        let _guard = TEST_AEAD_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let ks_file = tmp.path().join("test-master.key");
        let old_ks = std::env::var_os("HERMES_KEYSTORE_PATH");
        let old_master = std::env::var_os("HERMES_MASTER_KEY");
        unsafe {
            std::env::set_var("HERMES_KEYSTORE_PATH", &ks_file);
            std::env::remove_var("HERMES_MASTER_KEY");
        }
        aead_box::clear_cache_for_test();

        let secret = "sk-cross-platform-aead-ümlaut-123";
        let enc = aead_box::protect(secret).unwrap();
        assert!(enc.starts_with(AEAD_PREFIX));
        assert!(is_encrypted_value(&enc));
        assert!(!enc.contains(secret));
        assert_eq!(unprotect_secret(&enc).unwrap(), secret);

        // Tampered payload must fail closed
        let mut tampered = enc.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(unprotect_secret(&tampered).is_err());

        match old_ks {
            Some(v) => unsafe { std::env::set_var("HERMES_KEYSTORE_PATH", v) },
            None => unsafe { std::env::remove_var("HERMES_KEYSTORE_PATH") },
        }
        match old_master {
            Some(v) => unsafe { std::env::set_var("HERMES_MASTER_KEY", v) },
            None => unsafe { std::env::remove_var("HERMES_MASTER_KEY") },
        }
        aead_box::clear_cache_for_test();
    }

    #[test]
    fn sensitive_config_key_classifier_distinguishes_secrets_from_flags() {
        assert!(is_sensitive_config_key("OPENAI_API_KEY"));
        assert!(is_sensitive_config_key("DEEPSEEK_API_KEY"));
        assert!(is_sensitive_config_key("webaccess.pin"));
        assert!(is_sensitive_config_key("telegram.bot_token"));
        assert!(is_sensitive_config_key("slack.signing_secret"));
        assert!(is_sensitive_config_key("refresh_token"));
        assert!(is_sensitive_config_key("client_secret"));
        assert!(is_sensitive_config_key("oauth_token"));
        assert!(is_sensitive_config_key("api_key"));
        assert!(is_sensitive_config_key("connector.foo.secret"));

        assert!(!is_sensitive_config_key("permissions.redact_api_keys"));
        assert!(!is_sensitive_config_key("permissions.redact_passwords"));
        assert!(!is_sensitive_config_key("agent.max_tokens"));
        assert!(!is_sensitive_config_key("security.encrypt_secrets"));
        assert!(!is_sensitive_config_key("model"));
    }

    #[test]
    fn dpapi_roundtrip_protects_and_unprotects_secret() {
        assert_eq!(unprotect_secret("sk-plain-value").unwrap(), "sk-plain-value");
        #[cfg(windows)]
        {
            let secret = "sk-test-dpapi-ümlaut-98765";
            let enc = protect_secret(secret).unwrap();
            assert!(is_encrypted_value(&enc));
            assert!(!enc.contains(secret));
            assert_eq!(unprotect_secret(&enc).unwrap(), secret);
        }
    }

    #[test]
    fn aead_key_stored_outside_state_root_and_migrates_legacy_master_key() {
        use base64::Engine;
        use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

        let _guard = TEST_AEAD_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state-home");
        std::fs::create_dir_all(&state_root).unwrap();

        let old_home = std::env::var_os("RUSTY_HERMES_HOME");
        let old_master = std::env::var_os("HERMES_MASTER_KEY");
        let old_ks = std::env::var_os("HERMES_KEYSTORE_PATH");
        unsafe {
            std::env::set_var("RUSTY_HERMES_HOME", &state_root);
            std::env::remove_var("HERMES_MASTER_KEY");
            std::env::remove_var("HERMES_KEYSTORE_PATH");
        }
        aead_box::clear_cache_for_test();

        // 1. Seed a legacy `<state_root>/.master.key` and encrypt a pre-existing v0.2.4 secret with it.
        let legacy_key = [0x42u8; 32];
        let legacy_path = state_root.join(".master.key");
        std::fs::write(
            &legacy_path,
            base64::engine::general_purpose::STANDARD.encode(legacy_key),
        )
        .unwrap();
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &legacy_key).unwrap();
        let key = LessSafeKey::new(unbound);
        let nonce_bytes = [7u8; 12];
        let mut buf = b"legacy-v024-secret".to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut buf,
        )
        .unwrap();
        let mut blob = nonce_bytes.to_vec();
        blob.extend_from_slice(&buf);
        let legacy_cipher = format!(
            "{AEAD_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(blob)
        );

        // 2. Decrypting triggers automatic migration: legacy `.master.key` is moved outside `<state_root>` and removed.
        let decrypted = unprotect_secret(&legacy_cipher).unwrap();
        assert_eq!(decrypted, "legacy-v024-secret");
        assert!(
            !legacy_path.exists(),
            "legacy .master.key inside state_root must be scrubbed and deleted"
        );
        let ks_path = isolated_keystore_path();
        assert!(ks_path.is_file(), "isolated keystore file must exist at {:?}", ks_path);
        assert!(
            !ks_path.starts_with(&state_root),
            "keystore {:?} must live outside state_root {:?}",
            ks_path,
            state_root
        );

        // 3. Clearing cache and re-decrypting still works from the isolated external keystore.
        aead_box::clear_cache_for_test();
        assert_eq!(unprotect_secret(&legacy_cipher).unwrap(), "legacy-v024-secret");
        let fresh_enc = aead_box::protect("fresh-secret-after-migration").unwrap();
        assert_eq!(unprotect_secret(&fresh_enc).unwrap(), "fresh-secret-after-migration");
        assert!(!legacy_path.exists());

        match old_home {
            Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_HOME", v) },
            None => unsafe { std::env::remove_var("RUSTY_HERMES_HOME") },
        }
        match old_master {
            Some(v) => unsafe { std::env::set_var("HERMES_MASTER_KEY", v) },
            None => unsafe { std::env::remove_var("HERMES_MASTER_KEY") },
        }
        match old_ks {
            Some(v) => unsafe { std::env::set_var("HERMES_KEYSTORE_PATH", v) },
            None => unsafe { std::env::remove_var("HERMES_KEYSTORE_PATH") },
        }
    }

    #[test]
    fn keyring_store_outcome_requires_zero_exit_empty_stderr_and_matching_readback() {
        let key = [0x5Au8; 32];
        let wrong = [0x11u8; 32];
        // Valid: exit 0, empty stderr, matching readback
        assert!(aead_box::verify_keyring_store_outcome(true, b"", &key, Some(key)));
        assert!(aead_box::verify_keyring_store_outcome(true, b"  \n", &key, Some(key)));
        // macOS `security -i` failure case: exit 0, error on stderr, readback None or stale
        assert!(!aead_box::verify_keyring_store_outcome(
            true,
            b"security: SecKeychainItemCreateFromContent: User interaction is not allowed.\n",
            &key,
            Some(key)
        ));
        assert!(!aead_box::verify_keyring_store_outcome(true, b"", &key, None));
        assert!(!aead_box::verify_keyring_store_outcome(true, b"", &key, Some(wrong)));
        assert!(!aead_box::verify_keyring_store_outcome(false, b"", &key, Some(key)));
    }

    #[test]
    fn v059_hermes_master_key_uses_pbkdf2_with_legacy_sha256_decrypt_fallback() {
        use base64::Engine;
        use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

        let _guard = TEST_AEAD_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old_master = std::env::var_os("HERMES_MASTER_KEY");
        let passphrase = "v059-test-master-passphrase";
        unsafe {
            std::env::set_var("HERMES_MASTER_KEY", passphrase);
        }
        aead_box::clear_cache_for_test();

        // 1. Encrypt with legacy SHA-256 derived key and confirm transparent decrypt fallback.
        let legacy_key = aead_box::derive_env_master_key_legacy_sha256(passphrase);
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &legacy_key).unwrap();
        let key = LessSafeKey::new(unbound);
        let nonce_bytes = [9u8; 12];
        let mut buf = b"legacy-sha256-secret".to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut buf,
        )
        .unwrap();
        let mut blob = nonce_bytes.to_vec();
        blob.extend_from_slice(&buf);
        let legacy_cipher = format!(
            "{AEAD_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(blob)
        );
        assert_eq!(unprotect_secret(&legacy_cipher).unwrap(), "legacy-sha256-secret");

        // 2. Fresh encryption uses PBKDF2-HMAC-SHA256 (distinct from raw SHA-256) and round-trips.
        let fresh_cipher = aead_box::protect("fresh-pbkdf2-secret").unwrap();
        assert_eq!(unprotect_secret(&fresh_cipher).unwrap(), "fresh-pbkdf2-secret");
        let raw_b64 = fresh_cipher.strip_prefix(AEAD_PREFIX).unwrap();
        let fresh_blob = base64::engine::general_purpose::STANDARD
            .decode(raw_b64)
            .unwrap();
        let (fn_bytes, fct) = fresh_blob.split_at(12);
        let mut fn_arr = [0u8; 12];
        fn_arr.copy_from_slice(fn_bytes);
        let legacy_open_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &legacy_key).unwrap());
        let mut fct_buf = fct.to_vec();
        assert!(
            legacy_open_key
                .open_in_place(Nonce::assume_unique_for_key(fn_arr), Aad::empty(), &mut fct_buf)
                .is_err(),
            "fresh PBKDF2 ciphertext must not decrypt under legacy raw SHA-256 key"
        );

        match old_master {
            Some(v) => unsafe { std::env::set_var("HERMES_MASTER_KEY", v) },
            None => unsafe { std::env::remove_var("HERMES_MASTER_KEY") },
        }
        aead_box::clear_cache_for_test();
    }

    #[cfg(windows)]
    #[test]
    fn v059_windows_master_key_is_dpapi_wrapped_and_upgrades_legacy_plain() {
        use base64::Engine;

        let _guard = TEST_AEAD_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let ks_file = tmp.path().join("dpapi-master.key");
        let old_ks = std::env::var_os("HERMES_KEYSTORE_PATH");
        let old_master = std::env::var_os("HERMES_MASTER_KEY");
        unsafe {
            std::env::set_var("HERMES_KEYSTORE_PATH", &ks_file);
            std::env::remove_var("HERMES_MASTER_KEY");
        }
        aead_box::clear_cache_for_test();

        // 1. Fresh master.key on Windows is stored with DPAPI: prefix.
        let enc = aead_box::protect("dpapi-keyfile-secret").unwrap();
        let raw_on_disk = std::fs::read_to_string(&ks_file).unwrap();
        assert!(
            raw_on_disk.trim().starts_with("DPAPI:"),
            "Windows master.key must be DPAPI-wrapped, got: {raw_on_disk}"
        );
        aead_box::clear_cache_for_test();
        assert_eq!(unprotect_secret(&enc).unwrap(), "dpapi-keyfile-secret");

        // 2. Legacy plain base64 master.key still loads and automatically upgrades to DPAPI:.
        let legacy_key = [0x33u8; 32];
        let legacy_b64 = base64::engine::general_purpose::STANDARD.encode(legacy_key);
        std::fs::write(&ks_file, format!("{legacy_b64}\n")).unwrap();
        aead_box::clear_cache_for_test();
        let enc2 = aead_box::protect("upgraded-secret").unwrap();
        let upgraded_on_disk = std::fs::read_to_string(&ks_file).unwrap();
        assert!(
            upgraded_on_disk.trim().starts_with("DPAPI:"),
            "legacy plaintext master.key must upgrade to DPAPI:, got: {upgraded_on_disk}"
        );
        assert!(!upgraded_on_disk.contains(&legacy_b64));
        aead_box::clear_cache_for_test();
        assert_eq!(unprotect_secret(&enc2).unwrap(), "upgraded-secret");

        match old_ks {
            Some(v) => unsafe { std::env::set_var("HERMES_KEYSTORE_PATH", v) },
            None => unsafe { std::env::remove_var("HERMES_KEYSTORE_PATH") },
        }
        match old_master {
            Some(v) => unsafe { std::env::set_var("HERMES_MASTER_KEY", v) },
            None => unsafe { std::env::remove_var("HERMES_MASTER_KEY") },
        }
        aead_box::clear_cache_for_test();
    }

    #[test]
    fn v059_aead_keystore_consistent_across_scoped_and_unscoped_profiles() {
        let _guard = TEST_AEAD_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let home_root = tmp.path().join("hermes-home");
        let prof_db_path = home_root.join("profiles").join("beta").join("hermes.db");
        std::fs::create_dir_all(prof_db_path.parent().unwrap()).unwrap();

        let old_home = std::env::var_os("RUSTY_HERMES_HOME");
        let old_prof = std::env::var_os("RUSTY_HERMES_PROFILE");
        let old_master = std::env::var_os("HERMES_MASTER_KEY");
        let old_ks = std::env::var_os("HERMES_KEYSTORE_PATH");
        unsafe {
            std::env::set_var("RUSTY_HERMES_HOME", &home_root);
            std::env::remove_var("RUSTY_HERMES_PROFILE");
            std::env::remove_var("HERMES_MASTER_KEY");
            std::env::remove_var("HERMES_KEYSTORE_PATH");
        }
        aead_box::clear_cache_for_test();

        let unscoped_ks = isolated_keystore_path();
        let enc = aead_box::protect("profile-beta-secret-token").unwrap();
        let prof_db = std::sync::Arc::new(
            crate::StateDb::open_for_profile("beta", &prof_db_path).unwrap(),
        );
        let (scoped_ks, decrypted) = crate::sync_scope_profile_db(prof_db, || {
            (isolated_keystore_path(), unprotect_secret(&enc).unwrap())
        });
        assert_eq!(scoped_ks, unscoped_ks);
        assert!(
            !scoped_ks.starts_with(&home_root),
            "keystore {:?} must stay outside home_root {:?}",
            scoped_ks,
            home_root
        );
        assert_eq!(decrypted, "profile-beta-secret-token");

        match old_home {
            Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_HOME", v) },
            None => unsafe { std::env::remove_var("RUSTY_HERMES_HOME") },
        }
        match old_prof {
            Some(v) => unsafe { std::env::set_var("RUSTY_HERMES_PROFILE", v) },
            None => unsafe { std::env::remove_var("RUSTY_HERMES_PROFILE") },
        }
        match old_master {
            Some(v) => unsafe { std::env::set_var("HERMES_MASTER_KEY", v) },
            None => unsafe { std::env::remove_var("HERMES_MASTER_KEY") },
        }
        match old_ks {
            Some(v) => unsafe { std::env::set_var("HERMES_KEYSTORE_PATH", v) },
            None => unsafe { std::env::remove_var("HERMES_KEYSTORE_PATH") },
        }
        aead_box::clear_cache_for_test();
    }
}
