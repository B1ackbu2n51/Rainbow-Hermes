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
    if lower == "webaccess.pin" {
        return true;
    }
    if trimmed.ends_with("_API_KEY")
        || trimmed.ends_with("_TOKEN")
        || trimmed.ends_with("_SECRET")
        || trimmed.ends_with("_PASSWORD")
    {
        return true;
    }
    lower.ends_with(".api_key")
        || lower.ends_with(".bot_token")
        || lower.ends_with(".app_token")
        || lower.ends_with(".access_token")
        || lower.ends_with(".signing_secret")
        || lower.ends_with(".password")
        || lower.ends_with(".passphrase")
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

    #[cfg_attr(windows, allow(dead_code))]
    pub fn protect(plain: &str) -> Result<String> {
        let bytes = plain.as_bytes();
        let in_blob = DataBlob {
            cb_data: u32::try_from(bytes.len())
                .map_err(|_| anyhow!("Secret exceeds maximum DPAPI payload length"))?,
            pb_data: bytes.as_ptr().cast_mut(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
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
            unsafe {
                std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
            }
        };
        if !out_blob.pb_data.is_null() {
            unsafe {
                LocalFree(out_blob.pb_data.cast());
            }
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(cipher);
        Ok(format!("{DPAPI_PREFIX}{encoded}"))
    }

    pub fn unprotect(encoded_payload: &str) -> Result<String> {
        let cipher = base64::engine::general_purpose::STANDARD
            .decode(encoded_payload.trim())
            .map_err(|e| anyhow!("Ungültige Base64-DPAPI-Daten: {e}"))?;
        let in_blob = DataBlob {
            cb_data: u32::try_from(cipher.len())
                .map_err(|_| anyhow!("DPAPI payload exceeds u32 length"))?,
            pb_data: cipher.as_ptr().cast_mut(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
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
            unsafe {
                std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
            }
        };
        if !out_blob.pb_data.is_null() {
            unsafe {
                LocalFree(out_blob.pb_data.cast());
            }
        }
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
    use std::io::Write;
    use std::path::PathBuf;

    fn master_key_path() -> PathBuf {
        crate::StateDb::state_root_dir().join(".master.key")
    }

    fn load_or_create_key_bytes() -> Result<[u8; 32]> {
        if let Ok(env_key) = std::env::var("HERMES_MASTER_KEY")
            && !env_key.trim().is_empty()
        {
            let d = digest::digest(&digest::SHA256, env_key.trim().as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(d.as_ref());
            return Ok(out);
        }
        let path = master_key_path();
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw.trim())
            && bytes.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| anyhow!("SystemRandom failed generating master key"))?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut f) = opts.open(&path) {
            let _ = writeln!(f, "{encoded}");
        }
        Ok(key)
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
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
            .map_err(|_| anyhow!("Invalid AEAD key"))?;
        let key = LessSafeKey::new(unbound);
        let mut buf = ct.to_vec();
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("AEAD-Entschlüsselung fehlgeschlagen (falscher Key oder manipuliert)"))?;
        String::from_utf8(plain.to_vec()).map_err(|e| anyhow!("AEAD-Klartext ist kein UTF-8: {e}"))
    }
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

    #[test]
    fn aead_box_roundtrip_and_tamper_rejection() {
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
    }

    #[test]
    fn sensitive_config_key_classifier_distinguishes_secrets_from_flags() {
        assert!(is_sensitive_config_key("OPENAI_API_KEY"));
        assert!(is_sensitive_config_key("DEEPSEEK_API_KEY"));
        assert!(is_sensitive_config_key("webaccess.pin"));
        assert!(is_sensitive_config_key("telegram.bot_token"));
        assert!(is_sensitive_config_key("slack.signing_secret"));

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
}
