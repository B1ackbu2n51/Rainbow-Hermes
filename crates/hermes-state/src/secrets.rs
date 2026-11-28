//! Optional local at-rest protection for sensitive config keys and vault secrets using Windows DPAPI.

use anyhow::Result;

pub const DPAPI_PREFIX: &str = "enc:dpapi:v1:";

/// Returns true when a persisted value uses the DPAPI ciphertext envelope.
pub fn is_encrypted_value(v: &str) -> bool {
    v.starts_with(DPAPI_PREFIX)
}

/// Returns true when the current host platform supports Windows DPAPI user-scope encryption.
pub fn dpapi_supported() -> bool {
    cfg!(windows)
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

/// Encrypts a plaintext secret for at-rest storage on Windows using DPAPI.
pub fn protect_secret(plain: &str) -> Result<String> {
    #[cfg(windows)]
    {
        win_dpapi::protect(plain)
    }
    #[cfg(not(windows))]
    {
        let _ = plain;
        Err(anyhow::anyhow!(
            "Windows DPAPI is only available on Windows"
        ))
    }
}

/// Decrypts a stored secret when prefixed with `enc:dpapi:v1:`, passing plaintext through.
pub fn unprotect_secret(stored: &str) -> Result<String> {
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
