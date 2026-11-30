//! Legacy `PackageManager` helper from the pre-WP-1.5 stub: download an artifact
//! over HTTPS with optional SHA-256 verification and unpack zip archives.
//! Kept for compatibility; new code uses [`crate::downloader`] + [`crate::store`].

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Helper for managing downloaded tool binaries; `tools_dir` is where artifacts are written.
pub struct PackageManager {
    pub tools_dir: PathBuf,
}

impl PackageManager {
    /// Create a manager rooted at `tools_dir` (created on demand during downloads).
    pub fn new<P: AsRef<Path>>(tools_dir: P) -> Self {
        Self {
            tools_dir: tools_dir.as_ref().to_path_buf(),
        }
    }

    /// Hex-encoded SHA-256 of a byte slice.
    /// Berechnet den SHA-256 Hash eines Byte-Slices
    pub fn compute_sha256(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex::encode(hasher.finalize())
    }

    /// Download `url` into `tools_dir/dest_filename`; if `expected_sha256` is given, the payload must match it
    /// (case-insensitive) or the call fails. Returns the destination path.
    /// Lädt eine Datei via HTTPS herunter und verifiziert ihren SHA-256 Hash
    pub async fn download_and_verify(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        dest_filename: &str,
    ) -> Result<PathBuf> {
        let trimmed_name = dest_filename.trim();
        if trimmed_name.is_empty()
            || trimmed_name == "."
            || trimmed_name == ".."
            || trimmed_name.contains("..")
            || trimmed_name.contains('/')
            || trimmed_name.contains('\\')
            || trimmed_name.contains('\0')
            || Path::new(trimmed_name).is_absolute()
        {
            bail!("Unsicherer Zieldateiname '{dest_filename}'");
        }
        let parsed = reqwest::Url::parse(url.trim())
            .with_context(|| format!("Ungültige Download-URL: {url}"))?;
        let is_loopback = parsed
            .host_str()
            .map(|h| matches!(h.trim_start_matches('[').trim_end_matches(']'), "127.0.0.1" | "localhost" | "::1"))
            .unwrap_or(false);
        if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
            bail!("Unsicheres URL-Schema abgelehnt (HTTPS erforderlich): {url}");
        }

        let client = reqwest::Client::builder()
            .user_agent("hermes-pm-rust/1.0")
            .timeout(std::time::Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let response = client
            .get(parsed)
            .send()
            .await
            .with_context(|| format!("Download fehlgeschlagen für {}", url))?;

        if !response.status().is_success() {
            bail!(
                "HTTP-Fehler beim Download von {}: {}",
                url,
                response.status()
            );
        }

        const MAX_LEGACY_DOWNLOAD_BYTES: usize = 512 * 1024 * 1024;
        if let Some(len) = response.content_length()
            && len as usize > MAX_LEGACY_DOWNLOAD_BYTES
        {
            bail!("Download überschreitet 512-MiB-Limit ({len} Bytes)");
        }
        let mut resp = response;
        let mut bytes: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > MAX_LEGACY_DOWNLOAD_BYTES {
                bail!("Download überschreitet 512-MiB-Limit");
            }
            bytes.extend_from_slice(&chunk);
        }

        if let Some(expected_hash) = expected_sha256 {
            let actual_hash = Self::compute_sha256(&bytes);
            if !actual_hash.eq_ignore_ascii_case(expected_hash) {
                bail!(
                    "SHA-256 Prüfsummenfehler für {}. Erwartet: {}, Tatsächlich: {}",
                    dest_filename,
                    expected_hash,
                    actual_hash
                );
            }
        }

        std::fs::create_dir_all(&self.tools_dir)?;
        let dest_path = self.tools_dir.join(trimmed_name);
        let mut file = File::create(&dest_path)?;
        file.write_all(&bytes)?;

        Ok(dest_path)
    }

    /// Extract a zip archive into `target_dir` (created if missing, zip-slip protected).
    /// Entpackt ein Zip-Archiv in ein Zielverzeichnis
    pub fn unpack_zip<P: AsRef<Path>>(zip_path: P, target_dir: P) -> Result<()> {
        let dest = target_dir.as_ref();
        std::fs::create_dir_all(dest)?;
        let file = File::open(zip_path)?;
        let mut archive = zip::ZipArchive::new(file)?;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let Some(enclosed) = entry.enclosed_name() else {
                bail!("Unsicherer ZIP-Eintrag (Zip-Slip) abgelehnt");
            };
            let out_path = dest.join(enclosed);
            if entry.is_dir() {
                std::fs::create_dir_all(&out_path)?;
            } else {
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out_file = File::create(&out_path)?;
                std::io::copy(&mut entry, &mut out_file)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_computation() {
        let data = b"hermes-pm-test-payload";
        let hash = PackageManager::compute_sha256(data);
        assert_eq!(
            hash,
            "f6207eaf0d403abe1de8fccf5a7537ecdf5ed1100c0210ed423acf882cc8462f"
        );
    }
}
