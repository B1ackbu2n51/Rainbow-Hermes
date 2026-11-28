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
        let client = reqwest::Client::builder()
            .user_agent("hermes-pm-rust/1.0")
            .build()?;

        let response = client
            .get(url)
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

        let bytes = response.bytes().await?;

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
        let dest_path = self.tools_dir.join(dest_filename);
        let mut file = File::create(&dest_path)?;
        file.write_all(&bytes)?;

        Ok(dest_path)
    }

    /// Extract a zip archive into `target_dir` (created if missing).
    /// Entpackt ein Zip-Archiv in ein Zielverzeichnis
    pub fn unpack_zip<P: AsRef<Path>>(zip_path: P, target_dir: P) -> Result<()> {
        let file = File::open(zip_path)?;
        let mut archive = zip::ZipArchive::new(file)?;
        archive.extract(target_dir)?;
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
