//! Legacy `PackageManager` helper from the pre-WP-1.5 stub: download an artifact
//! over HTTPS with optional SHA-256 verification and unpack zip archives.
//! Kept for compatibility; new code uses [`crate::downloader`] + [`crate::store`].

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

const MAX_LEGACY_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ARCHIVE_EXTRACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn is_safe_single_filename(name: &str) -> bool {
    let t = name.trim();
    if t.is_empty()
        || t == "."
        || t == ".."
        || t.contains("..")
        || t.contains('/')
        || t.contains('\\')
        || t.contains(':')
        || t.contains('\0')
        || Path::new(t).is_absolute()
    {
        return false;
    }
    let mut comps = Path::new(t).components();
    matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None))
}

fn safe_relative_archive_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim_start_matches(['/', '\\']);
    if trimmed.is_empty()
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
        || Path::new(trimmed).is_absolute()
    {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn ensure_no_symlink_components(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                bail!("Symlink im Zielpfad abgelehnt: {}", cur.display());
            }
        }
    }
    Ok(())
}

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
        if !is_safe_single_filename(trimmed_name) {
            bail!("Unsicherer Zieldateiname '{dest_filename}'");
        }
        let parsed = reqwest::Url::parse(url.trim())
            .with_context(|| format!("Ungültige Download-URL: {url}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            bail!("URL mit eingebetteten Zugangsdaten (@-Userinfo) abgelehnt: {url}");
        }
        crate::downloader::url_allowed(url.trim())
            .map_err(|e| anyhow::anyhow!("Unsichere Download-URL abgelehnt: {e}"))?;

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

        if let Some(len) = response.content_length()
            && len > MAX_LEGACY_DOWNLOAD_BYTES
        {
            bail!("Download überschreitet 512-MiB-Limit ({len} Bytes)");
        }
        let mut resp = response;
        let mut bytes: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            let next_len = (bytes.len() as u64).saturating_add(chunk.len() as u64);
            if next_len > MAX_LEGACY_DOWNLOAD_BYTES {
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
        let rel_name = Path::new(trimmed_name);
        ensure_no_symlink_components(&self.tools_dir, rel_name)?;
        let dest_path = self.tools_dir.join(rel_name);
        let mut file = File::create(&dest_path)?;
        file.write_all(&bytes)?;

        Ok(dest_path)
    }

    /// Extract a zip archive into `target_dir` (created if missing, zip-slip, symlink, and zip-bomb protected).
    /// Entpackt ein Zip-Archiv in ein Zielverzeichnis
    pub fn unpack_zip<P: AsRef<Path>>(zip_path: P, target_dir: P) -> Result<()> {
        let dest = target_dir.as_ref();
        std::fs::create_dir_all(dest)?;
        let file = File::open(zip_path)?;
        let mut archive = zip::ZipArchive::new(file)?;
        let mut total_bytes: u64 = 0;
        for i in 0..archive.len() {
            let entry = archive.by_index(i)?;
            if entry.is_symlink() {
                bail!("Unsicherer ZIP-Symlink-Eintrag abgelehnt");
            }
            let raw_name = entry
                .name()
                .map_err(|e| anyhow::anyhow!("Ungültiger ZIP-Eintragsname: {e}"))?
                .into_owned();
            let Some(rel) = safe_relative_archive_path(&raw_name) else {
                bail!("Unsicherer ZIP-Eintrag (Zip-Slip / Drive-Prefix) abgelehnt: {raw_name}");
            };
            if entry.enclosed_name().is_none() {
                bail!("Unsicherer ZIP-Eintrag (Zip-Slip) abgelehnt: {raw_name}");
            }
            ensure_no_symlink_components(dest, &rel)?;
            let out_path = dest.join(&rel);
            if entry.is_dir() {
                std::fs::create_dir_all(&out_path)?;
            } else {
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                ensure_no_symlink_components(dest, &rel)?;
                let mut out_file = File::create(&out_path)?;
                let remaining = MAX_ARCHIVE_EXTRACT_BYTES.saturating_sub(total_bytes);
                let mut limited = entry.take(remaining.saturating_add(1));
                let written = std::io::copy(&mut limited, &mut out_file)?;
                total_bytes = total_bytes.saturating_add(written);
                if total_bytes > MAX_ARCHIVE_EXTRACT_BYTES {
                    bail!("ZIP-Archiv überschreitet Entpack-Größenlimit (2 GiB)");
                }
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

    #[tokio::test]
    async fn legacy_rejects_drive_colon_userinfo_and_unsafe_zip_entries() {
        assert!(is_safe_single_filename("tool.exe"));
        assert!(!is_safe_single_filename("C:relative.exe"));
        assert!(!is_safe_single_filename("../escape.exe"));
        assert!(!is_safe_single_filename("sub/tool.exe"));
        assert!(safe_relative_archive_path("bin/tool").is_some());
        assert!(safe_relative_archive_path("C:evil.dll").is_none());
        assert!(safe_relative_archive_path("../evil.dll").is_none());
        assert!(safe_relative_archive_path("/etc/passwd").is_none());

        let tmp = tempfile::tempdir().unwrap();
        let pm = PackageManager::new(tmp.path());
        assert!(
            pm.download_and_verify("https://example.com/a.bin", None, "C:evil.bin")
                .await
                .is_err()
        );
        assert!(
            pm.download_and_verify("https://user:pass@example.com/a.bin", None, "ok.bin")
                .await
                .is_err()
        );
        assert!(
            pm.download_and_verify("https://169.254.169.254/latest/meta-data", None, "ok.bin")
                .await
                .is_err()
        );
    }
}
