//! Public, content-addressed copies of reviewed binary inputs (port of upstream
//! `pm/artifact_mirror.py`). Every pinned artifact is also published under a
//! stable mirror URL derived from its sha256; downloads try the locked URL and
//! fall back to the mirror.

use std::path::PathBuf;

pub const ORIGIN: &str = "https://hermes-assets.nousresearch.com";
const KEY_PREFIX: &str = "upstream/sha256/";
pub const PUBLIC_PREFIX: &str = "https://hermes-assets.nousresearch.com/upstream/sha256/";

/// Validate a full lowercase sha256 and return the mirror object key.
pub fn object_key(sha256: &str) -> Result<String, String> {
    if sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(format!("{KEY_PREFIX}{sha256}"))
    } else {
        Err("A pinned input requires a full lowercase SHA256".to_string())
    }
}

/// The public mirror URL for a pinned sha256.
pub fn mirror_url(sha256: &str) -> Result<String, String> {
    object_key(sha256)?;
    Ok(format!("{PUBLIC_PREFIX}{sha256}"))
}

/// A download source that prefers the locked URL and falls back to the pinned
/// mirror (upstream `pinned_source`).
pub fn pinned_source(
    url: &str,
    dest: impl Into<PathBuf>,
    sha256: &str,
) -> crate::downloader::Source {
    let archive = mirror_url(sha256).unwrap_or_default();
    if url == archive {
        crate::downloader::Source::new(url.to_string(), dest.into()).with_sha256(sha256.to_string())
    } else {
        crate::downloader::Source::new(url.to_string(), dest.into())
            .with_sha256(sha256.to_string())
            .with_fallbacks(vec![archive])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn mirror_url_is_content_addressed() {
        let sha = "a".repeat(64);
        assert_eq!(mirror_url(&sha).unwrap(), format!("{PUBLIC_PREFIX}{sha}"));
        assert!(object_key("ABC").is_err());
        assert!(
            object_key(&"A".repeat(64)).is_err(),
            "uppercase is not a full lowercase sha256"
        );
    }

    #[test]
    fn pinned_source_falls_back_to_mirror() {
        let sha = "b".repeat(64);
        let source = pinned_source("https://example.com/x.zip", Path::new("/tmp/x"), &sha);
        assert_eq!(source.fallbacks, vec![mirror_url(&sha).unwrap()]);
        // A URL that already is the mirror gets no redundant fallback.
        let mirrored_url = mirror_url(&sha).unwrap();
        let mirrored = pinned_source(mirrored_url.as_str(), Path::new("/tmp/x"), &sha);
        assert!(mirrored.fallbacks.is_empty());
    }
}
