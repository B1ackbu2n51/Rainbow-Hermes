//! Artifact URL resolver for the built-in Hermes PM package catalog (A-15b).
//!
//! Resolves deterministic download URLs, archive formats, and optional checksum URLs
//! across all 9 [`crate::store::ALL_TARGETS`] with strict package/version/mirror
//! validation to prevent path traversal and URL injection.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::store::ALL_TARGETS;

/// Resolved artifact location for a single `(package, version, target)` tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedArtifact {
    pub package: String,
    pub version: String,
    pub target: String,
    pub url: String,
    pub archive_format: String,
    pub checksum_url: Option<String>,
}

/// Built-in packages supported by [`resolve_package_artifact_urls`].
pub const RESOLVABLE_PACKAGES: &[&str] = &[
    "gh",
    "ripgrep",
    "fd",
    "jq",
    "uv",
    "bws",
    "ffmpeg",
    "node",
    "llama.cpp",
    "cua-driver",
    "chromium",
    "git",
];

/// Validate a package identifier (no path separators, traversal, whitespace, or URL metacharacters).
fn is_valid_package(package: &str) -> bool {
    if package.is_empty() || package.len() > 64 {
        return false;
    }
    if package.starts_with('.') || package.ends_with('.') || package.contains("..") {
        return false;
    }
    package
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate a version string (strictly alphanumeric + `.`, `-`, `_`, `+`; no traversal or URL injection).
fn is_valid_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 64 {
        return false;
    }
    if version.starts_with('.')
        || version.ends_with('.')
        || version.contains("..")
        || version.starts_with('-')
    {
        return false;
    }
    let first = version.as_bytes()[0];
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// Validate an optional mirror base URL.
fn sanitize_mirror_base(mirror_base: Option<&str>) -> Option<Option<&str>> {
    match mirror_base {
        None => Some(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
            {
                return None;
            }
            if trimmed.contains("..")
                || trimmed.contains('?')
                || trimmed.contains('#')
                || trimmed.contains('@')
                || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return None;
            }
            let normalized = trimmed.trim_end_matches('/');
            // Must have a host component after the scheme.
            let after_scheme = normalized
                .strip_prefix("https://")
                .or_else(|| normalized.strip_prefix("http://"))?;
            if after_scheme.is_empty() || after_scheme.starts_with('/') {
                return None;
            }
            Some(Some(normalized))
        }
    }
}

fn strip_v(version: &str) -> &str {
    version.strip_prefix('v').unwrap_or(version)
}

fn format_for_filename(filename: &str) -> &'static str {
    if filename.ends_with(".tar.gz") || filename.ends_with(".tgz") {
        "tar.gz"
    } else if filename.ends_with(".tar.xz") {
        "tar.xz"
    } else if filename.ends_with(".zip") {
        "zip"
    } else if filename.ends_with(".deb") {
        "deb"
    } else if filename.ends_with(".7z.exe") || filename.ends_with(".7z") {
        "7z"
    } else {
        "bin"
    }
}

/// Resolve the upstream `(url, filename, checksum_url)` for a validated `(package, version, target)`.
fn resolve_upstream(
    package: &str,
    version: &str,
    target: &str,
) -> Option<(String, String, Option<String>)> {
    let ver = strip_v(version);
    match package {
        "gh" => {
            let (plat, ext) = match target {
                "win32-x64" => ("windows_amd64", "zip"),
                "win32-arm64" => ("windows_arm64", "zip"),
                "linux-x64" | "linux-x64-musl" => ("linux_amd64", "tar.gz"),
                "linux-arm64" | "linux-arm64-musl" | "linux-arm64-bionic" => ("linux_arm64", "tar.gz"),
                "darwin-x64" => ("macOS_amd64", "zip"),
                "darwin-arm64" => ("macOS_arm64", "zip"),
                _ => return None,
            };
            let filename = format!("gh_{ver}_{plat}.{ext}");
            let base = format!("https://github.com/cli/cli/releases/download/v{ver}");
            let checksum = Some(format!("{base}/gh_{ver}_checksums.txt"));
            Some((format!("{base}/{filename}"), filename, checksum))
        }
        "ripgrep" => {
            let (triple, ext) = match target {
                "win32-x64" => ("x86_64-pc-windows-msvc", "zip"),
                "win32-arm64" => ("aarch64-pc-windows-msvc", "zip"),
                "linux-x64" | "linux-x64-musl" => ("x86_64-unknown-linux-musl", "tar.gz"),
                "linux-arm64" => ("aarch64-unknown-linux-gnu", "tar.gz"),
                "linux-arm64-musl" | "linux-arm64-bionic" => ("aarch64-unknown-linux-musl", "tar.gz"),
                "darwin-x64" => ("x86_64-apple-darwin", "tar.gz"),
                "darwin-arm64" => ("aarch64-apple-darwin", "tar.gz"),
                _ => return None,
            };
            let filename = format!("ripgrep-{ver}-{triple}.{ext}");
            let base = format!("https://github.com/BurntSushi/ripgrep/releases/download/{ver}");
            let checksum = Some(format!("{base}/{filename}.sha256"));
            Some((format!("{base}/{filename}"), filename, checksum))
        }
        "fd" => {
            let (triple, ext) = match target {
                "win32-x64" => ("x86_64-pc-windows-msvc", "zip"),
                "win32-arm64" => ("aarch64-pc-windows-msvc", "zip"),
                "linux-x64" => ("x86_64-unknown-linux-gnu", "tar.gz"),
                "linux-arm64" => ("aarch64-unknown-linux-gnu", "tar.gz"),
                "linux-x64-musl" => ("x86_64-unknown-linux-musl", "tar.gz"),
                "linux-arm64-musl" | "linux-arm64-bionic" => ("aarch64-unknown-linux-musl", "tar.gz"),
                "darwin-x64" => ("x86_64-apple-darwin", "tar.gz"),
                "darwin-arm64" => ("aarch64-apple-darwin", "tar.gz"),
                _ => return None,
            };
            let filename = format!("fd-v{ver}-{triple}.{ext}");
            let base = format!("https://github.com/sharkdp/fd/releases/download/v{ver}");
            Some((format!("{base}/{filename}"), filename, None))
        }
        "jq" => {
            let filename = match target {
                "win32-x64" => "jq-windows-amd64.exe",
                "win32-arm64" => "jq-windows-arm64.exe",
                "linux-x64" | "linux-x64-musl" => "jq-linux-amd64",
                "linux-arm64" | "linux-arm64-musl" | "linux-arm64-bionic" => "jq-linux-arm64",
                "darwin-x64" => "jq-macos-amd64",
                "darwin-arm64" => "jq-macos-arm64",
                _ => return None,
            }
            .to_string();
            let base = format!("https://github.com/jqlang/jq/releases/download/jq-{ver}");
            let checksum = Some(format!("{base}/sha256sum.txt"));
            Some((format!("{base}/{filename}"), filename, checksum))
        }
        "uv" => {
            let (triple, ext) = match target {
                "win32-x64" => ("x86_64-pc-windows-msvc", "zip"),
                "win32-arm64" => ("aarch64-pc-windows-msvc", "zip"),
                "linux-x64" => ("x86_64-unknown-linux-gnu", "tar.gz"),
                "linux-arm64" => ("aarch64-unknown-linux-gnu", "tar.gz"),
                "linux-x64-musl" => ("x86_64-unknown-linux-musl", "tar.gz"),
                "linux-arm64-musl" | "linux-arm64-bionic" => ("aarch64-unknown-linux-musl", "tar.gz"),
                "darwin-x64" => ("x86_64-apple-darwin", "tar.gz"),
                "darwin-arm64" => ("aarch64-apple-darwin", "tar.gz"),
                _ => return None,
            };
            let filename = format!("uv-{triple}.{ext}");
            let base = format!("https://github.com/astral-sh/uv/releases/download/{ver}");
            let checksum = Some(format!("{base}/{filename}.sha256"));
            Some((format!("{base}/{filename}"), filename, checksum))
        }
        "bws" => {
            let triple = match target {
                "win32-x64" => "x86_64-pc-windows-msvc",
                "win32-arm64" => "aarch64-pc-windows-msvc",
                "linux-x64" => "x86_64-unknown-linux-gnu",
                "linux-arm64" => "aarch64-unknown-linux-gnu",
                "linux-x64-musl" => "x86_64-unknown-linux-musl",
                "linux-arm64-musl" | "linux-arm64-bionic" => "aarch64-unknown-linux-musl",
                "darwin-x64" => "x86_64-apple-darwin",
                "darwin-arm64" => "aarch64-apple-darwin",
                _ => return None,
            };
            let filename = format!("bws-{triple}-{ver}.zip");
            let base = format!("https://github.com/bitwarden/sdk-sm/releases/download/bws-v{ver}");
            let checksum = Some(format!("{base}/bws-sha256-checksums-{ver}.txt"));
            Some((format!("{base}/{filename}"), filename, checksum))
        }
        "ffmpeg" => {
            let (filename, url) = match target {
                "win32-x64" => {
                    let f = format!("ffmpeg-{ver}-win64-gpl.zip");
                    let u = format!("https://github.com/BtbN/FFmpeg-Builds/releases/download/v{ver}/{f}");
                    (f, u)
                }
                "win32-arm64" => {
                    let f = format!("ffmpeg-{ver}-winarm64-gpl.zip");
                    let u = format!("https://github.com/BtbN/FFmpeg-Builds/releases/download/v{ver}/{f}");
                    (f, u)
                }
                "linux-x64" | "linux-x64-musl" => {
                    let f = format!("ffmpeg-{ver}-linux64-gpl.tar.xz");
                    let u = format!("https://github.com/BtbN/FFmpeg-Builds/releases/download/v{ver}/{f}");
                    (f, u)
                }
                "linux-arm64" | "linux-arm64-musl" => {
                    let f = format!("ffmpeg-{ver}-linuxarm64-gpl.tar.xz");
                    let u = format!("https://github.com/BtbN/FFmpeg-Builds/releases/download/v{ver}/{f}");
                    (f, u)
                }
                "linux-arm64-bionic" => {
                    let f = format!("ffmpeg_{ver}_aarch64.deb");
                    let u = format!(
                        "{}/pool/main/f/ffmpeg/{f}",
                        crate::termux::default_termux_pool_base_url()
                    );
                    (f, u)
                }
                "darwin-x64" => {
                    let f = format!("ffmpeg-{ver}-macos-x64.zip");
                    let u = format!("https://evermeet.cx/ffmpeg/releases/{f}");
                    (f, u)
                }
                "darwin-arm64" => {
                    let f = format!("ffmpeg-{ver}-macos-arm64.zip");
                    let u = format!("https://evermeet.cx/ffmpeg/releases/{f}");
                    (f, u)
                }
                _ => return None,
            };
            let checksum = Some(format!("{url}.sha256"));
            Some((url, filename, checksum))
        }
        "node" => {
            let (filename, url, checksum) = match target {
                "win32-x64" => {
                    let f = format!("node-v{ver}-win-x64.zip");
                    let base = format!("https://nodejs.org/dist/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                "win32-arm64" => {
                    let f = format!("node-v{ver}-win-arm64.zip");
                    let base = format!("https://nodejs.org/dist/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                "linux-x64" => {
                    let f = format!("node-v{ver}-linux-x64.tar.xz");
                    let base = format!("https://nodejs.org/dist/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                "linux-arm64" => {
                    let f = format!("node-v{ver}-linux-arm64.tar.xz");
                    let base = format!("https://nodejs.org/dist/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                "linux-x64-musl" => {
                    let f = format!("node-v{ver}-linux-x64-musl.tar.xz");
                    let base = format!("https://unofficial-builds.nodejs.org/download/release/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                "linux-arm64-musl" => {
                    let f = format!("node-v{ver}-linux-arm64-musl.tar.xz");
                    let base = format!("https://unofficial-builds.nodejs.org/download/release/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                "linux-arm64-bionic" => {
                    let f = format!("nodejs_{ver}_aarch64.deb");
                    let u = format!(
                        "{}/pool/main/n/nodejs/{f}",
                        crate::termux::default_termux_pool_base_url()
                    );
                    (f, u, None)
                }
                "darwin-x64" => {
                    let f = format!("node-v{ver}-darwin-x64.tar.gz");
                    let base = format!("https://nodejs.org/dist/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                "darwin-arm64" => {
                    let f = format!("node-v{ver}-darwin-arm64.tar.gz");
                    let base = format!("https://nodejs.org/dist/v{ver}");
                    (f.clone(), format!("{base}/{f}"), Some(format!("{base}/SHASUMS256.txt")))
                }
                _ => return None,
            };
            Some((url, filename, checksum))
        }
        "llama.cpp" => {
            let (tag_suffix, ext) = match target {
                "win32-x64" => ("win-cpu-x64", "zip"),
                "win32-arm64" => ("win-cpu-arm64", "zip"),
                "linux-x64" => ("ubuntu-x64", "tar.gz"),
                "linux-arm64" => ("ubuntu-arm64", "tar.gz"),
                "linux-x64-musl" => ("linux-musl-x64", "tar.gz"),
                "linux-arm64-musl" => ("linux-musl-arm64", "tar.gz"),
                "linux-arm64-bionic" => ("android-arm64", "tar.gz"),
                "darwin-x64" => ("macos-x64", "tar.gz"),
                "darwin-arm64" => ("macos-arm64", "tar.gz"),
                _ => return None,
            };
            let filename = format!("llama-{ver}-bin-{tag_suffix}.{ext}");
            let base = format!("https://github.com/ggml-org/llama.cpp/releases/download/{ver}");
            let checksum = Some(format!("{base}/SHA256SUMS"));
            Some((format!("{base}/{filename}"), filename, checksum))
        }
        "cua-driver" => {
            let ext = if target.starts_with("win32-") { "zip" } else { "tar.gz" };
            let filename = format!("cua-driver-{ver}-{target}.{ext}");
            let base = format!("https://github.com/NousResearch/hermes-cua-driver/releases/download/v{ver}");
            let checksum = Some(format!("{base}/SHA256SUMS.txt"));
            Some((format!("{base}/{filename}"), filename, checksum))
        }
        "chromium" => {
            let plat = match target {
                "win32-x64" => "win64",
                "win32-arm64" => "win64-arm64",
                "linux-x64" => "linux",
                "linux-arm64" => "linux-arm64",
                "linux-x64-musl" => "linux-musl",
                "linux-arm64-musl" => "linux-arm64-musl",
                "linux-arm64-bionic" => "android-arm64",
                "darwin-x64" => "mac",
                "darwin-arm64" => "mac-arm64",
                _ => return None,
            };
            let filename = format!("chromium-{plat}.zip");
            let base = format!("https://cdn.playwright.dev/dbazure/download/playwright/builds/chromium/{ver}");
            Some((format!("{base}/{filename}"), filename, None))
        }
        "git" => {
            let (filename, url) = match target {
                "win32-x64" => {
                    let f = format!("MinGit-{ver}-64-bit.zip");
                    let u = format!("https://github.com/git-for-windows/git/releases/download/v{ver}.windows.1/{f}");
                    (f, u)
                }
                "win32-arm64" => {
                    let f = format!("MinGit-{ver}-arm64.zip");
                    let u = format!("https://github.com/git-for-windows/git/releases/download/v{ver}.windows.1/{f}");
                    (f, u)
                }
                "linux-arm64-bionic" => {
                    let f = format!("git_{ver}_aarch64.deb");
                    let u = format!(
                        "{}/pool/main/g/git/{f}",
                        crate::termux::default_termux_pool_base_url()
                    );
                    (f, u)
                }
                "linux-x64" | "linux-arm64" | "linux-x64-musl" | "linux-arm64-musl"
                | "darwin-x64" | "darwin-arm64" => {
                    let f = format!("git-{ver}-{target}.tar.gz");
                    let u = format!("https://mirrors.edge.kernel.org/pub/software/scm/git/{f}");
                    (f, u)
                }
                _ => return None,
            };
            let checksum = Some(format!("{url}.sha256"));
            Some((url, filename, checksum))
        }
        _ => None,
    }
}

/// Resolve an artifact URL for `(package, version, target)` with optional `mirror_base`.
///
/// Returns `None` if `package` is unknown or invalid, `version` fails strict validation,
/// `target` is not in [`ALL_TARGETS`], or `mirror_base` is malformed / unsafe.
pub fn resolve_package_artifact_urls(
    package: &str,
    version: &str,
    target: &str,
    mirror_base: Option<&str>,
) -> Option<ResolvedArtifact> {
    if !is_valid_package(package) || !is_valid_version(version) {
        return None;
    }
    if !ALL_TARGETS.contains(&target) {
        return None;
    }
    let clean_mirror = sanitize_mirror_base(mirror_base)?;
    let (upstream_url, filename, upstream_checksum) = resolve_upstream(package, version, target)?;
    let archive_format = format_for_filename(&filename).to_string();

    let (url, checksum_url) = match clean_mirror {
        Some(base) => {
            let mirror_url = format!("{base}/{package}/{version}/{target}/{filename}");
            let mirror_checksum = Some(format!("{mirror_url}.sha256"));
            (mirror_url, mirror_checksum)
        }
        None => (upstream_url, upstream_checksum),
    };

    Some(ResolvedArtifact {
        package: package.to_string(),
        version: version.to_string(),
        target: target.to_string(),
        url,
        archive_format,
        checksum_url,
    })
}

/// Resolve artifacts for a package across every requested target in `targets`.
pub fn resolve_all_targets_for_package(
    package: &str,
    version: &str,
    targets: &[&str],
    mirror_base: Option<&str>,
) -> BTreeMap<String, ResolvedArtifact> {
    let mut resolved = BTreeMap::new();
    for &target in targets {
        if let Some(artifact) = resolve_package_artifact_urls(package, version, target, mirror_base)
        {
            resolved.insert(target.to_string(), artifact);
        }
    }
    resolved
}
