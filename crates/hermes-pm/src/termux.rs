//! Termux APT runtime pool definitions, Debian `Packages` index parser, and
//! pin retirement/repin evaluator for `linux-arm64-bionic` (A-15b).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Static definition of one runtime dependency in the Termux `linux-arm64-bionic` pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermuxPoolEntry {
    pub package: &'static str,
    pub deb_name: &'static str,
    pub arch: &'static str,
    pub required: bool,
}

/// Core runtime libraries required by native Hermes artifacts on Termux (`linux-arm64-bionic`).
pub const TERMUX_RUNTIME_POOL: &[TermuxPoolEntry] = &[
    TermuxPoolEntry {
        package: "openssl",
        deb_name: "openssl",
        arch: "aarch64",
        required: true,
    },
    TermuxPoolEntry {
        package: "libandroid-posix-semaphore",
        deb_name: "libandroid-posix-semaphore",
        arch: "aarch64",
        required: true,
    },
    TermuxPoolEntry {
        package: "libc++",
        deb_name: "libc++",
        arch: "aarch64",
        required: true,
    },
    TermuxPoolEntry {
        package: "zlib",
        deb_name: "zlib",
        arch: "aarch64",
        required: true,
    },
    TermuxPoolEntry {
        package: "libsqlite",
        deb_name: "libsqlite",
        arch: "aarch64",
        required: true,
    },
    TermuxPoolEntry {
        package: "ca-certificates",
        deb_name: "ca-certificates",
        arch: "all",
        required: true,
    },
    TermuxPoolEntry {
        package: "libcurl",
        deb_name: "libcurl",
        arch: "aarch64",
        required: true,
    },
    TermuxPoolEntry {
        package: "libffi",
        deb_name: "libffi",
        arch: "aarch64",
        required: true,
    },
    TermuxPoolEntry {
        package: "readline",
        deb_name: "readline",
        arch: "aarch64",
        required: false,
    },
    TermuxPoolEntry {
        package: "ncurses",
        deb_name: "ncurses",
        arch: "aarch64",
        required: false,
    },
];

/// Parsed stanza from a Debian/Termux `Packages` control index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermuxPackageRecord {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub filename: String,
    pub sha256: String,
}

/// Summary report emitted by [`evaluate_termux_pool_pins`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TermuxPoolReport {
    pub checked_rows: usize,
    pub active_rows: usize,
    pub retired_rows: Vec<String>,
    pub repinned_rows: Vec<(String, String, String)>,
    pub missing_in_index: Vec<String>,
}

/// Default Termux APT repository base URL.
pub fn default_termux_pool_base_url() -> &'static str {
    "https://packages-cf.termux.dev/apt/termux-main"
}

fn is_safe_pool_filename(filename: &str) -> bool {
    !filename.is_empty()
        && !filename.starts_with('/')
        && !filename.starts_with('\\')
        && !filename.contains("..")
        && !filename.contains('\\')
        && !filename.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

/// Parse a standard Debian/Termux `Packages` control file into a map keyed by package name.
///
/// Handles CRLF and LF line endings, RFC822 folded continuation lines, and ignores
/// incomplete stanzas missing `Package`, `Filename`, or `SHA256` (or carrying unsafe paths).
pub fn parse_termux_packages_index(raw: &str) -> BTreeMap<String, TermuxPackageRecord> {
    let mut records = BTreeMap::new();
    let normalized = raw.replace("\r\n", "\n");

    let mut pkg = String::new();
    let mut ver = String::new();
    let mut arch = String::new();
    let mut filename = String::new();
    let mut sha256 = String::new();

    let flush_stanza = |pkg: &mut String,
                        ver: &mut String,
                        arch: &mut String,
                        filename: &mut String,
                        sha256: &mut String,
                        records: &mut BTreeMap<String, TermuxPackageRecord>| {
        let p = pkg.trim();
        let f = filename.trim();
        let s = sha256.trim();
        if !p.is_empty() && is_safe_pool_filename(f) && !s.is_empty() {
            records.insert(
                p.to_string(),
                TermuxPackageRecord {
                    package: p.to_string(),
                    version: ver.trim().to_string(),
                    architecture: arch.trim().to_string(),
                    filename: f.to_string(),
                    sha256: s.to_ascii_lowercase(),
                },
            );
        }
        pkg.clear();
        ver.clear();
        arch.clear();
        filename.clear();
        sha256.clear();
    };

    for line in normalized.lines() {
        if line.trim().is_empty() {
            flush_stanza(&mut pkg, &mut ver, &mut arch, &mut filename, &mut sha256, &mut records);
            continue;
        }
        // RFC822 folded continuation lines (e.g. multi-line Description) do not affect our fields.
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key_lower = key.trim().to_ascii_lowercase();
        let val_trimmed = val.trim();
        match key_lower.as_str() {
            "package" => {
                pkg.clear();
                pkg.push_str(val_trimmed);
            }
            "version" => {
                ver.clear();
                ver.push_str(val_trimmed);
            }
            "architecture" => {
                arch.clear();
                arch.push_str(val_trimmed);
            }
            "filename" => {
                filename.clear();
                filename.push_str(val_trimmed);
            }
            "sha256" => {
                sha256.clear();
                sha256.push_str(val_trimmed);
            }
            _ => {}
        }
    }
    flush_stanza(&mut pkg, &mut ver, &mut arch, &mut filename, &mut sha256, &mut records);

    records
}

/// Compare pinned `(url, sha256)` rows against a parsed Termux `Packages` index.
///
/// - Rows whose URL and sha256 match the index are counted as active.
/// - Rows whose URL or sha256 diverged from the index are flagged as retired; when
///   `!check_only`, they are repinned to the active `(url, sha256)` in the returned map.
/// - Rows absent from `index` are listed in `missing_in_index` and left untouched.
pub fn evaluate_termux_pool_pins(
    current_pins: &BTreeMap<String, (String, String)>,
    index: &BTreeMap<String, TermuxPackageRecord>,
    pool_base_url: &str,
    check_only: bool,
) -> (TermuxPoolReport, BTreeMap<String, (String, String)>) {
    let base = pool_base_url.trim_end_matches('/');
    let mut report = TermuxPoolReport::default();
    let mut updated = BTreeMap::new();

    for (pkg, (pinned_url, pinned_sha256)) in current_pins {
        report.checked_rows += 1;
        let Some(rec) = index.get(pkg) else {
            report.missing_in_index.push(pkg.clone());
            updated.insert(pkg.clone(), (pinned_url.clone(), pinned_sha256.clone()));
            continue;
        };

        let active_url = format!("{base}/{}", rec.filename.trim_start_matches('/'));
        let active_sha = rec.sha256.to_ascii_lowercase();
        let matches_url = pinned_url == &active_url;
        let matches_sha = pinned_sha256.eq_ignore_ascii_case(&active_sha);

        if matches_url && matches_sha {
            report.active_rows += 1;
            updated.insert(pkg.clone(), (pinned_url.clone(), pinned_sha256.clone()));
        } else {
            report.retired_rows.push(pkg.clone());
            if check_only {
                updated.insert(pkg.clone(), (pinned_url.clone(), pinned_sha256.clone()));
            } else {
                report
                    .repinned_rows
                    .push((pkg.clone(), active_url.clone(), active_sha.clone()));
                updated.insert(pkg.clone(), (active_url, active_sha));
            }
        }
    }

    (report, updated)
}
