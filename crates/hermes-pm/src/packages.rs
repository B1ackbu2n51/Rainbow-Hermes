//! Built-in package catalog (port of upstream `pm/packages.py` +
//! `security_packages.py`). Metadata only: artifact URLs and sha256 pins come
//! from lock.json, which is the source of truth for what gets installed.

use std::collections::BTreeMap;

/// What kind of installation a package needs (upstream class hierarchy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A prebuilt binary tree extracted from an archive.
    Binary,
    /// A Python virtualenv created on the host (uv or `python -m venv`).
    Venv,
    /// A pinned container image digest; nothing is installed locally.
    TermuxDocker,
    /// Playwright Chromium: browser tree + PLAYWRIGHT_BROWSERS_PATH env.
    Chromium,
    /// llama.cpp backend bundle (multiple archives merged into one entry).
    LlamaCpp,
}

/// Static metadata for one built-in package.
pub struct PackageMeta {
    pub name: &'static str,
    pub kind: Kind,
    /// Not required by `pm install` with no arguments; only on request.
    pub optional: bool,
    /// The binary's directory is prepended to PATH for consumers.
    pub on_path: bool,
    /// Installed by a bare `pm install` (upstream `default = True`).
    pub is_default: bool,
    /// Internal plumbing package, not user-facing (uv, dmgbuild).
    pub internal: bool,
    /// Hoist a lone top-level directory after extraction.
    pub flatten: bool,
    /// Run the binary to verify it reports its version.
    pub probe_version: bool,
    /// Arguments for the version probe (default `--version`).
    pub probe_args: &'static [&'static str],
    /// Packages that must be installed first (deps-first ordering).
    pub deps: &'static [&'static str],
    /// Binary location relative to the store entry. Keys are exact targets or
    /// platform prefixes (`win32`, `posix`).
    pub binary_rel: &'static [(&'static str, &'static str)],
    /// Main interpreter/binary for deb-style layouts (upstream `main_bin_rel`).
    pub main_bin_rel: Option<&'static str>,
    /// The .deb package name this tree emulates (upstream `DebPackage`).
    pub deb_package: Option<&'static str>,
}

impl PackageMeta {
    /// Resolve the binary's relative path for a target: exact key first, then
    /// the platform prefix (`win32-*` → `win32`, everything else → `posix`).
    pub fn binary_rel(&self, target: &str) -> Option<String> {
        if let Some((_, rel)) = self.binary_rel.iter().find(|(k, _)| *k == target) {
            return Some((*rel).to_string());
        }
        let prefix = if target.starts_with("win32") {
            "win32"
        } else {
            "posix"
        };
        self.binary_rel
            .iter()
            .find(|(k, _)| *k == prefix)
            .map(|(_, rel)| (*rel).to_string())
    }

    /// The environment diff this package contributes (upstream `Package.env` +
    /// the Git/Chromium overrides), with paths under `store_root`.
    pub fn env(&self, entry: &std::path::Path, target: &str) -> BTreeMap<String, Vec<String>> {
        let mut diff: BTreeMap<String, Vec<String>> = BTreeMap::new();
        match self.kind {
            Kind::Chromium => {
                // PLAYWRIGHT_BROWSERS_PATH points at the entry's parent (the
                // browsers root), not the entry itself.
                if let Some(parent) = entry.parent() {
                    diff.insert(
                        "PLAYWRIGHT_BROWSERS_PATH".to_string(),
                        vec![parent.to_string_lossy().into_owned()],
                    );
                }
            }
            _ => {
                if self.on_path
                    && let Some(rel) = self.binary_rel(target)
                    && let Some(dir) = entry.join(&rel).parent()
                {
                    diff.insert("PATH".to_string(), vec![dir.to_string_lossy().into_owned()]);
                }
            }
        }
        // Git ships both cmd/ (shims) and usr/bin (the real tools).
        if self.name == "git" {
            diff.entry("PATH".to_string()).or_default();
            let dirs = diff.get_mut("PATH").unwrap();
            for sub in ["cmd", "usr/bin"] {
                let dir = entry.join(sub);
                if !dirs.iter().any(|d| std::path::Path::new(d) == dir) {
                    dirs.push(dir.to_string_lossy().into_owned());
                }
            }
        }
        diff
    }
}

/// The built-in catalog (upstream `pm/packages.py` + `security_packages.py`).
pub const PACKAGES: &[PackageMeta] = &[
    PackageMeta {
        name: "bws",
        kind: Kind::Binary,
        optional: true,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: true,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("posix", "bws"), ("win32", "bws.exe")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "chromium",
        kind: Kind::Chromium,
        optional: true,
        on_path: false,
        is_default: true,
        internal: false,
        flatten: false,
        probe_version: false,
        probe_args: &[],
        deps: &[],
        binary_rel: &[
            ("win32", "chrome-win64/chrome.exe"),
            ("posix", "chrome-linux/chrome"),
        ],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "cua-driver",
        kind: Kind::Binary,
        optional: true,
        on_path: true,
        is_default: true,
        internal: false,
        flatten: true,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[
            ("darwin-arm64", "CuaDriver.app/Contents/MacOS/cua-driver"),
            ("darwin-x64", "CuaDriver.app/Contents/MacOS/cua-driver"),
            ("win32", "cua-driver.exe"),
            ("posix", "cua-driver"),
        ],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "dmgbuild",
        kind: Kind::Binary,
        optional: false,
        on_path: false,
        is_default: false,
        internal: true,
        flatten: false,
        probe_version: false,
        probe_args: &[],
        deps: &[],
        binary_rel: &[("posix", "dmgbuild")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "ffmpeg",
        kind: Kind::Binary,
        optional: false,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: true,
        probe_version: true,
        probe_args: &["-version"],
        deps: &[],
        binary_rel: &[
            ("win32", "bin/ffmpeg.exe"),
            ("linux-x64", "bin/ffmpeg"),
            ("linux-arm64", "bin/ffmpeg"),
            ("posix", "ffmpeg"),
        ],
        main_bin_rel: None,
        deb_package: Some("ffmpeg"),
    },
    PackageMeta {
        name: "gh",
        kind: Kind::Binary,
        optional: true,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: true,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "bin/gh.exe"), ("posix", "bin/gh")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "git",
        kind: Kind::Binary,
        optional: true,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "cmd/git.exe")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "llamacpp-cpu",
        kind: Kind::LlamaCpp,
        optional: true,
        on_path: false,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "llama-server.exe"), ("posix", "llama-server")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "llamacpp-cuda",
        kind: Kind::LlamaCpp,
        optional: true,
        on_path: false,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "llama-server.exe"), ("posix", "llama-server")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "llamacpp-hip",
        kind: Kind::LlamaCpp,
        optional: true,
        on_path: false,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "llama-server.exe"), ("posix", "llama-server")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "llamacpp-metal",
        kind: Kind::LlamaCpp,
        optional: true,
        on_path: false,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "llama-server.exe"), ("posix", "llama-server")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "llamacpp-vulkan",
        kind: Kind::LlamaCpp,
        optional: true,
        on_path: false,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "llama-server.exe"), ("posix", "llama-server")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "node",
        kind: Kind::Binary,
        optional: false,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: true,
        probe_version: true,
        probe_args: &["--version"],
        deps: &[],
        binary_rel: &[("win32", "node.exe"), ("posix", "bin/node")],
        main_bin_rel: Some("bin/node"),
        deb_package: Some("nodejs"),
    },
    PackageMeta {
        name: "npm",
        kind: Kind::Binary,
        optional: false,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: false,
        probe_args: &[],
        deps: &["node"],
        binary_rel: &[("win32", "npm.cmd"), ("posix", "bin/npm")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "python",
        kind: Kind::Binary,
        optional: true,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: true,
        probe_version: false,
        probe_args: &[],
        deps: &[],
        binary_rel: &[("win32", "python.exe"), ("posix", "bin/python3")],
        main_bin_rel: Some("bin/python3.14"),
        deb_package: Some("python"),
    },
    PackageMeta {
        name: "ripgrep",
        kind: Kind::Binary,
        optional: false,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: true,
        probe_version: true,
        probe_args: &["--version"],
        deps: &["python"],
        binary_rel: &[("win32", "rg.exe"), ("posix", "rg")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "termux-docker",
        kind: Kind::TermuxDocker,
        optional: true,
        on_path: false,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: false,
        probe_args: &[],
        deps: &[],
        binary_rel: &[],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "uv",
        kind: Kind::Binary,
        optional: false,
        on_path: false,
        is_default: false,
        internal: true,
        flatten: true,
        probe_version: true,
        probe_args: &["--version"],
        deps: &["python"],
        binary_rel: &[("win32", "uv.exe"), ("posix", "uv")],
        main_bin_rel: Some("bin/uv"),
        deb_package: Some("uv"),
    },
    PackageMeta {
        name: "venv",
        kind: Kind::Venv,
        optional: false,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: false,
        probe_version: false,
        probe_args: &[],
        deps: &["uv"],
        binary_rel: &[("win32", "Scripts/python.exe"), ("posix", "bin/python3")],
        main_bin_rel: None,
        deb_package: None,
    },
    PackageMeta {
        name: "whispercpp-cpu",
        kind: Kind::Binary,
        optional: true,
        on_path: true,
        is_default: false,
        internal: false,
        flatten: true,
        probe_version: true,
        probe_args: &["--help"],
        deps: &[],
        binary_rel: &[("win32-arm64", "whisper-cli.exe")],
        main_bin_rel: None,
        deb_package: None,
    },
];

/// Look up a built-in package by name.
pub fn resolve(name: &str) -> Option<&'static PackageMeta> {
    PACKAGES.iter().find(|p| p.name == name)
}

/// All catalog names (for `pm list` / validation).
pub fn all_names() -> Vec<&'static str> {
    PACKAGES.iter().map(|p| p.name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_every_locked_package() {
        // The upstream lock.json pins exactly these names (WP-1.5 golden set).
        let locked = [
            "bws",
            "chromium",
            "cua-driver",
            "dmgbuild",
            "ffmpeg",
            "gh",
            "git",
            "iron-proxy",
            "llamacpp-cpu",
            "llamacpp-cuda",
            "llamacpp-hip",
            "llamacpp-metal",
            "llamacpp-vulkan",
            "node",
            "npm",
            "python",
            "ripgrep",
            "termux-docker",
            "uv",
            "whispercpp-cpu",
        ];
        for name in locked {
            if name == "iron-proxy" {
                continue; // third-party plugin package, not a built-in (see plugins_state)
            }
            assert!(resolve(name).is_some(), "catalog missing {name}");
        }
    }

    #[test]
    fn binary_rel_resolves_exact_then_platform() {
        let git = resolve("git").unwrap();
        assert_eq!(git.binary_rel("win32-x64").as_deref(), Some("cmd/git.exe"));
        let node = resolve("node").unwrap();
        assert_eq!(
            node.binary_rel("linux-arm64-musl").as_deref(),
            Some("bin/node")
        );
        assert_eq!(node.binary_rel("darwin-arm64").as_deref(), Some("bin/node"));
    }

    #[test]
    fn deps_are_declared() {
        assert_eq!(resolve("npm").unwrap().deps, ["node"]);
        assert_eq!(resolve("uv").unwrap().deps, ["python"]);
        assert_eq!(resolve("venv").unwrap().deps, ["uv"]);
    }
}
