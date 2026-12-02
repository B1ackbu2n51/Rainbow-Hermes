//! Machine-wide byte store: download, verify, extract, publish atomically.
//! Port of upstream `pm/store.py` (target table, `Store`, `tree_digest`,
//! archive extraction with containment).

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Every target PM can pin artifacts for (upstream `ALL_TARGETS`).
pub const ALL_TARGETS: [&str; 9] = [
    "win32-x64",
    "win32-arm64",
    "linux-x64",
    "linux-arm64",
    "linux-x64-musl",
    "linux-arm64-musl",
    "linux-arm64-bionic",
    "darwin-x64",
    "darwin-arm64",
];

/// Pure, testable target-triple resolver from host environment facts.
///
/// Recognizes Windows (x64/arm64, WOW64-aware), macOS (x64/arm64), Termux/Android
/// (`linux-arm64-bionic`), musl Linux (`linux-{arch}-musl`), and glibc Linux (`linux-{arch}`).
pub fn detect_target_from_facts(
    os: &str,
    arch: &str,
    processor_arch: Option<&str>,
    termux_version: Option<&str>,
    prefix: Option<&str>,
    has_bionic_linker: bool,
    has_musl_loader: bool,
) -> String {
    let os_lower = os.trim().to_ascii_lowercase();
    let arch_lower = arch.trim().to_ascii_lowercase();

    if os_lower == "windows" {
        let proc_lower = processor_arch.map(|v| v.trim().to_ascii_lowercase());
        return match proc_lower.as_deref() {
            Some("arm64") | Some("aarch64") => "win32-arm64".to_string(),
            _ if arch_lower == "aarch64" || arch_lower == "arm64" => "win32-arm64".to_string(),
            _ => "win32-x64".to_string(),
        };
    }

    let norm_arch = match arch_lower.as_str() {
        "aarch64" | "arm64" => "arm64",
        "x86_64" | "amd64" | "x64" => "x64",
        other => return format!("unsupported-architecture-{other}"),
    };

    if os_lower == "macos" || os_lower == "darwin" {
        return format!("darwin-{norm_arch}");
    }

    let is_termux = termux_version.is_some_and(|v| !v.trim().is_empty())
        || prefix.is_some_and(|p| p.contains("com.termux"))
        || os_lower == "android"
        || has_bionic_linker;

    if is_termux {
        return format!("linux-{norm_arch}-bionic");
    }

    if has_musl_loader {
        return format!("linux-{norm_arch}-musl");
    }

    format!("linux-{norm_arch}")
}

/// The target triple of this machine (upstream `current_target`).
pub fn current_target() -> String {
    let processor_arch = std::env::var("PROCESSOR_ARCHITECTURE").ok();
    let termux_version = std::env::var("TERMUX_VERSION").ok();
    let prefix = std::env::var("PREFIX").ok();

    let (has_bionic_linker, has_musl_loader) = if cfg!(any(target_os = "linux", target_os = "android")) {
        let bionic = Path::new("/system/bin/linker64").exists()
            || Path::new("/system/bin/linker").exists();
        let musl = Path::new("/lib/ld-musl-x86_64.so.1").exists()
            || Path::new("/lib/ld-musl-aarch64.so.1").exists();
        (bionic, musl)
    } else {
        (false, false)
    };

    detect_target_from_facts(
        std::env::consts::OS,
        std::env::consts::ARCH,
        processor_arch.as_deref(),
        termux_version.as_deref(),
        prefix.as_deref(),
        has_bionic_linker,
        has_musl_loader,
    )
}

/// sha256 hex of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Streaming sha256 of a file.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Deterministic sha256 over a directory tree (upstream `tree_digest`): walk
/// every file, sort by posix relpath, hash `relpath\0<content>` per entry. No
/// mtimes, no mode bits. Symlinks contribute their LINK TARGET TEXT. Directory
/// symlinks are not followed. `__pycache__` directories are skipped (runtime
/// state, not package bytes).
pub fn tree_digest(root: &Path) -> std::io::Result<String> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    walk_tree(root, root, 0, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut digest = Sha256::new();
    for (rel, path) in &files {
        digest.update(rel.as_bytes());
        digest.update([0u8]);
        match fs::symlink_metadata(path)? {
            m if m.file_type().is_symlink() => {
                let target = fs::read_link(path).unwrap_or_default();
                digest.update(target.to_string_lossy().as_bytes());
            }
            _ => {
                let mut file = fs::File::open(path)?;
                let mut buf = vec![0u8; 1024 * 1024];
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    digest.update(&buf[..n]);
                }
            }
        }
    }
    Ok(hex::encode(digest.finalize()))
}

const MAX_DEPTH: usize = 32;

fn walk_tree(
    root: &Path,
    dir: &Path,
    depth: usize,
    files: &mut Vec<(String, PathBuf)>,
) -> std::io::Result<()> {
    if depth >= MAX_DEPTH {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            files.push((rel, path)); // link target text is the data; never follow
        } else if meta.is_dir() {
            let name = entry.file_name();
            if name.to_string_lossy() != "__pycache__" {
                walk_tree(root, &path, depth + 1, files)?;
            }
        } else {
            files.push((rel, path));
        }
    }
    Ok(())
}

/// Extract an archive into `dest` (emptied first). Supported: `.zip`,
/// `.tar.gz`/`.tgz`, `.tar.xz`, plain `.tar`. Containment policy mirrors the
/// upstream 'data' filter: absolute paths and `..` traversal are refused.
pub fn extract(archive: &Path, dest: &Path) -> std::io::Result<()> {
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest)?;
    let name = archive
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_lowercase();
    if name.ends_with(".zip") {
        extract_zip(archive, dest)
    } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let file = fs::File::open(archive)?;
        let decoder = flate2::read::GzDecoder::new(file);
        extract_tar_stream(decoder, dest)
    } else if name.ends_with(".tar.xz") || name.ends_with(".txz") {
        let file = fs::File::open(archive)?;
        let decoder = xz2::read::XzDecoder::new(file);
        extract_tar_stream(decoder, dest)
    } else if name.ends_with(".tar") {
        let file = fs::File::open(archive)?;
        extract_tar_stream(file, dest)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unsupported archive: {}", archive.display()),
        ))
    }
}

fn safe_member_path(dest: &Path, name: &str) -> Option<PathBuf> {
    let trimmed = name.trim_start_matches("./").trim_start_matches(".\\");
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    // Reject Windows drive-relative paths like `C:foo` and any absolute/parent components.
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::ParentDir => return None,
            _ => {}
        }
    }
    if Path::new(trimmed).is_absolute() || trimmed.contains(':') {
        return None;
    }
    let target = dest.join(trimmed);
    match target.canonicalize_ok(dest) {
        Ok(()) => Some(target),
        Err(_) => None,
    }
}

/// Checks every component from `root` down to `target` (inclusive) with `fs::symlink_metadata`
/// (`lstat`) and refuses if any ancestor OR `target` itself is already a symlink (including a
/// dangling symlink, which `fs::File::create` would otherwise follow outside `root`).
fn ensure_no_symlink_in_path(target: &Path, root: &Path) -> std::io::Result<()> {
    let rel = target.strip_prefix(root).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("path escapes archive root: {}", target.display()),
        )
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => cur.push(seg),
            std::path::Component::CurDir => continue,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid relative component in: {}", target.display()),
                ));
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("symlink escape blocked at: {}", cur.display()),
            ));
        }
    }
    Ok(())
}

/// Validates a relative symlink target `link_target` placed at `link_path` inside `dest`:
/// 1. Rejects absolute/colon/prefix components and any `..` escaping `dest`.
/// 2. Rejects chained symlinks: every intermediate or final component resolved from `dest`
///    is checked against both `fs::symlink_metadata` on disk and `planned_symlinks` (all
///    symlinks declared anywhere in the archive, regardless of archive order).
fn validate_symlink_target_on_disk(
    dest: &Path,
    link_path: &Path,
    link_target: &str,
    planned_symlinks: &std::collections::HashSet<PathBuf>,
) -> std::io::Result<()> {
    if link_target.is_empty() || link_target.contains(':') || link_target.contains('\0') || Path::new(link_target).is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid or absolute symlink target: {link_target}"),
        ));
    }
    let rel_parent = link_path
        .parent()
        .unwrap_or(dest)
        .strip_prefix(dest)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "symlink outside dest"))?;

    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in rel_parent.components() {
        match comp {
            std::path::Component::Normal(s) => stack.push(s.to_os_string()),
            std::path::Component::CurDir => {}
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "unsafe symlink parent component",
                ));
            }
        }
    }

    let check_stack = |st: &[std::ffi::OsString]| -> std::io::Result<()> {
        let mut disk_cur = dest.to_path_buf();
        for part in st {
            disk_cur.push(part);
            if planned_symlinks.contains(&disk_cur) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("chained symlink in archive refused: {}", disk_cur.display()),
                ));
            }
            if let Ok(meta) = fs::symlink_metadata(&disk_cur)
                && meta.file_type().is_symlink()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("symlink along target path refused: {}", disk_cur.display()),
                ));
            }
        }
        Ok(())
    };

    check_stack(&stack)?;
    for comp in Path::new(link_target).components() {
        match comp {
            std::path::Component::Normal(s) => {
                stack.push(s.to_os_string());
                check_stack(&stack)?;
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("escaping relative symlink in archive: {} -> {link_target}", link_path.display()),
                    ));
                }
                check_stack(&stack)?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsafe prefix/root in symlink target: {link_target}"),
                ));
            }
        }
    }
    Ok(())
}

fn normalize_relative_join(rel_parent: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains(':') {
        return None;
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in rel_parent.components() {
        match comp {
            std::path::Component::Normal(s) => stack.push(s.to_os_string()),
            std::path::Component::CurDir => {}
            std::path::Component::RootDir
            | std::path::Component::Prefix(_)
            | std::path::Component::ParentDir => return None,
        }
    }
    for comp in Path::new(rel).components() {
        match comp {
            std::path::Component::Normal(s) => stack.push(s.to_os_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                stack.pop()?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    let mut out = PathBuf::new();
    for part in stack {
        out.push(part);
    }
    Some(out)
}

trait CanonicalCheck {
    fn canonicalize_ok(&self, root: &Path) -> std::io::Result<()>;
}
impl<P: AsRef<Path>> CanonicalCheck for P {
    /// Verify `self` (possibly not yet existing) stays inside `root`.
    fn canonicalize_ok(&self, root: &Path) -> std::io::Result<()> {
        let path = self.as_ref();
        // Walk up to the nearest existing ancestor and check containment.
        let mut cur = path;
        while !cur.exists() {
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => return Err(std::io::ErrorKind::InvalidInput.into()),
            }
        }
        let real_root = root.canonicalize()?;
        let real_cur = cur.canonicalize()?;
        if !real_cur.starts_with(&real_root) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        // Any remaining `..` component in the not-yet-existing tail escapes.
        for comp in path.components() {
            if let std::path::Component::ParentDir = comp {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
        }
        Ok(())
    }
}

const MAX_ARCHIVE_EXTRACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn extract_tar_stream<R: Read>(stream: R, dest: &Path) -> std::io::Result<()> {
    let mut archive = tar::Archive::new(stream);
    let mut total_bytes: u64 = 0;
    let mut deferred_symlinks: Vec<(String, PathBuf, String)> = Vec::new();

    for entry in archive.entries()? {
        let entry = entry?;
        let name = entry.path()?.to_string_lossy().to_string();
        let Some(target) = safe_member_path(dest, &name) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsafe archive member: {name}"),
            ));
        };
        ensure_no_symlink_in_path(&target, dest)?;
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.header().entry_type().is_hard_link() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("hardlink in archive refused: {name}"),
            ));
        } else if entry.header().entry_type().is_symlink() {
            let Some(link_target_cow) = entry.link_name()? else {
                continue;
            };
            let link_target = link_target_cow.to_string_lossy().to_string();
            if Path::new(&link_target).is_absolute() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("absolute symlink in archive: {name}"),
                ));
            }
            let rel_parent = target
                .parent()
                .unwrap_or(dest)
                .strip_prefix(dest)
                .unwrap_or(Path::new(""));
            if normalize_relative_join(rel_parent, &link_target).is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("escaping relative symlink in archive: {name} -> {link_target}"),
                ));
            }
            deferred_symlinks.push((name, target, link_target));
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            ensure_no_symlink_in_path(&target, dest)?;
            let mut out = fs::File::create(&target)?;
            let remaining = MAX_ARCHIVE_EXTRACT_BYTES.saturating_sub(total_bytes);
            let mut limited = entry.take(remaining.saturating_add(1));
            let written = std::io::copy(&mut limited, &mut out)?;
            total_bytes = total_bytes.saturating_add(written);
            if total_bytes > MAX_ARCHIVE_EXTRACT_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "archive exceeds extraction size limit",
                ));
            }
        }
    }

    if !deferred_symlinks.is_empty() {
        let planned_set: std::collections::HashSet<PathBuf> = deferred_symlinks
            .iter()
            .map(|(_, p, _)| p.clone())
            .collect();
        let real_dest = dest.canonicalize()?;
        for (name, target, link_target) in deferred_symlinks {
            ensure_no_symlink_in_path(&target, dest)?;
            if fs::symlink_metadata(&target).is_ok() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("archive symlink collides with existing member: {name}"),
                ));
            }
            validate_symlink_target_on_disk(dest, &target, &link_target, &planned_set)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
                ensure_no_symlink_in_path(&target, dest)?;
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &target)?;
                if target.exists() {
                    let resolved = target.canonicalize()?;
                    if !resolved.starts_with(&real_dest) {
                        let _ = fs::remove_file(&target);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("resolved symlink escapes destination: {name}"),
                        ));
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = &real_dest;
                // Windows: symlinks need privileges; write the target text as a stub.
                fs::write(&target, &link_target)?;
            }
        }
    }
    Ok(())
}

fn extract_zip(archive: &Path, dest: &Path) -> std::io::Result<()> {
    let file = fs::File::open(archive)?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut total_bytes: u64 = 0;
    for i in 0..zip.len() {
        let entry = zip
            .by_index(i)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let name = entry
            .name()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
            .into_owned();
        if entry.is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("symlink entry in zip archive refused: {name}"),
            ));
        }
        let Some(target) = safe_member_path(dest, &name) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsafe archive member: {name}"),
            ));
        };
        ensure_no_symlink_in_path(&target, dest)?;
        if entry.is_dir() {
            fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            ensure_no_symlink_in_path(&target, dest)?;
            let mut out = fs::File::create(&target)?;
            let remaining = MAX_ARCHIVE_EXTRACT_BYTES.saturating_sub(total_bytes);
            let mut limited = entry.take(remaining.saturating_add(1));
            let written = std::io::copy(&mut limited, &mut out)?;
            total_bytes = total_bytes.saturating_add(written);
            if total_bytes > MAX_ARCHIVE_EXTRACT_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "zip exceeds extraction size limit",
                ));
            }
        }
    }
    Ok(())
}

/// Hoist a lone top-level dir's contents unless it IS the layout (bin/, cmd/,
/// lib/...). Refuses on name collisions.
pub fn flatten_single_dir(dest: &Path) -> std::io::Result<()> {
    let keep = ["bin", "cmd", "lib", "libexec", "share", "etc", "usr"];
    let mut entries: Vec<PathBuf> = fs::read_dir(dest)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    if entries.len() != 1
        || !entries[0].is_dir()
        || keep.contains(
            &entries[0]
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(""),
        )
    {
        return Ok(());
    }
    let inner = entries.remove(0);
    for item in fs::read_dir(&inner)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
    {
        let file_name = item.file_name().ok_or_else(|| {
            std::io::Error::other(format!("flatten entry has no file name: {}", item.display()))
        })?;
        let target = dest.join(file_name);
        if target.exists() {
            return Ok(()); // collision: leave the layout as-is
        }
        fs::rename(&item, &target)?;
    }
    fs::remove_dir(&inner)
}

/// Move src's tree into dst, keeping both layouts. A file present in both is
/// unresolvable — two archives disagreeing about one file fails loudly.
pub fn merge_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    for entry in walkdir::WalkDir::new(src)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(src)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let target = dst.join(rel);
        if target.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("archives disagree about {}", rel.display()),
            ));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(path, target)?;
    }
    Ok(())
}

/// One directory of immutable published entries plus a scratch area. Hash-keyed
/// archives survive failed installs; publication releases them.
pub struct Store {
    pub root: PathBuf,
}

impl Store {
    pub fn new<P: AsRef<Path>>(root: P) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    pub fn entry(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub fn published(&self, name: &str) -> bool {
        self.entry(name).is_dir()
    }

    /// A disposable scratch dir under the store root (`.staging-…`).
    pub fn scratch(&self) -> std::io::Result<tempfile::TempDir> {
        fs::create_dir_all(&self.root)?;
        tempfile::Builder::new()
            .prefix(".staging-")
            .tempdir_in(&self.root)
    }

    /// Atomic rename into place, retried for Windows file-lock holds. A
    /// concurrent winner's entry is kept.
    pub fn publish(&self, staged: &Path, name: &str) -> std::io::Result<PathBuf> {
        let target = self.entry(name);
        if target.is_dir() {
            return Ok(target);
        }
        let mut delay = Duration::from_millis(500);
        for attempt in 0..5 {
            match fs::rename(staged, &target) {
                Ok(()) => return Ok(target),
                Err(_) if target.is_dir() => return Ok(target),
                Err(e) => {
                    std::thread::sleep(delay);
                    delay *= 2;
                    let last = e;
                    if attempt == 4 {
                        return Err(last);
                    }
                }
            }
        }
        fs::rename(staged, &target)?;
        Ok(target)
    }

    /// Serialize writers using the same advisory lock as runtime publication.
    /// SEAM: std has no cross-process advisory locks on Windows without extra
    /// crates; this is a best-effort sidecar (creation + touch), and callers
    /// that need hard serialization should hold their own process-level guard.
    pub fn install_lock(&self) -> InstallLock {
        fs::create_dir_all(&self.root).ok();
        let lock_path = self.root.join(".install.lock");
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&lock_path)
        {
            use std::io::Write;
            let _ = writeln!(f, "{}", std::process::id());
        }
        InstallLock { path: lock_path }
    }

    /// Fetch a pinned plan (list of `{"url","sha256"}` artifacts) with one
    /// aggregate progress stream. Completed archives enter the cache even if a
    /// later source fails. Returns the published archive paths in order.
    pub fn fetch_many(
        &self,
        artifacts: &[BTreeMap<String, serde_json::Value>],
        scratch: &Path,
        progress: Option<&mut dyn FnMut(u64, u64)>,
    ) -> Result<Vec<PathBuf>, crate::downloader::DownloadError> {
        use crate::artifact_mirror::pinned_source;

        let mut sources = Vec::new();
        for artifact in artifacts {
            let url = artifact
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let digest = artifact
                .get("sha256")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if url.is_empty() || digest.is_empty() {
                return Err(crate::downloader::DownloadError::Other(format!(
                    "artifact without url/sha256: {url}"
                )));
            }
            let entry_name = format!("fetch-{digest}");
            let entry = self.entry(&entry_name);
            // A cached archive (exactly one file) is reused as the destination.
            let destination = match fs::read_dir(&entry).ok().map(|mut d| {
                let first = d.next();
                (
                    first.is_some(),
                    first.and_then(|e| e.ok()).map(|e| e.path()),
                )
            }) {
                Some((true, Some(p))) if p.is_file() => p,
                _ => {
                    let _ = fs::remove_dir_all(&entry);
                    let raw_seg = url.split(['?', '#']).next().unwrap_or(&url);
                    let raw_name = raw_seg.rsplit('/').next().unwrap_or("artifact").trim();
                    let safe_name: String = raw_name
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let fname = if safe_name.is_empty() || safe_name == "." || safe_name == ".." {
                        "artifact".to_string()
                    } else {
                        safe_name
                    };
                    scratch.join(entry_name).join(fname)
                }
            };
            sources.push(pinned_source(&url, destination, &digest));
        }

        let partials = self.partials_dir();
        crate::downloader::run_sources(&sources, &partials, progress)?;

        // Only finalized, hash-verified files can exist at these paths.
        let mut published = Vec::new();
        for source in &sources {
            if source.dest.starts_with(scratch) && source.dest.is_file() {
                let parent = source.dest.parent().ok_or_else(|| {
                    crate::downloader::DownloadError::Other(format!(
                        "download destination has no parent directory: {}",
                        source.dest.display()
                    ))
                })?;
                self.publish(
                    parent,
                    &format!("fetch-{}", source.sha256),
                )
                .map_err(|e| crate::downloader::DownloadError::Other(e.to_string()))?;
            }
            published.push(
                self.entry(&format!("fetch-{}", source.sha256))
                    .join(source.dest.file_name().unwrap_or_default()),
            );
        }
        Ok(published)
    }

    fn partials_dir(&self) -> PathBuf {
        crate::paths::partials_root()
    }
}

/// RAII guard for `Store::install_lock` (best-effort advisory sidecar).
pub struct InstallLock {
    path: PathBuf,
}
impl Drop for InstallLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Collect expired partials from the managed partials area (upstream
/// `pm.download_state.collect_partials`): `.part`/`.ranges` pairs untouched for
/// more than 7 days are removed. Returns the number of files removed.
pub fn collect_expired_partials(partials_dir: &Path, now: std::time::SystemTime) -> u64 {
    let Ok(entries) = fs::read_dir(partials_dir) else {
        return 0;
    };
    let mut removed = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_partial = name.to_string_lossy().ends_with(".part")
            || name.to_string_lossy().ends_with(".ranges");
        if !is_partial {
            continue;
        }
        let modified = entry.metadata().and_then(|m| m.modified()).ok();
        let expired = matches!(
            modified.and_then(|t| now.duration_since(t).ok()),
            Some(d) if d > Duration::from_secs(7 * 24 * 3600)
        );
        if expired && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as IoWrite;

    #[test]
    fn current_target_is_a_known_triple_on_this_host() {
        let target = current_target();
        assert!(ALL_TARGETS.contains(&target.as_str()), "got {target}");
    }

    #[test]
    fn tree_digest_is_deterministic_and_skips_pycache() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("a.txt"), b"alpha").unwrap();
        fs::write(dir.path().join("sub/b.txt"), b"beta").unwrap();
        let d1 = tree_digest(dir.path()).unwrap();
        // __pycache__ must not change the digest.
        fs::create_dir_all(dir.path().join("__pycache__")).unwrap();
        fs::write(dir.path().join("__pycache__/a.pyc"), b"compiled").unwrap();
        let d2 = tree_digest(dir.path()).unwrap();
        assert_eq!(d1, d2);
        // A byte change must.
        fs::write(dir.path().join("a.txt"), b"ALPHA").unwrap();
        assert_ne!(d1, tree_digest(dir.path()).unwrap());
    }

    #[test]
    fn extract_zip_and_flatten() {
        let dir = tempfile::tempdir().unwrap();
        // Build a zip with a single top-level dir.
        let zip_path = dir.path().join("tool.zip");
        {
            let file = fs::File::create(&zip_path).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file(
                "tool-1.0/bin/tool",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            IoWrite::write_all(&mut zip, b"binary-bytes").unwrap();
            zip.finish().unwrap();
        }
        let dest = dir.path().join("out");
        extract(&zip_path, &dest).unwrap();
        assert!(dest.join("tool-1.0/bin/tool").is_file());
        flatten_single_dir(&dest).unwrap();
        assert!(
            dest.join("bin/tool").is_file(),
            "lone top-level dir hoisted"
        );

        // Path traversal is refused.
        let evil = dir.path().join("evil.zip");
        {
            let file = fs::File::create(&evil).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("../escape.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            IoWrite::write_all(&mut zip, b"x").unwrap();
            zip.finish().unwrap();
        }
        assert!(extract(&evil, &dir.path().join("out2")).is_err());
    }

    #[test]
    fn extract_tar_gz() {
        let dir = tempfile::tempdir().unwrap();
        // Build a tar.gz in memory.
        let tar_path = dir.path().join("tool.tar");
        {
            let file = fs::File::create(&tar_path).unwrap();
            let mut builder = tar::Builder::new(file);
            let data = b"hello-tar";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "tool-2.0/bin/tool", &data[..])
                .unwrap();
            builder.into_inner().unwrap();
        }
        let gz_path = dir.path().join("tool.tar.gz");
        {
            let output = fs::File::create(&gz_path).unwrap();
            IoWrite::write_all(
                &mut flate2::write::GzEncoder::new(output, flate2::Compression::default()),
                &std::fs::read(tar_path).unwrap(),
            )
            .unwrap();
        }
        let dest = dir.path().join("out");
        extract(&gz_path, &dest).unwrap();
        assert_eq!(
            fs::read_to_string(dest.join("tool-2.0/bin/tool")).unwrap(),
            "hello-tar"
        );
    }

    #[test]
    fn store_publish_and_gc_partials() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let staged = dir.path().join("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("x.bin"), b"x").unwrap();
        let published = store.publish(&staged, "tool-1.0-win32-x64").unwrap();
        assert!(published.is_dir());

        // Expired partials are collected; fresh ones survive. Ages are made
        // relative by choosing the `now` reference: old.part is written first,
        // so at now = fresh_mtime + 7d - 1s it is just past the 7-day cutoff.
        let partials = dir.path().join("partials");
        fs::create_dir_all(&partials).unwrap();
        let old = partials.join("abc.part");
        fs::write(&old, b"partial").unwrap();
        std::thread::sleep(Duration::from_secs(2));
        let fresh = partials.join("def.part");
        fs::write(&fresh, b"partial").unwrap();
        let fresh_mtime = fs::metadata(&fresh).and_then(|m| m.modified()).unwrap();
        let now = fresh_mtime + Duration::from_secs(7 * 24 * 3600 - 1);
        assert_eq!(collect_expired_partials(&partials, now), 1);
        assert!(!old.exists());
        assert!(fresh.exists());
    }

    #[test]
    fn merge_tree_conflict_fails_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::create_dir_all(src.join("lib")).unwrap();
        fs::create_dir_all(dst.join("lib")).unwrap();
        fs::write(src.join("lib/a.so"), b"a").unwrap();
        fs::write(dst.join("lib/b.so"), b"b").unwrap();
        merge_tree(&src, &dst).unwrap();
        assert!(dst.join("lib/a.so").is_file());

        fs::write(src.join("lib/b.so"), b"conflict").unwrap();
        assert!(
            merge_tree(&src, &dst).is_err(),
            "two archives disagreeing about one file must fail"
        );
    }

    #[test]
    fn safe_member_path_and_symlink_escape_guards() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("extract");
        fs::create_dir_all(&dest).unwrap();

        assert!(safe_member_path(&dest, "bin/tool").is_some());
        assert!(safe_member_path(&dest, "../outside").is_none());
        assert!(safe_member_path(&dest, "/etc/passwd").is_none());
        assert!(safe_member_path(&dest, "C:drive_rel").is_none());
        assert!(safe_member_path(&dest, "bad\0name").is_none());

        assert!(normalize_relative_join(Path::new("sub/bin"), "../lib").is_some());
        assert!(normalize_relative_join(Path::new("sub"), "../../outside").is_none());
        assert!(normalize_relative_join(Path::new("sub"), "/abs/target").is_none());

        // Tar entry attempting to extract outside via parent traversal must fail.
        let tar_path = dir.path().join("bad.tar");
        {
            let f = fs::File::create(&tar_path).unwrap();
            let mut b = tar::Builder::new(f);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(4);
            hdr.set_entry_type(tar::EntryType::Link);
            hdr.set_link_name("etc/passwd").unwrap();
            hdr.set_cksum();
            let data: &[u8] = &[];
            b.append_data(&mut hdr, "hardlink_out", data).unwrap();
            b.finish().unwrap();
        }
        let err = extract(&tar_path, &dir.path().join("out_bad")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn chained_symlink_escape_and_symlink_collision_are_blocked_cross_platform() {
        let dir = tempfile::tempdir().unwrap();
        let outside_victim = dir.path().join("outside_victim.txt");
        fs::write(&outside_victim, b"untouched").unwrap();

        // 1) Chained symlink escape: `d/b -> ..` + `d/a -> b/../outside_victim.txt` + regular file `d/a`
        let chained_tar = dir.path().join("chained.tar");
        {
            let f = fs::File::create(&chained_tar).unwrap();
            let mut b = tar::Builder::new(f);

            let mut h_dir = tar::Header::new_gnu();
            h_dir.set_size(0);
            h_dir.set_entry_type(tar::EntryType::Directory);
            h_dir.set_mode(0o755);
            h_dir.set_cksum();
            b.append_data(&mut h_dir, "d/", &[][..]).unwrap();

            let mut h_s1 = tar::Header::new_gnu();
            h_s1.set_size(0);
            h_s1.set_entry_type(tar::EntryType::Symlink);
            h_s1.set_link_name("..").unwrap();
            h_s1.set_mode(0o777);
            h_s1.set_cksum();
            b.append_data(&mut h_s1, "d/b", &[][..]).unwrap();

            let mut h_s2 = tar::Header::new_gnu();
            h_s2.set_size(0);
            h_s2.set_entry_type(tar::EntryType::Symlink);
            h_s2.set_link_name("b/../outside_victim.txt").unwrap();
            h_s2.set_mode(0o777);
            h_s2.set_cksum();
            b.append_data(&mut h_s2, "d/a", &[][..]).unwrap();

            b.finish().unwrap();
        }
        let err = extract(&chained_tar, &dir.path().join("extract_chained")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_to_string(&outside_victim).unwrap(), "untouched");

        // 2) Reverse-order chained symlinks (`d/a -> b/file` BEFORE `d/b -> ..`) must ALSO be rejected!
        let rev_tar = dir.path().join("rev_chained.tar");
        {
            let f = fs::File::create(&rev_tar).unwrap();
            let mut b = tar::Builder::new(f);

            let mut h_s1 = tar::Header::new_gnu();
            h_s1.set_size(0);
            h_s1.set_entry_type(tar::EntryType::Symlink);
            h_s1.set_link_name("b/something").unwrap();
            h_s1.set_mode(0o777);
            h_s1.set_cksum();
            b.append_data(&mut h_s1, "d/a", &[][..]).unwrap();

            let mut h_s2 = tar::Header::new_gnu();
            h_s2.set_size(0);
            h_s2.set_entry_type(tar::EntryType::Symlink);
            h_s2.set_link_name("..").unwrap();
            h_s2.set_mode(0o777);
            h_s2.set_cksum();
            b.append_data(&mut h_s2, "d/b", &[][..]).unwrap();

            b.finish().unwrap();
        }
        let rev_err = extract(&rev_tar, &dir.path().join("extract_rev")).unwrap_err();
        assert_eq!(rev_err.kind(), std::io::ErrorKind::InvalidInput);

        // 3) Symlink colliding with regular file in the same archive (dangling symlink overwrite attempt)
        let collide_tar = dir.path().join("collide.tar");
        {
            let f = fs::File::create(&collide_tar).unwrap();
            let mut b = tar::Builder::new(f);

            let mut h_sym = tar::Header::new_gnu();
            h_sym.set_size(0);
            h_sym.set_entry_type(tar::EntryType::Symlink);
            h_sym.set_link_name("sub/target").unwrap();
            h_sym.set_mode(0o777);
            h_sym.set_cksum();
            b.append_data(&mut h_sym, "bin_link", &[][..]).unwrap();

            let mut h_file = tar::Header::new_gnu();
            let payload = b"overwritten";
            h_file.set_size(payload.len() as u64);
            h_file.set_entry_type(tar::EntryType::Regular);
            h_file.set_mode(0o644);
            h_file.set_cksum();
            b.append_data(&mut h_file, "bin_link", &payload[..]).unwrap();

            b.finish().unwrap();
        }
        let col_err = extract(&collide_tar, &dir.path().join("extract_collide")).unwrap_err();
        assert_eq!(col_err.kind(), std::io::ErrorKind::InvalidInput);

        // 4) Benign intra-archive single-hop symlink to regular file still succeeds!
        let ok_tar = dir.path().join("ok_sym.tar");
        {
            let f = fs::File::create(&ok_tar).unwrap();
            let mut b = tar::Builder::new(f);

            let mut h_file = tar::Header::new_gnu();
            let payload = b"real-binary";
            h_file.set_size(payload.len() as u64);
            h_file.set_entry_type(tar::EntryType::Regular);
            h_file.set_mode(0o755);
            h_file.set_cksum();
            b.append_data(&mut h_file, "bin/tool-real", &payload[..]).unwrap();

            let mut h_sym = tar::Header::new_gnu();
            h_sym.set_size(0);
            h_sym.set_entry_type(tar::EntryType::Symlink);
            h_sym.set_link_name("tool-real").unwrap();
            h_sym.set_mode(0o777);
            h_sym.set_cksum();
            b.append_data(&mut h_sym, "bin/tool", &[][..]).unwrap();

            b.finish().unwrap();
        }
        let ok_dest = dir.path().join("extract_ok");
        extract(&ok_tar, &ok_dest).unwrap();
        assert!(ok_dest.join("bin/tool-real").exists());
        assert!(ok_dest.join("bin/tool").exists());
    }
}
