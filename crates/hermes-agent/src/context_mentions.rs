//! Guardrail-protected `@`-mention context parser & resolver (`@file:...`, `@git:status`, `@git:diff`).

use std::path::Path;
use std::process::Command;
use std::time::Duration;

const MAX_MENTIONS_PER_PROMPT: usize = 6;
const MAX_FILE_CHARS: usize = 12_000;
const MAX_GIT_CHARS: usize = 8_000;
const MAX_TOTAL_CHARS: usize = 24_000;
const GIT_CMD_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextMention {
    File(String),
    GitStatus,
    GitDiff,
}

fn clip_utf8(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    let mut out: String = raw.chars().take(max_chars).collect();
    out.push_str("\n…[gekürzt]");
    out
}

fn push_unique(out: &mut Vec<ContextMention>, item: ContextMention) {
    if out.len() < MAX_MENTIONS_PER_PROMPT && !out.contains(&item) {
        out.push(item);
    }
}

/// Extracts `@file:...`, `@git` / `@git:status`, and `@git:diff` / `@diff` tokens outside code fences and emails.
pub fn extract_mentions(prompt: &str) -> Vec<ContextMention> {
    let mut out = Vec::new();
    let mut in_fence = false;

    for line in prompt.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let chars: Vec<(usize, char)> = line.char_indices().collect();
        let mut i = 0;
        while i < chars.len() {
            let (byte_idx, ch) = chars[i];
            if ch == '@' {
                let valid_prefix = if i == 0 {
                    true
                } else {
                    let prev = chars[i - 1].1;
                    prev.is_whitespace() || matches!(prev, '(' | '[' | '{')
                };
                if valid_prefix {
                    let rest = &line[byte_idx..];
                    if let Some(after_quote) = rest.strip_prefix("@file:\"") {
                        if let Some(end_q) = after_quote.find('"') {
                            let path_str = after_quote[..end_q].trim();
                            if !path_str.is_empty() {
                                push_unique(&mut out, ContextMention::File(path_str.to_string()));
                            }
                            let advance_bytes = "@file:\"".len() + end_q + 1;
                            let target_byte = byte_idx + advance_bytes;
                            while i < chars.len() && chars[i].0 < target_byte {
                                i += 1;
                            }
                            continue;
                        }
                    } else {
                        let end_rel = rest
                            .find(|c: char| c.is_whitespace())
                            .unwrap_or(rest.len());
                        let mut tok = &rest[..end_rel];
                        tok = tok.trim_end_matches([',', ';', '.', '!', '?', ')', ']', '}']);
                        let lower = tok.to_ascii_lowercase();
                        if lower == "@git" || lower == "@git:status" {
                            push_unique(&mut out, ContextMention::GitStatus);
                        } else if lower == "@git:diff" || lower == "@diff" {
                            push_unique(&mut out, ContextMention::GitDiff);
                        } else if let Some(path_part) = tok.strip_prefix("@file:") {
                            let cleaned = path_part.trim().trim_matches('"');
                            if !cleaned.is_empty() {
                                push_unique(&mut out, ContextMention::File(cleaned.to_string()));
                            }
                        }
                        let target_byte = byte_idx + end_rel;
                        while i < chars.len() && chars[i].0 < target_byte {
                            i += 1;
                        }
                        continue;
                    }
                }
            }
            i += 1;
        }
    }

    out
}

fn run_git_cmd(base_dir: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(base_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("git konnte nicht gestartet werden: {e}"))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(GIT_CMD_TIMEOUT_SECS);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "git Zeitüberschreitung nach {}s",
                        GIT_CMD_TIMEOUT_SECS
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("git Statusprüfung fehlgeschlagen: {e}"));
            }
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("git Ausgabe konnte nicht gelesen werden: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        let trimmed = stdout.trim();
        Ok(if trimmed.is_empty() {
            "(keine Änderungen)".to_string()
        } else {
            trimmed.to_string()
        })
    } else {
        Err(stderr.trim().to_string())
    }
}

/// A-14: Async bounded `git` execution with 10s hard timeout and `kill_on_drop(true)`.
async fn run_git_cmd_async(base_dir: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(args)
        .current_dir(base_dir)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("git konnte nicht gestartet werden: {e}"))?;
    let out = match tokio::time::timeout(
        Duration::from_secs(GIT_CMD_TIMEOUT_SECS),
        child.wait_with_output(),
    )
    .await
    {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => return Err(format!("git Ausführung fehlgeschlagen: {e}")),
        Err(_) => {
            return Err(format!(
                "git Zeitüberschreitung nach {}s",
                GIT_CMD_TIMEOUT_SECS
            ));
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        let trimmed = stdout.trim();
        Ok(if trimmed.is_empty() {
            "(keine Änderungen)".to_string()
        } else {
            trimmed.to_string()
        })
    } else {
        Err(stderr.trim().to_string())
    }
}

/// Optionen zur Freigabe einzelner `@`-Mention-Kategorien (Toolset- & Policy-Gate).
#[derive(Debug, Clone, Copy)]
pub struct ResolveMentionsOptions {
    pub allow_files: bool,
    pub allow_git: bool,
}

impl Default for ResolveMentionsOptions {
    fn default() -> Self {
        Self {
            allow_files: true,
            allow_git: true,
        }
    }
}

const MAX_FILE_READ_BYTES: u64 = 256 * 1024;

fn read_file_bounded_utf8(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_FILE_READ_BYTES).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Resolves mentions under `GuardrailConfig` path blocking and secret redaction.
/// Returns `None` when no mentions exist; otherwise returns `(context_block, mention_labels)`.
pub fn resolve_mentions_block(
    prompt: &str,
    base_dir: &Path,
    guardrails: &hermes_tools::GuardrailConfig,
) -> Option<(String, Vec<String>)> {
    resolve_mentions_block_with_options(prompt, base_dir, guardrails, ResolveMentionsOptions::default())
}

/// Resolves mentions under `GuardrailConfig` and explicit toolset/policy gates.
pub fn resolve_mentions_block_with_options(
    prompt: &str,
    base_dir: &Path,
    guardrails: &hermes_tools::GuardrailConfig,
    opts: ResolveMentionsOptions,
) -> Option<(String, Vec<String>)> {
    let mentions = extract_mentions(prompt);
    if mentions.is_empty() {
        return None;
    }

    let mut sections = Vec::new();
    let mut labels = Vec::new();
    let mut total_chars = 0usize;

    for mention in mentions {
        if total_chars >= MAX_TOTAL_CHARS {
            break;
        }
        let remaining = MAX_TOTAL_CHARS - total_chars;
        let section = match mention {
            ContextMention::File(raw_path) => {
                if !opts.allow_files {
                    continue;
                }
                labels.push(format!("@file:{raw_path}"));
                let p = Path::new(&raw_path);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base_dir.join(p)
                };
                let resolved_str = resolved.to_string_lossy();
                if guardrails.path_blocked(&raw_path) || guardrails.path_blocked(&resolved_str) {
                    format!(
                        "### @file:{raw_path}\n[Blockiert durch Guardrails (permissions.blocked_paths): {raw_path}]\n"
                    )
                } else if let Err(reason) = guardrails.read_allowed_host(&resolved_str) {
                    format!(
                        "### @file:{raw_path}\n[Blockiert durch Sandbox ({reason}): {raw_path}]\n"
                    )
                } else {
                    match read_file_bounded_utf8(&resolved) {
                        Ok(raw) => {
                            let redacted = guardrails.redact_output(&raw);
                            let clipped = clip_utf8(&redacted, MAX_FILE_CHARS.min(remaining));
                            format!("### @file:{raw_path}\n```\n{clipped}\n```\n")
                        }
                        Err(e) => {
                            format!("### @file:{raw_path}\n[Datei nicht lesbar: {raw_path} ({e})]\n")
                        }
                    }
                }
            }
            ContextMention::GitStatus => {
                if !opts.allow_git {
                    continue;
                }
                labels.push("@git:status".to_string());
                match run_git_cmd(base_dir, &["status", "--short", "-b"]) {
                    Ok(txt) => {
                        let redacted = guardrails.redact_output(&txt);
                        let clipped = clip_utf8(&redacted, MAX_GIT_CHARS.min(remaining));
                        format!("### @git:status\n```\n{clipped}\n```\n")
                    }
                    Err(e) => format!("### @git:status\n[git status nicht verfügbar: {e}]\n"),
                }
            }
            ContextMention::GitDiff => {
                if !opts.allow_git {
                    continue;
                }
                labels.push("@git:diff".to_string());
                let stat = run_git_cmd(base_dir, &["diff", "--stat"]).unwrap_or_default();
                match run_git_cmd(base_dir, &["diff"]) {
                    Ok(diff) => {
                        let combined = if stat.is_empty() {
                            diff
                        } else {
                            format!("{stat}\n\n{diff}")
                        };
                        let redacted = guardrails.redact_output(&combined);
                        let clipped = clip_utf8(&redacted, MAX_GIT_CHARS.min(remaining));
                        format!("### @git:diff\n```diff\n{clipped}\n```\n")
                    }
                    Err(e) => format!("### @git:diff\n[git diff nicht verfügbar: {e}]\n"),
                }
            }
        };
        let sec_clipped = clip_utf8(&section, remaining);
        total_chars += sec_clipped.chars().count();
        sections.push(sec_clipped);
    }

    if sections.is_empty() {
        return None;
    }
    let body = sections.join("\n");
    Some((
        format!("[ANGEHÄNGTER KONTEXT (@-Mentions)]\n{body}[/ANGEHÄNGTER KONTEXT]"),
        labels,
    ))
}

/// A-14: Async version of [`resolve_mentions_block_with_options`] that runs `git` via
/// bounded `tokio::process::Command` (10s timeout + `kill_on_drop(true)`) and never blocks
/// Tokio worker threads.
pub async fn resolve_mentions_async(
    prompt: &str,
    base_dir: &Path,
    guardrails: &hermes_tools::GuardrailConfig,
    opts: ResolveMentionsOptions,
) -> Option<(String, Vec<String>)> {
    let mentions = extract_mentions(prompt);
    if mentions.is_empty() {
        return None;
    }

    let mut sections = Vec::new();
    let mut labels = Vec::new();
    let mut total_chars = 0usize;

    for mention in mentions {
        if total_chars >= MAX_TOTAL_CHARS {
            break;
        }
        let remaining = MAX_TOTAL_CHARS - total_chars;
        let section = match mention {
            ContextMention::File(raw_path) => {
                if !opts.allow_files {
                    continue;
                }
                labels.push(format!("@file:{raw_path}"));
                let p = Path::new(&raw_path);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base_dir.join(p)
                };
                let resolved_str = resolved.to_string_lossy().into_owned();
                if guardrails.path_blocked(&raw_path) || guardrails.path_blocked(&resolved_str) {
                    format!(
                        "### @file:{raw_path}\n[Blockiert durch Guardrails (permissions.blocked_paths): {raw_path}]\n"
                    )
                } else if let Err(reason) = guardrails.read_allowed_host(&resolved_str) {
                    format!(
                        "### @file:{raw_path}\n[Blockiert durch Sandbox ({reason}): {raw_path}]\n"
                    )
                } else {
                    let read_res = tokio::task::spawn_blocking(move || {
                        read_file_bounded_utf8(&resolved)
                    })
                    .await;
                    match read_res {
                        Ok(Ok(raw)) => {
                            let redacted = guardrails.redact_output(&raw);
                            let clipped = clip_utf8(&redacted, MAX_FILE_CHARS.min(remaining));
                            format!("### @file:{raw_path}\n```\n{clipped}\n```\n")
                        }
                        Ok(Err(e)) => {
                            format!("### @file:{raw_path}\n[Datei nicht lesbar: {raw_path} ({e})]\n")
                        }
                        Err(e) => {
                            format!("### @file:{raw_path}\n[Datei-Task fehlgeschlagen: {raw_path} ({e})]\n")
                        }
                    }
                }
            }
            ContextMention::GitStatus => {
                if !opts.allow_git {
                    continue;
                }
                labels.push("@git:status".to_string());
                match run_git_cmd_async(base_dir, &["status", "--short", "-b"]).await {
                    Ok(txt) => {
                        let redacted = guardrails.redact_output(&txt);
                        let clipped = clip_utf8(&redacted, MAX_GIT_CHARS.min(remaining));
                        format!("### @git:status\n```\n{clipped}\n```\n")
                    }
                    Err(e) => format!("### @git:status\n[git status nicht verfügbar: {e}]\n"),
                }
            }
            ContextMention::GitDiff => {
                if !opts.allow_git {
                    continue;
                }
                labels.push("@git:diff".to_string());
                let stat = run_git_cmd_async(base_dir, &["diff", "--stat"])
                    .await
                    .unwrap_or_default();
                match run_git_cmd_async(base_dir, &["diff"]).await {
                    Ok(diff) => {
                        let combined = if stat.is_empty() {
                            diff
                        } else {
                            format!("{stat}\n\n{diff}")
                        };
                        let redacted = guardrails.redact_output(&combined);
                        let clipped = clip_utf8(&redacted, MAX_GIT_CHARS.min(remaining));
                        format!("### @git:diff\n```diff\n{clipped}\n```\n")
                    }
                    Err(e) => format!("### @git:diff\n[git diff nicht verfügbar: {e}]\n"),
                }
            }
        };
        let sec_clipped = clip_utf8(&section, remaining);
        total_chars += sec_clipped.chars().count();
        sections.push(sec_clipped);
    }

    if sections.is_empty() {
        return None;
    }
    let body = sections.join("\n");
    Some((
        format!("[ANGEHÄNGTER KONTEXT (@-Mentions)]\n{body}[/ANGEHÄNGTER KONTEXT]"),
        labels,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn extract_mentions_parses_files_git_and_ignores_emails_and_code_fences() {
        let prompt = "\
Bitte prüfe @file:src/main.rs, @file:\"docs/my file.md\" sowie @git:status und @git:diff.
Mail an user@example.com ignorieren.
```
@file:secret/inside_fence.txt
@git
```
Danach noch (@file:Cargo.toml).";

        let extracted = extract_mentions(prompt);
        assert_eq!(
            extracted,
            vec![
                ContextMention::File("src/main.rs".into()),
                ContextMention::File("docs/my file.md".into()),
                ContextMention::GitStatus,
                ContextMention::GitDiff,
                ContextMention::File("Cargo.toml".into()),
            ]
        );
    }

    #[test]
    fn resolve_mentions_respects_blocked_paths_and_redacts_secrets() {
        let base = std::env::temp_dir().join(format!("hermes_cm_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let clean_file = base.join("notes.txt");
        std::fs::write(&clean_file, "API Token: sk-1234567890abcdefghijklmnop\nOK line").unwrap();

        let blocked_dir = base.join("blocked_dir");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        let blocked_file = blocked_dir.join("id_rsa");
        std::fs::write(&blocked_file, "TOP_SECRET_KEY_VALUE").unwrap();

        let mut cfg = HashMap::new();
        cfg.insert(
            "permissions.blocked_paths".to_string(),
            blocked_dir.to_string_lossy().to_string(),
        );
        let guardrails = hermes_tools::GuardrailConfig::from_configs(&cfg);

        let prompt = format!(
            "Analysiere @file:notes.txt und @file:\"{}\"",
            blocked_file.to_string_lossy()
        );
        let (block, labels) = resolve_mentions_block(&prompt, &base, &guardrails).unwrap();
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(labels.len(), 2);
        assert!(block.contains("OK line"));
        assert!(!block.contains("sk-1234567890abcdefghijklmnop"));
        assert!(block.contains("Blockiert durch Guardrails"));
        assert!(!block.contains("TOP_SECRET_KEY_VALUE"));
    }
}
