//! WP-1.3a: Vision suite — port of upstream `tools/vision_tools.py` with the image-prep
//! semantics from `tools/vision_tools_image_prep.py` and the core limit logic from
//! `tools/vision_tools_history_budget.py`.
//!
//! Upstream parity (what is ported):
//! - Magic-byte MIME sniffing (`_detect_image_mime_type_from_bytes`) incl. ISO-BMFF
//!   HEIC/AVIF brand scanning with the box-size-bounded scan window.
//! - Extension → MIME map and the Anthropic-supported inline media set.
//! - The progressive downscale planner of `_resize_image_for_vision`: base64 byte budget,
//!   halving ladder (max 4 halvings, 64 px floor, aspect re-derivation from the axis that
//!   hit the floor) and `scale_info` recording (`_record_scale`).
//! - The history-reuse budgets: image identity keys (data URLs hashed, paths resolved),
//!   embed-target clamp (64 KiB..4 MiB, default 256 KiB) and the per-session repeat cap
//!   with reserve/release semantics.
//! - The OpenAI-style multimodal payload shape upstream sends to providers
//!   (`_media_messages`: text part + `image_url` part).
//!
//! Documented deviations (fork constraints):
//! - No image codec crate is in Cargo.lock, so pixel re-encoding/cropping is NOT possible.
//!   The downscale planner computes the exact upstream target dimensions and reports them
//!   via `scale_info`; when an image exceeds the byte/dimension caps it fails with a clear
//!   German error instead of faking a resized payload (upstream's own no-Pillow posture:
//!   "returns the best attempt ... and lets the caller apply the size check"). A `region`
//!   crop is validated and recorded in the result metadata but not applied pixel-wise.
//! - The fork provider layer (`hermes-providers`) cannot carry image content yet, so a
//!   successful call returns the prepared multimodal payload plus a documented `note`
//!   field instead of an aux-LLM analysis string. Result JSON keeps upstream's
//!   `{"success", "analysis"}` envelope (plus `payload`, `image`, `scale_note`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

/// Media types the major vision providers (Anthropic in particular) accept inline.
pub const SUPPORTED_MEDIA_TYPES: &[&str] = &["image/jpeg", "image/png", "image/gif", "image/webp"];

/// Upstream `_MAX_BASE64_BYTES` — hard cap for one embedded image data URL.
pub const MAX_BASE64_BYTES: usize = 20 * 1024 * 1024;
/// Upstream `_RESIZE_TARGET_BYTES` — target size when a resize is triggered.
pub const RESIZE_TARGET_BYTES: usize = 5 * 1024 * 1024;
/// Anthropic's per-side pixel cap (independent of the byte cap).
pub const MAX_IMAGE_DIMENSION: u32 = 8000;

// ── History-reuse budgets (upstream vision_tools_history_budget.py) ───────────────────────

/// Upstream `_DEFAULT_EMBED_TARGET_BYTES` / min / max.
const DEFAULT_EMBED_TARGET_BYTES: usize = 256 * 1024;
const MIN_EMBED_TARGET_BYTES: usize = 64 * 1024;
const MAX_EMBED_TARGET_BYTES: usize = 4 * 1024 * 1024;
/// Upstream `_SUBAGENT_REPEAT_CAP` (delegated subagents are capped by default).
pub const SUBAGENT_REPEAT_CAP: u32 = 3;
/// Upstream `_REPEAT_COUNTS_MAX_KEYS`.
const REPEAT_COUNTS_MAX_KEYS: usize = 4096;

/// Clamp `vision.embed_target_bytes` to 64 KiB..4 MiB (upstream `resolve_embed_target_bytes`).
pub fn resolve_embed_target_bytes(raw: Option<i64>) -> usize {
    match raw {
        Some(v) if v > 0 => {
            v.clamp(MIN_EMBED_TARGET_BYTES as i64, MAX_EMBED_TARGET_BYTES as i64) as usize
        }
        _ => DEFAULT_EMBED_TARGET_BYTES,
    }
}

/// Stable identity for an image source (upstream `_image_key`): data URLs hash, URLs drop
/// their fragment, local paths are resolved. Region crops are NOT part of the key.
pub fn image_key(image_url: &str) -> String {
    let trimmed = image_url.trim();
    if trimmed
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("data:"))
    {
        let payload = &trimmed[5..];
        let mut h = Sha256::new();
        h.update(payload.as_bytes());
        let hex = format!("{:x}", h.finalize());
        return format!("data:{}", &hex[..32]);
    }
    let without_frag = trimmed.split('#').next().unwrap_or("");
    let stripped = if without_frag
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("file://"))
    {
        &without_frag[7..]
    } else {
        without_frag
    };
    if stripped.contains("://") {
        return format!("url:{stripped}");
    }
    // Local path: normalize separators (best-effort resolve without fs access).
    let normalized = std::path::Path::new(stripped)
        .components()
        .collect::<std::path::PathBuf>()
        .to_string_lossy()
        .replace('\\', "/");
    format!("file:{normalized}")
}

/// Content-aware image key for local files (`P0-8`): appends a short SHA-256 content prefix so
/// overwriting a rendered screenshot on the same filename (`shot.png`) is allowed while repeated
/// analysis of the exact same unchanged pixels remains capped.
pub fn image_key_for_bytes(image_url: &str, bytes: &[u8]) -> String {
    let base = image_key(image_url);
    if base.starts_with("data:") {
        return base;
    }
    let mut h = Sha256::new();
    h.update(bytes);
    let hex = format!("{:x}", h.finalize());
    format!("sha256:{}", &hex[..32])
}

/// Per-session vision repeat budget (upstream `repeat_refusal` / `record_embed` /
/// `release_embed`). Check-and-count is one lock section so a parallel tool batch on the
/// same image cannot all pass.
#[derive(Debug, Default)]
pub struct VisionHistoryBudget {
    counts: Mutex<HashMap<(String, String), u32>>, // (session_id, image_key) -> count
}

impl VisionHistoryBudget {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve one embed/analysis of `image_url` for the session; returns a German refusal
    /// message when the per-session cap is already spent, else None. `cap == 0` = unlimited.
    pub fn repeat_refusal(&self, session_id: &str, image_url: &str, cap: u32) -> Option<String> {
        self.repeat_refusal_with_key(session_id, image_key(image_url), cap)
    }

    /// Content-aware variant of [`Self::repeat_refusal`] keyed by `(normalized_path, content_sha256)`.
    pub fn repeat_refusal_for_bytes(
        &self,
        session_id: &str,
        image_url: &str,
        bytes: &[u8],
        cap: u32,
    ) -> Option<String> {
        self.repeat_refusal_with_key(session_id, image_key_for_bytes(image_url, bytes), cap)
    }

    fn repeat_refusal_with_key(&self, session_id: &str, img_key: String, cap: u32) -> Option<String> {
        if cap == 0 {
            return None;
        }
        let key = (session_id.to_string(), img_key);
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.get(&key).copied().unwrap_or(0);
        if count < cap {
            Self::record_locked(&mut counts, &key);
            return None;
        }
        Some(format!(
            "vision_analyze abgelehnt: Genau dieses unveränderte Bild wurde in dieser Session bereits {count}× \
             analysiert (auch Region-Crops desselben unveränderten Inhalts zählen). Antworte aus dem, was du \
             bereits analysiert hast, oder rendere zuerst eine neue Datei/Änderung. (vision.max_calls_per_image = {cap}; 0 = unbegrenzt)"
        ))
    }

    /// Count one successful native embed (uncapped sessions only).
    pub fn record_embed(&self, session_id: &str, image_url: &str) {
        let key = (session_id.to_string(), image_key(image_url));
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        Self::record_locked(&mut counts, &key);
    }

    /// Give back a slot reserved by [`repeat_refusal`] when the embed did not happen.
    pub fn release_embed(&self, session_id: &str, image_url: &str) {
        self.release_embed_key(session_id, image_key(image_url));
    }

    pub fn release_embed_for_bytes(&self, session_id: &str, image_url: &str, bytes: &[u8]) {
        self.release_embed_key(session_id, image_key_for_bytes(image_url, bytes));
    }

    fn release_embed_key(&self, session_id: &str, img_key: String) {
        let key = (session_id.to_string(), img_key);
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        match counts.get_mut(&key) {
            Some(c) if *c > 1 => *c -= 1,
            _ => {
                counts.remove(&key);
            }
        }
    }

    fn record_locked(counts: &mut HashMap<(String, String), u32>, key: &(String, String)) {
        let entry = counts.entry(key.clone()).or_insert(0);
        *entry += 1;
        // Bound long-lived memory: evict the oldest entries (HashMap order is stable enough).
        while counts.len() > REPEAT_COUNTS_MAX_KEYS {
            let Some((oldest, _)) = counts.iter().next() else {
                break;
            };
            let key = oldest.clone();
            counts.remove(&key);
        }
    }
}

// ── MIME sniffing (upstream vision_tools_image_prep.py) ───────────────────────────────────

/// Extension → MIME map (upstream `_EXTENSION_MIME_TYPES`).
pub fn mime_from_extension(path: &str) -> &'static str {
    let ext = std::path::Path::new(path)
        .extension()
        .map(|e| e.to_ascii_lowercase().to_string_lossy().into_owned())
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        _ => "image/jpeg", // upstream default
    }
}

/// Magic-byte MIME sniff (upstream `_detect_image_mime_type_from_bytes`). None for anything
/// without a recognized header — including SVG, which has none.
pub fn detect_image_mime_type(data: &[u8]) -> Option<&'static str> {
    let header = &data[..data.len().min(64)];
    if header.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    const MAGIC: [(&[u8], &str); 3] = [
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"), // GIF89a handled below via prefix check
        (b"BM", "image/bmp"),
    ];
    for (magic, mime) in &MAGIC {
        if header.starts_with(magic) {
            return Some(*mime);
        }
    }
    if header.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    // HEIF/HEIC/AVIF — ISO-BMFF container: bytes 0-4 are the box size, 4-8 the box type 'ftyp',
    // 8-12 the major brand, and every 4 bytes from 16 a compatible brand. The major brand alone
    // can't tell AVIF from HEIC: AVIF files routinely carry generic 'mif1' as major and identify
    // the codec only in the compatible-brand list (upstream _detect_image_mime_type_from_bytes).
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        let major = &header[8..12];
        // Bound the brand scan by the declared box size so brands are never read out of a
        // FOLLOWING box. A malformed size fails CLOSED (no compatible brands scanned); a size
        // >= 16 overrunning the sniffed window is merely a truncated read: clamp it.
        let box_size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let limit = if box_size < 16 {
            16
        } else {
            box_size.min(header.len())
        };
        let mut brands: Vec<&[u8]> = vec![major];
        let mut i = 16usize;
        while i + 4 <= limit {
            brands.push(&header[i..i + 4]);
            i += 4;
        }
        // AV1-coded brands win over the generic HEIF ones when both appear.
        const AVIF_BRANDS: [&[u8]; 3] = [b"avif", b"avis", b"av01"];
        if brands.iter().any(|b| AVIF_BRANDS.contains(b)) {
            return Some("image/avif");
        }
        const HEIC_BRANDS: [&[u8]; 8] = [
            b"heic", b"heix", b"heim", b"heis", // HEVC-coded HEIF still/sequence
            b"hevc", b"hevx", b"mif1", b"msf1", // generic HEIF image / sequence
        ];
        if brands.iter().any(|b| HEIC_BRANDS.contains(b)) {
            return Some("image/heic");
        }
    }
    None
}

/// `image/<subtype>` of a `data:image/...` URL the inline-image wire paths reject; None for
/// accepted rasters and non-data URLs (upstream `unsupported_inline_image_media_type`).
pub fn unsupported_inline_image_media_type(url: &str) -> Option<String> {
    let header = url.trim().split(',').next().unwrap_or("").to_lowercase();
    if !header.starts_with("data:image/") {
        return None;
    }
    let subtype = header["data:image/".len()..]
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let media_type = if subtype == "jpg" || subtype.is_empty() {
        "image/jpeg".to_string()
    } else {
        format!("image/{subtype}")
    };
    if SUPPORTED_MEDIA_TYPES.contains(&media_type.as_str()) {
        None
    } else {
        Some(media_type)
    }
}

// ── Container dimension parsing (header-only; no codec needed) ────────────────────────────

/// Parse width/height from the container header of PNG/JPEG/GIF/BMP/WebP. None when the
/// format is unknown or the header is truncated — a missing value must never break the
/// embed path (upstream `_image_exceeds_dimension` posture).
pub fn parse_image_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() >= 24 && data.starts_with(b"\x89PNG\r\n\x1a\n") {
        let w = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let h = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
        return Some((w, h));
    }
    if data.len() >= 10 && (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        let w = u16::from_le_bytes([data[6], data[7]]) as u32;
        let h = u16::from_le_bytes([data[8], data[9]]) as u32;
        return Some((w, h));
    }
    if data.len() >= 26 && data.starts_with(b"BM") {
        // BITMAPINFOHEADER: width/height are i32 at offsets 18/22 (top-down = negative).
        let w = i32::from_le_bytes([data[18], data[19], data[20], data[21]]).unsigned_abs();
        let h = i32::from_le_bytes([data[22], data[23], data[24], data[25]]).unsigned_abs();
        return Some((w, h));
    }
    if data.len() >= 30 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let fourcc = &data[12..16];
        if fourcc == b"VP8 " && data.len() >= 30 {
            // Key frame: width/height little-endian u16 at +2/+4 of the VP8 payload, low 14 bits.
            let w = (u16::from_le_bytes([data[26], data[27]]) & 0x3FFF) as u32;
            let h = (u16::from_le_bytes([data[28], data[29]]) & 0x3FFF) as u32;
            return Some((w, h));
        }
        if fourcc == b"VP8L" && data.len() >= 25 {
            let b0 = data[21] as u32;
            let b1 = data[22] as u32;
            let w = (((b1 & 0x3F) << 4) | (b0 >> 4)) + 1;
            let h = (((b1 & 0xC0) << 6) | (b0 & 0xF)) + 1;
            return Some((w, h));
        }
        if fourcc == b"VP8X" && data.len() >= 30 {
            let w =
                ((data[24] as u32) | ((data[25] as u32) << 8) | ((data[26] as u32 & 0x7F) << 16))
                    + 1;
            let h =
                ((data[27] as u32) | ((data[28] as u32) << 8) | ((data[29] as u32 & 0x7F) << 16))
                    + 1;
            return Some((w, h));
        }
        return None;
    }
    if data.len() >= 4 && data.starts_with(b"\xff\xd8\xff") {
        // Scan for a SOFn marker (C0..CF except C4/C8/CC): height/width big-endian u16.
        let mut i = 2usize;
        while i + 9 < data.len() {
            if data[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = data[i + 1];
            match marker {
                0xC0..=0xCF if marker != 0xC4 && marker != 0xC8 && marker != 0xCC => {
                    let h = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u32;
                    let w = u16::from_be_bytes([data[i + 7], data[i + 8]]) as u32;
                    return Some((w, h));
                }
                0xD9 => break, // EOI without a SOF — not decodable
                _ => {
                    if i + 3 >= data.len() {
                        break;
                    }
                    let seg_len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
                    if seg_len < 2 {
                        break;
                    }
                    i += 2 + seg_len;
                }
            }
        }
    }
    None
}

// ── Downscale planner (upstream _resize_image_for_vision semantics) ───────────────────────

/// Upstream `_record_scale` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleInfo {
    pub orig_width: u32,
    pub orig_height: u32,
    pub new_width: u32,
    pub new_height: u32,
}

/// Upstream `_build_scale_note` (simplified to the same text shape).
pub fn build_scale_note(
    scale_info: Option<&ScaleInfo>,
    crop_offset: Option<&Value>,
) -> Option<String> {
    let mut note = String::new();
    if let Some(s) = scale_info {
        note.push_str(&format!(
            "Image downscaled from {}x{} to {}x{} for analysis.",
            s.orig_width, s.orig_height, s.new_width, s.new_height
        ));
    }
    if let Some(crop) = crop_offset {
        if !note.is_empty() {
            note.push(' ');
        }
        note.push_str(&format!(
            "Region crop applied: [{} {} {}x{}] (original-image pixels).",
            crop["x"], crop["y"], crop["width"], crop["height"]
        ));
    }
    if note.is_empty() { None } else { Some(note) }
}

/// One step of the upstream halving ladder (vision_tools.py `_resize_image_for_vision`):
/// halve both axes with a 64 px floor, then re-derive from whichever axis hit the floor so
/// the aspect ratio is preserved exactly (`int(h * 64 / w)` truncation semantics).
fn halve_step(w: u32, h: u32) -> (u32, u32) {
    let mut new_w = (w / 2).max(64); // int(img.width * 0.5), floored at 64
    let mut new_h = (h / 2).max(64);
    if new_w == 64 && w > 0 {
        new_h = ((h as f64 * 64.0 / w as f64) as u32).max(64);
    } else if new_h == 64 && h > 0 {
        new_w = ((w as f64 * 64.0 / h as f64) as u32).max(64);
    }
    (new_w, new_h)
}

/// Upstream `_resize_image_for_vision` planner: walk the halving ladder (at most 4 halvings,
/// attempts 1..=4 of upstream's `range(5)` loop) until `max(w,h) <= max_dimension`. Returns
/// None when no downscale is needed or nothing changed; otherwise the target dimensions —
/// including upstream's best-effort fallback that records the final dims even when they are
/// still over the cap (the byte-budget re-encode itself needs a codec, which the fork lacks).
pub fn plan_downscale(orig_w: u32, orig_h: u32, max_dimension: Option<u32>) -> Option<ScaleInfo> {
    let fits = |dims: (u32, u32)| match max_dimension {
        Some(m) => dims.0.max(dims.1) <= m,
        None => true,
    };
    if fits((orig_w, orig_h)) {
        return None; // upstream only enters the resize loop when over budget/cap
    }
    let mut dims = (orig_w, orig_h);
    for attempt in 0..5u32 {
        if attempt > 0 {
            let next = halve_step(dims.0, dims.1);
            if next == dims {
                break; // upstream: no further shrink possible
            }
            dims = next;
        }
        if fits(dims) && dims != (orig_w, orig_h) {
            return Some(ScaleInfo {
                orig_width: orig_w,
                orig_height: orig_h,
                new_width: dims.0,
                new_height: dims.1,
            });
        }
    }
    // Best-effort fallback (upstream `_record_scale` on the final candidate).
    if dims != (orig_w, orig_h) {
        Some(ScaleInfo {
            orig_width: orig_w,
            orig_height: orig_h,
            new_width: dims.0,
            new_height: dims.1,
        })
    } else {
        None
    }
}

/// Upstream `estimated_b64 = (file_size * 4) // 3 + 100`.
pub fn estimate_base64_len(file_size: usize) -> usize {
    file_size.saturating_mul(4) / 3 + 100
}

// ── Source resolution (path / URL / data:) ────────────────────────────────────────────────

/// A resolved image source with its bytes and sniffed MIME.
#[derive(Debug)]
pub struct ResolvedImage {
    pub bytes: Vec<u8>,
    pub mime: String,
    /// Container dimensions when parseable from the header.
    pub dims: Option<(u32, u32)>,
}

/// Decode a `data:` URL to raw bytes (base64 or percent-encoded payload).
pub fn decode_data_url(url: &str) -> Result<Vec<u8>, String> {
    let (header, payload) = url
        .split_once(',')
        .ok_or_else(|| "Ungültige data:-URL: Komma-Trenner fehlt".to_string())?;
    if header.to_lowercase().contains(";base64") {
        B64.decode(payload.trim())
            .map_err(|e| format!("Base64-Dekodierung fehlgeschlagen: {e}"))
    } else {
        // Percent-decode (upstream uses urllib.parse.unquote).
        let bytes = payload.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => out.push(b),
                    Err(_) => out.extend_from_slice(&bytes[i..i + 3]),
                }
                i += 3;
            } else if bytes[i] == b'+' {
                out.push(b' '); // form-encoding convention
                i += 1;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        Ok(out)
    }
}

pub(crate) fn read_file_bounded(path: &std::path::Path, limit: u64) -> std::io::Result<(Vec<u8>, bool)> {
    use std::io::Read;
    // Audit NEW-2: `O_NOFOLLOW` + Regular-File-Check gegen Symlink-TOCTOU & FIFO-Hang.
    let file = crate::file_ops::open_file_read_no_symlink(path)?;
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    let exceeded = (buf.len() as u64) > limit;
    Ok((buf, exceeded))
}

/// Resolve an image source: local path, http(s) URL (fetched), or data: URL.
pub async fn resolve_image_source(image_url: &str) -> Result<ResolvedImage, String> {
    let default_guard = crate::guardrails::GuardrailConfig::default();
    resolve_image_source_with_guardrails(image_url, &default_guard).await
}

/// Resolve an image source under an explicit [`crate::guardrails::GuardrailConfig`]:
/// case-insensitive scheme matching (`data:`, `http://`, `https://`), per-hop DNS SSRF
/// validation + IP pinning across up to 5 manual redirects, incremental streaming byte cap,
/// and single-open `Read::take(limit + 1)` for local files.
pub async fn resolve_image_source_with_guardrails(
    image_url: &str,
    guard: &crate::guardrails::GuardrailConfig,
) -> Result<ResolvedImage, String> {
    const MAX_DOWNLOAD_BYTES: usize = MAX_BASE64_BYTES * 3 / 4 + 1024;
    const MAX_REDIRECTS: usize = 5;

    let trimmed = image_url.trim();
    let bytes = if trimmed
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("data:"))
    {
        decode_data_url(&trimmed[5..])?
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        let mut current_url = trimmed.to_string();
        let mut downloaded = None;
        for hop in 0..=MAX_REDIRECTS {
            let addrs = guard.check_url_with_dns(&current_url).await.map_err(|e| {
                if hop == 0 {
                    e
                } else {
                    format!("Bild-Redirect blockiert: {e}")
                }
            })?;
            let mut parsed = reqwest::Url::parse(&current_url)
                .map_err(|e| format!("Ungültige Bild-URL ({current_url}): {e}"))?;
            let host_raw = parsed
                .host_str()
                .ok_or_else(|| format!("Bild-URL ohne Host ({current_url})"))?
                .to_string();
            let host_clean = crate::guardrails::GuardrailConfig::normalize_url_host(&host_raw);

            let mut builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(60));
            if host_clean.parse::<std::net::IpAddr>().is_err() && !addrs.is_empty() {
                if host_raw.ends_with('.') {
                    let _ = parsed.set_host(Some(&host_clean));
                }
                builder = if addrs.len() == 1 {
                    builder.resolve(&host_clean, addrs[0])
                } else {
                    builder.resolve_to_addrs(&host_clean, &addrs)
                };
            }
            let client = builder
                .build()
                .map_err(|e| format!("HTTP-Client-Fehler ({current_url}): {e}"))?;

            let mut resp = client
                .get(parsed.clone())
                .send()
                .await
                .map_err(|e| format!("Bild-Download fehlgeschlagen ({image_url}): {e}"))?;

            if resp.status().is_redirection() {
                if hop >= MAX_REDIRECTS {
                    return Err(format!(
                        "Bild-Redirect blockiert: Zu viele Redirects (max. {MAX_REDIRECTS}) für {image_url}"
                    ));
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        format!("Bild-Redirect ohne gültigen Location-Header ({current_url})")
                    })?;
                let next_url = parsed
                    .join(loc)
                    .map_err(|e| format!("Ungültige Bild-Redirect-URL '{loc}': {e}"))?;
                current_url = next_url.to_string();
                continue;
            }

            if !resp.status().is_success() {
                return Err(format!(
                    "Bild-Download fehlgeschlagen: HTTP {} für {image_url}",
                    resp.status()
                ));
            }
            if let Some(cl) = resp.content_length()
                && cl > MAX_DOWNLOAD_BYTES as u64
            {
                return Err(format!(
                    "Bild zu groß: {} Bytes (Limit ~{} MB)",
                    cl,
                    MAX_BASE64_BYTES / (1024 * 1024)
                ));
            }
            let mut buf = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| format!("Bild-Download fehlgeschlagen ({image_url}): {e}"))?
            {
                if buf.len().saturating_add(chunk.len()) > MAX_DOWNLOAD_BYTES {
                    return Err(format!(
                        "Bild zu groß: > {} Bytes (Limit ~{} MB)",
                        MAX_DOWNLOAD_BYTES,
                        MAX_BASE64_BYTES / (1024 * 1024)
                    ));
                }
                buf.extend_from_slice(&chunk);
            }
            downloaded = Some(buf);
            break;
        }
        downloaded.ok_or_else(|| format!("Bild-Download fehlgeschlagen ({image_url})"))?
    } else {
        if guard.path_blocked(trimmed) {
            return Err(format!(
                "Pfad ist gesperrt (permissions.blocked_paths): {image_url}"
            ));
        }
        let path = std::path::PathBuf::from(trimmed.replace('\\', "/"));
        let max_file_bytes = (MAX_BASE64_BYTES as u64) * 2;
        let (buf, exceeded) = read_file_bounded(&path, max_file_bytes).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("Datei nicht gefunden: {image_url}")
            } else {
                format!("Datei konnte nicht gelesen werden ({image_url}): {e}")
            }
        })?;
        if exceeded {
            return Err(format!(
                "Bilddatei zu groß: > {} Bytes (Limit ~{} MB)",
                max_file_bytes,
                MAX_BASE64_BYTES * 2 / (1024 * 1024)
            ));
        }
        buf
    };

    let mime = detect_image_mime_type(&bytes)
        .map(str::to_string)
        .unwrap_or_else(|| mime_from_extension(trimmed).to_string());
    Ok(ResolvedImage {
        dims: parse_image_dimensions(&bytes),
        bytes,
        mime,
    })
}

// ── Prepared payload (upstream multimodal shape) ──────────────────────────────────────────

/// The prepared image ready for embedding.
#[derive(Debug)]
pub struct PreparedImage {
    pub data_url: String,
    pub mime: String,
    pub size_bytes: usize,
    pub dims: Option<(u32, u32)>,
    /// Set when the byte/dimension caps forced a downscale plan (pixel re-encoding is not
    /// available in the fork — see module docs).
    pub scale_info: Option<ScaleInfo>,
}

/// Prepare an image for embedding under the upstream budgets. Errors (German) when the
/// media type is unsupported or the image exceeds the caps without a codec to fix it.
pub fn prepare_image(
    source: &ResolvedImage,
    max_base64_bytes: usize,
    max_dimension: Option<u32>,
) -> Result<PreparedImage, String> {
    // Unsupported inline media types (SVG/BMP/TIFF/HEIC/AVIF): upstream rejects with a
    // non-retryable 400 — we reject up front with the same guidance.
    if !SUPPORTED_MEDIA_TYPES.contains(&source.mime.as_str()) {
        return Err(format!(
            "Bildformat '{}' wird von den Vision-APIs nicht unterstützt und konnte nicht \
             konvertiert werden (kein Image-Codec in der Fork installiert). Konvertiere das Bild \
             zuerst nach PNG oder JPEG und versuche es erneut.",
            source.mime
        ));
    }

    let estimated = estimate_base64_len(source.bytes.len());
    let dims_ok = match (source.dims, max_dimension) {
        (Some((w, h)), Some(m)) => w.max(h) <= m,
        _ => true,
    };
    if estimated <= max_base64_bytes && dims_ok {
        return Ok(PreparedImage {
            data_url: format!("data:{};base64,{}", source.mime, B64.encode(&source.bytes)),
            mime: source.mime.clone(),
            size_bytes: source.bytes.len(),
            dims: source.dims,
            scale_info: None,
        });
    }

    // Over budget or over the dimension cap: upstream walks the halving ladder with a codec.
    // Without one we cannot re-encode — fail clearly instead of faking a resized payload.
    let (reason, detail) = if estimated > max_base64_bytes {
        (
            "zu groß",
            format!(
                "~{} MB Base64 bei {} MB Limit",
                source.bytes.len() / (1024 * 1024),
                max_base64_bytes / (1024 * 1024)
            ),
        )
    } else {
        let (w, h) = source.dims.unwrap_or((0, 0));
        (
            "zu hoch aufgelöst",
            format!(
                "{}x{} px bei {} px Kantenlimit",
                w,
                h,
                max_dimension.unwrap_or(MAX_IMAGE_DIMENSION)
            ),
        )
    };
    Err(format!(
        "Bild ist {reason} ({detail}). Automatische Verkleinerung ist in der Fork nicht \
         verfügbar (kein Image-Codec installiert). Reduziere die Bildgröße manuell und versuche es erneut."
    ))
}

/// Build the OpenAI-style multimodal message list upstream sends to providers
/// (`_media_messages` with part_type `image_url`).
pub fn build_media_messages(user_prompt: &str, data_url: &str) -> Value {
    json!([{
        "role": "user",
        "content": [
            {"type": "text", "text": user_prompt},
            {"type": "image_url", "image_url": {"url": data_url}}
        ]
    }])
}

// ── Tool entry point (upstream vision_analyze_tool / _run_analysis envelope) ──────────────

/// Upstream-format schema for `vision_analyze` (tools/vision_tools.py, verbatim).
pub fn vision_analyze_schema() -> Value {
    const SCHEMA: &str = r#"{
        "name": "vision_analyze",
        "description": "Load an image into the conversation so you can see it. Call it any time the user references an image — then answer from what you see.",
        "parameters": {
            "type": "object",
            "properties": {
                "image_url": {
                    "type": "string",
                    "description": "Image URL (http/https), local file path, or data: URL to load."
                },
                "question": {
                    "type": "string",
                    "description": "Your question or request about the image."
                },
                "region": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "minItems": 4,
                    "maxItems": 4,
                    "description": "Optional [x1, y1, x2, y2] crop in ORIGINAL-image pixel coordinates, applied before any downscaling — the crop keeps full resolution. Load the full image first, then re-call with a region to zoom into small text or fine detail."
                }
            },
            "required": ["image_url", "question"]
        }
    }"#;
    serde_json::from_str(SCHEMA).expect("vision_analyze schema is valid JSON")
}

/// Validate an upstream `region` = [x1, y1, x2, y2] (four numbers); returns the clamped crop
/// offset when it has a positive area inside the image bounds. Mirrors `_crop_image_region`.
pub fn validate_region(region: &Value, width: u32, height: u32) -> Result<Option<Value>, String> {
    let arr = region
        .as_array()
        .filter(|a| a.len() == 4 && a.iter().all(|v| v.is_i64()))
        .ok_or_else(|| {
            "Ungültige Region: [x1, y1, x2, y2] als vier Zahlen erwartet (Pixelkoordinaten im Originalbild)."
                .to_string()
        })?;
    let (mut x1, mut y1, mut x2, mut y2) = (
        arr[0].as_i64().unwrap(),
        arr[1].as_i64().unwrap(),
        arr[2].as_i64().unwrap(),
        arr[3].as_i64().unwrap(),
    );
    x1 = x1.clamp(0, width as i64);
    y1 = y1.clamp(0, height as i64);
    x2 = x2.clamp(0, width as i64);
    y2 = y2.clamp(0, height as i64);
    if x2 <= x1 || y2 <= y1 {
        return Err(format!(
            "Ungültige Region [{}, {}, {}, {}]: nach Clamping auf die Bildgrenzen nullflächig. \
             Das Bild ist {}x{} px — wähle x1<x2 und y1<y2 innerhalb von [0, 0, {width}, {height}].",
            arr[0], arr[1], arr[2], arr[3], width, height
        ));
    }
    Ok(Some(
        json!({"x": x1, "y": y1, "width": x2 - x1, "height": y2 - y1}),
    ))
}

/// Run the `vision_analyze` tool. Returns upstream's JSON envelope:
/// `{"success", "analysis"}` plus `payload` (multimodal messages), `image` metadata and a
/// documented `note` field (the fork provider layer cannot carry images yet).
pub async fn run_vision_analyze(args: &Value, session_id: Option<&str>) -> String {
    let default_guard = crate::guardrails::GuardrailConfig::default();
    run_vision_analyze_with_guardrails(args, session_id, &default_guard).await
}

/// Run `vision_analyze` under explicit guardrails (enforcing configured SSRF / allow_private / blocked_paths).
pub async fn run_vision_analyze_with_guardrails(
    args: &Value,
    session_id: Option<&str>,
    guard: &crate::guardrails::GuardrailConfig,
) -> String {
    let image_url = args["image_url"].as_str().unwrap_or("").trim();
    let question = args["question"].as_str().unwrap_or("").trim();
    if image_url.is_empty() || question.is_empty() {
        return json!({"success": false, "error": "image_url und question sind erforderlich", "analysis": ""}).to_string();
    }

    // Upstream rejects unsupported data: media types before any download.
    if let Some(media_type) = unsupported_inline_image_media_type(image_url) {
        return json!({
            "success": false,
            "error": format!("Inline-Bildtyp '{media_type}' wird von den Vision-APIs abgelehnt (nicht retrybar)."),
            "analysis": ""
        })
        .to_string();
    }

    // v0.6.3 (P0-8): Resolve bytes first so local overwritten screenshots (`shot.png`) get a
    // content-hash key, and count each successful call exactly once (fixes earlier double-count).
    let sid = session_id.unwrap_or("default");
    static BUDGET: std::sync::OnceLock<VisionHistoryBudget> = std::sync::OnceLock::new();
    let budget = BUDGET.get_or_init(VisionHistoryBudget::new);
    let source = match resolve_image_source_with_guardrails(image_url, guard).await {
        Ok(s) => s,
        Err(e) => {
            return json!({"success": false, "error": e, "analysis": ""}).to_string();
        }
    };
    if let Some(refusal) = budget.repeat_refusal_for_bytes(sid, image_url, &source.bytes, SUBAGENT_REPEAT_CAP) {
        return json!({"success": false, "error": refusal, "analysis": ""}).to_string();
    }

    // Region crop: validated against the real dimensions (pixel crop not available — no codec).
    let crop_offset = match (&args["region"], source.dims) {
        (Value::Array(_), Some((w, h))) => match validate_region(&args["region"], w, h) {
            Ok(c) => c,
            Err(e) => {
                budget.release_embed_for_bytes(sid, image_url, &source.bytes);
                return json!({"success": false, "error": e, "analysis": ""}).to_string();
            }
        },
        _ => None,
    };

    let prepared = match prepare_image(&source, MAX_BASE64_BYTES, Some(MAX_IMAGE_DIMENSION)) {
        Ok(p) => p,
        Err(e) => {
            budget.release_embed_for_bytes(sid, image_url, &source.bytes);
            return json!({"success": false, "error": e, "analysis": ""}).to_string();
        }
    };

    let scale_note = build_scale_note(prepared.scale_info.as_ref(), crop_offset.as_ref());
    let payload = build_media_messages(question, &prepared.data_url);

    let mut result = json!({
        "success": true,
        "analysis": format!(
            "Bild geladen und vorbereitet ({}, {} KB, {}). Frage: {}",
            prepared.dims.map(|(w, h)| format!("{w}x{h}")).unwrap_or_else(|| "?x?".into()),
            prepared.size_bytes / 1024,
            prepared.mime,
            question
        ),
        "payload": payload,
        "image": {
            "mime": prepared.mime,
            "size_bytes": prepared.size_bytes,
            "width": prepared.dims.map(|d| d.0),
            "height": prepared.dims.map(|d| d.1),
            "data_url_length": prepared.data_url.len(),
        },
        // Documented fork limitation: the provider layer cannot carry image content yet, so
        // the prepared multimodal payload is returned for a later WP to attach natively.
        "note": "Die Fork-Provider-Schicht kann Bildinhalte noch nicht nativ an das Modell senden; \
                 das vorbereitete Multimodal-Payload liegt im Feld 'payload'."
    });
    if let Some(note) = &scale_note {
        result["analysis"] = json!(format!(
            "[{note}] {}",
            result["analysis"].as_str().unwrap_or("")
        ));
        result["scale_note"] = json!(note);
    }
    if let Some(crop) = &crop_offset {
        // Pixel crop is not applied (no codec) — the offset is metadata only.
        result["region_crop"] = crop.clone();
        result["region_crop_applied"] = json!(false);
    }
    result.to_string()
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid PNG (IHDR + IDAT + IEND) with the given dimensions. The pixel
    /// data is a single raw scanline row repeated — enough for header parsing and MIME sniff.
    fn make_png(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        // IHDR
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&25u32.to_be_bytes());
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8u8, 2, 0, 0, 0]); // 8-bit RGB
        let crc = crc32(&ihdr[4..]);
        out.extend_from_slice(&ihdr);
        out.extend_from_slice(&crc.to_be_bytes());
        // IDAT: one filter byte + w*3 bytes per row, deflate-compressed.
        let mut raw = Vec::with_capacity((w * 3 + 1) as usize * h as usize);
        for _ in 0..h {
            raw.push(0u8); // filter: none
            raw.extend(std::iter::repeat_n(0xABu8, w as usize * 3));
        }
        let compressed = deflate(&raw);
        let mut idat = Vec::new();
        idat.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        idat.extend_from_slice(b"IDAT");
        idat.extend_from_slice(&compressed);
        out.extend_from_slice(&idat);
        out.extend_from_slice(&crc32(&idat[4..]).to_be_bytes());
        // IEND
        let mut iend = Vec::new();
        iend.extend_from_slice(&0u32.to_be_bytes());
        iend.extend_from_slice(b"IEND");
        out.extend_from_slice(&iend);
        out.extend_from_slice(&crc32(b"IEND").to_be_bytes());
        out
    }

    /// Minimal CRC-32 (PNG uses the standard polynomial).
    fn crc32(data: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            table[i as usize] = c;
        }
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
        }
        crc ^ 0xFFFF_FFFF
    }

    /// Minimal DEFLATE via flate2 (already in Cargo.lock; dev-only here).
    fn deflate(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// Image-prep: a 1600x1200 PNG under the byte budget passes through unscaled.
    #[test]
    fn image_prep_small_png_passes_through() {
        let png = make_png(1600, 1200);
        let source = ResolvedImage {
            dims: parse_image_dimensions(&png),
            bytes: png.clone(),
            mime: detect_image_mime_type(&png).unwrap().to_string(),
        };
        assert_eq!(source.dims, Some((1600, 1200)));
        let prepared = prepare_image(&source, MAX_BASE64_BYTES, Some(MAX_IMAGE_DIMENSION)).unwrap();
        assert!(prepared.scale_info.is_none());
        assert!(prepared.data_url.starts_with("data:image/png;base64,"));
    }

    /// Image-prep: the downscale planner matches upstream `_resize_image_for_vision` exactly.
    #[test]
    fn image_prep_downscale_planner_halves_to_cap() {
        // 20000x15000 exceeds the 8000px cap → ladder: 10000x7500 (still over) → 5000x3750 (fits).
        let scale = plan_downscale(20_000, 15_000, Some(MAX_IMAGE_DIMENSION)).unwrap();
        assert_eq!(scale.new_width, 5000);
        assert_eq!(scale.new_height, 3750);
        // Aspect re-derivation: a very wide image floors on height first — upstream re-derives
        // width from the floored axis (100000x100 → 64000x64), then the step is a no-op and the
        // best-effort fallback records those final dims.
        let scale = plan_downscale(100_000, 100, Some(MAX_IMAGE_DIMENSION)).unwrap();
        assert_eq!(scale.new_width, 64000);
        assert_eq!(scale.new_height, 64);
        // Fits exactly at the cap after one halving.
        let scale = plan_downscale(16_000, 8_000, Some(MAX_IMAGE_DIMENSION)).unwrap();
        assert_eq!((scale.new_width, scale.new_height), (8000, 4000));
        // Under the cap: no downscale at all.
        assert!(plan_downscale(1600, 1200, Some(MAX_IMAGE_DIMENSION)).is_none());
    }

    /// Image-prep: an oversized image without a codec fails with a clear error (no fake success).
    #[test]
    fn image_prep_oversized_fails_clearly() {
        let big = vec![0u8; MAX_BASE64_BYTES * 3 / 4 + 1024]; // > 20 MB base64 estimate
        let source = ResolvedImage {
            dims: None,
            bytes: big,
            mime: "image/png".to_string(),
        };
        let err = prepare_image(&source, MAX_BASE64_BYTES, Some(MAX_IMAGE_DIMENSION)).unwrap_err();
        assert!(
            err.contains("zu groß"),
            "error should name the size problem: {err}"
        );
    }

    /// Input handling: data: URL (base64) resolves to sniffed PNG bytes.
    #[tokio::test]
    async fn vision_data_url_input() {
        let png = make_png(32, 16);
        let b64 = B64.encode(&png);
        let url = format!("data:image/png;base64,{b64}");
        let source = resolve_image_source(&url).await.unwrap();
        assert_eq!(source.mime, "image/png");
        assert_eq!(source.dims, Some((32, 16)));
    }

    /// Input handling: an unreadable local path returns a German error (never panics/fakes).
    #[tokio::test]
    async fn vision_unreadable_path_errors() {
        let out = run_vision_analyze(
            &json!({"image_url": "/nonexistent/dir/nope.png", "question": "Was ist das?"}),
            Some("test-session"),
        )
        .await;
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], false);
        assert!(v["error"].as_str().unwrap().contains("nicht gefunden"));
    }

    /// End-to-end: a local PNG file produces the upstream envelope with the multimodal payload.
    #[tokio::test]
    async fn vision_local_file_full_flow() {
        let dir = std::env::temp_dir().join(format!("hermes_vision_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.png");
        std::fs::write(&path, make_png(64, 32)).unwrap();

        let out = run_vision_analyze(
            &json!({"image_url": path.to_string_lossy(), "question": "Beschreibe das Bild"}),
            Some("test-session"),
        )
        .await;
        std::fs::remove_dir_all(&dir).ok();

        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["success"], true, "unexpected error: {}", v["error"]);
        // Upstream multimodal shape: user message with text + image_url parts.
        let content = &v["payload"][0]["content"];
        assert_eq!(content[0]["type"], "text");
        assert_eq!(content[1]["type"], "image_url");
        assert!(
            content[1]["image_url"]["url"]
                .as_str()
                .unwrap()
                .starts_with("data:image/png;base64,")
        );
        // Documented note field present (fork provider layer cannot carry images yet).
        assert!(!v["note"].as_str().unwrap_or("").is_empty());
    }

    /// History budget: the per-session repeat cap refuses after N loads of the same image.
    #[test]
    fn history_budget_repeat_cap() {
        let budget = VisionHistoryBudget::new();
        assert!(budget.repeat_refusal("s1", "file:/a.png", 2).is_none());
        assert!(budget.repeat_refusal("s1", "file:/a.png", 2).is_none());
        let refusal = budget.repeat_refusal("s1", "file:/a.png", 2);
        assert!(refusal.is_some(), "third load must be refused");
        // A different image is unaffected; release gives the slot back.
        assert!(budget.repeat_refusal("s1", "file:/b.png", 2).is_none());
        budget.release_embed("s1", "file:/a.png");
        assert!(budget.repeat_refusal("s1", "file:/a.png", 2).is_none());
    }

    /// MIME sniffing: magic bytes win over extensions; HEIC/AVIF brands are detected.
    #[test]
    fn mime_sniffing_magic_bytes() {
        assert_eq!(detect_image_mime_type(&make_png(8, 8)), Some("image/png"));
        assert_eq!(
            detect_image_mime_type(b"\xff\xd8\xff\xe0rest"),
            Some("image/jpeg")
        );
        assert_eq!(detect_image_mime_type(b"GIF89a\x01\x02"), Some("image/gif"));
        // HEIC: ftyp box (declared size 32) with mif1 major brand.
        let mut heic = vec![0u8; 32];
        heic[0..4].copy_from_slice(&32u32.to_be_bytes());
        heic[4..8].copy_from_slice(b"ftyp");
        heic[8..12].copy_from_slice(b"mif1");
        assert_eq!(detect_image_mime_type(&heic), Some("image/heic"));
        // AVIF: generic mif1 major, codec identified only in the compatible-brand list.
        let mut avif = vec![0u8; 32];
        avif[0..4].copy_from_slice(&32u32.to_be_bytes());
        avif[4..8].copy_from_slice(b"ftyp");
        avif[16..20].copy_from_slice(b"avif");
        assert_eq!(detect_image_mime_type(&avif), Some("image/avif"));
    }

    /// Region validation: clamps to bounds and rejects zero-area crops.
    #[test]
    fn region_validation() {
        let ok = validate_region(&json!([10, 20, 100, 50]), 64, 32)
            .unwrap()
            .unwrap();
        assert_eq!(ok["x"], 10);
        assert_eq!(ok["height"], 12); // clamped to image height 32
        let err = validate_region(&json!([50, 50, 10, 10]), 64, 32).unwrap_err();
        assert!(err.contains("nullflächig"));
    }

    /// Embed-target clamp (upstream resolve_embed_target_bytes semantics).
    #[test]
    fn embed_target_clamp() {
        assert_eq!(resolve_embed_target_bytes(None), DEFAULT_EMBED_TARGET_BYTES);
        assert_eq!(resolve_embed_target_bytes(Some(1)), MIN_EMBED_TARGET_BYTES);
        assert_eq!(
            resolve_embed_target_bytes(Some(i64::MAX)),
            MAX_EMBED_TARGET_BYTES
        );
        assert_eq!(resolve_embed_target_bytes(Some(1024 * 1024)), 1024 * 1024);
    }

    #[tokio::test]
    async fn resolve_image_source_blocks_ssrf_and_secret_paths_before_io() {
        for ssrf in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/img.png",
            "http://metadata.google.internal/computeMetadata/v1/",
        ] {
            assert!(
                resolve_image_source(ssrf).await.is_err(),
                "resolve_image_source must reject SSRF URL: {ssrf}"
            );
        }

        for secret in [
            "/home/alice/.master.key",
            "/home/alice/.ssh/id_rsa",
            "C:\\state\\hermes.db",
            "C:\\Users\\alice\\.kube\\config",
        ] {
            let err = resolve_image_source(secret).await.unwrap_err();
            assert!(
                err.contains("gesperrt"),
                "expected blocked-path error for {secret}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn resolve_image_source_case_insensitive_schemes_redirects_and_streaming_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Case-insensitive DATA: URL
        let png = make_png(16, 16);
        let b64 = B64.encode(&png);
        let upper_data = format!("DATA:IMAGE/PNG;BASE64,{b64}");
        let resolved = resolve_image_source(&upper_data).await.unwrap();
        assert_eq!(resolved.mime, "image/png");
        assert_eq!(resolved.dims, Some((16, 16)));
        assert!(image_key(&upper_data).starts_with("data:"));

        // 2. Bounded local file reader caps at limit + 1
        let tmp_dir = std::env::temp_dir().join(format!("hermes_vis_bound_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let big_file = tmp_dir.join("big.bin");
        std::fs::write(&big_file, vec![b'A'; 512]).unwrap();
        let (read_buf, exceeded) = read_file_bounded(&big_file, 128).unwrap();
        assert!(exceeded);
        assert_eq!(read_buf.len(), 129);
        std::fs::remove_dir_all(&tmp_dir).ok();

        // 3. HTTP manual redirect checks every hop against guardrails & enforces max 5 redirects
        let mut cfg_map = std::collections::HashMap::new();
        cfg_map.insert("security.allow_private_urls".into(), "true".into());
        cfg_map.insert("permissions.allow_localhost".into(), "true".into());
        let local_guard = crate::guardrails::GuardrailConfig::from_configs(&cfg_map);

        // 3a. Redirect to cloud metadata IP is blocked even when allow_private_urls=true
        let meta_redir_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let meta_port = meta_redir_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = meta_redir_listener.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });
        let err = resolve_image_source_with_guardrails(
            &format!("HTTP://127.0.0.1:{meta_port}/start.png"),
            &local_guard,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("Redirect") || err.contains("Metadata"),
            "expected metadata redirect block, got: {err}"
        );

        // 3b. >5 redirects rejected
        let loop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let loop_port = loop_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..8 {
                if let Ok((mut s, _)) = loop_listener.accept().await {
                    let mut req = [0u8; 512];
                    let _ = s.read(&mut req).await;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{loop_port}/next\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            }
        });
        let loop_err = resolve_image_source_with_guardrails(
            &format!("http://127.0.0.1:{loop_port}/start"),
            &local_guard,
        )
        .await
        .unwrap_err();
        assert!(loop_err.contains("Redirects"), "got: {loop_err}");

        // 4. Streaming body exceeding MAX_BASE64_BYTES * 3 / 4 + 1024 without Content-Length is aborted
        let stream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream_port = stream_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = stream_listener.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nConnection: close\r\n\r\n")
                    .await;
                let chunk = vec![0x42u8; 64 * 1024];
                // Attempt to stream ~16.5 MiB (limit is MAX_BASE64_BYTES * 3 / 4 + 1024 ~= 15 MiB); client will abort early
                for _ in 0..264 {
                    if s.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });
        let big_err = resolve_image_source_with_guardrails(
            &format!("http://127.0.0.1:{stream_port}/huge.png"),
            &local_guard,
        )
        .await
        .unwrap_err();
        assert!(big_err.contains("zu groß"), "got: {big_err}");
    }

    #[tokio::test]
    async fn v063_vision_budget_content_hash_allows_modified_file_and_stops_double_count() {
        let tmp_root = std::env::temp_dir().join(format!(
            "hermes_vision_hash_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp_root).unwrap();
        let img_a = tmp_root.join("shot.png");
        let img_b = tmp_root.join("shot_copy.png");
        // Valid minimal 1x1 PNG bytes (two distinct pixel payloads)
        let png_v1: Vec<u8> = vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE,
            0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54,
            0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00,
            0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
            0xAE, 0x42, 0x60, 0x82,
        ];
        let mut png_v2 = png_v1.clone();
        png_v2.extend_from_slice(b"extra-frame-2");
        std::fs::write(&img_a, &png_v1).unwrap();
        std::fs::write(&img_b, &png_v1).unwrap();

        let guard = crate::guardrails::GuardrailConfig {
            sandbox_mode: "project".to_string(),
            project_dir: Some(tmp_root.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let sid = format!("vision-hash-test-{}", uuid::Uuid::new_v4());

        // 1st, 2nd, and 3rd calls on identical bytes succeed (SUBAGENT_REPEAT_CAP = 3; no double-counting!)
        for idx in 1..=3 {
            let r: Value = serde_json::from_str(
                &run_vision_analyze_with_guardrails(
                    &json!({"image_url": img_a.to_string_lossy(), "question": format!("check {idx}")}),
                    Some(&sid),
                    &guard,
                )
                .await,
            )
            .unwrap();
            assert_eq!(r["success"], json!(true), "vision call #{idx} must succeed (no double-count): {r}");
        }

        // 4th call on identical bytes (even via a different filename!) is refused
        let r4_refused: Value = serde_json::from_str(
            &run_vision_analyze_with_guardrails(
                &json!({"image_url": img_b.to_string_lossy(), "question": "check 4"}),
                Some(&sid),
                &guard,
            )
            .await,
        )
        .unwrap();
        assert_eq!(
            r4_refused["success"],
            json!(false),
            "4th call on identical bytes via different filename must be refused: {r4_refused}"
        );

        // Overwriting shot.png with NEW bytes gets a fresh content hash and succeeds!
        std::fs::write(&img_a, &png_v2).unwrap();
        let r5_updated: Value = serde_json::from_str(
            &run_vision_analyze_with_guardrails(
                &json!({"image_url": img_a.to_string_lossy(), "question": "check updated"}),
                Some(&sid),
                &guard,
            )
            .await,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&tmp_root);
        assert_eq!(
            r5_updated["success"],
            json!(true),
            "updated bytes at same path must succeed: {r5_updated}"
        );
    }
}
