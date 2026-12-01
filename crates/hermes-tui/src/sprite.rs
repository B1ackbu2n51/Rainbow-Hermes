//! Multi-protocol terminal sprite renderer and built-in pixel-art pet gallery (A-15c).
//!
//! Supports four terminal graphics protocols:
//! - [`SpriteProtocol::UnicodeHalfBlock`]: 24-bit ANSI true-color half-blocks (`▀`/`▄`/` `)
//! - [`SpriteProtocol::Kitty`]: Kitty Graphics Protocol (`\x1b_G...\x1b\\`) with 4096-byte chunking
//! - [`SpriteProtocol::ITerm2`]: iTerm2 OSC 1337 inline image with 32-bit uncompressed BMP payload
//! - [`SpriteProtocol::Sixel`]: DEC Sixel (`\x1bPq...\x1b\\`) with color registers and 6-pixel bands

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Terminal graphics protocol used to render sprites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpriteProtocol {
    UnicodeHalfBlock,
    Kitty,
    ITerm2,
    Sixel,
}

/// Pure, testable environment-based sprite protocol detector.
pub fn detect_sprite_protocol_from_env(
    override_proto: Option<&str>,
    kitty_window_id: Option<&str>,
    term_program: Option<&str>,
    term: Option<&str>,
) -> SpriteProtocol {
    if let Some(raw) = override_proto {
        match raw.trim().to_ascii_lowercase().as_str() {
            "kitty" => return SpriteProtocol::Kitty,
            "iterm2" | "iterm" => return SpriteProtocol::ITerm2,
            "sixel" => return SpriteProtocol::Sixel,
            "unicode" | "halfblock" | "unicode-halfblock" | "unicode_halfblock" | "ansi" => {
                return SpriteProtocol::UnicodeHalfBlock;
            }
            _ => {}
        }
    }

    if kitty_window_id.is_some_and(|v| !v.trim().is_empty()) {
        return SpriteProtocol::Kitty;
    }

    if let Some(tp) = term_program {
        let lower = tp.trim().to_ascii_lowercase();
        if lower.contains("kitty") || lower.contains("ghostty") {
            return SpriteProtocol::Kitty;
        }
        if lower.contains("iterm") || lower.contains("wezterm") {
            return SpriteProtocol::ITerm2;
        }
        if lower.contains("mlterm") || lower.contains("foot") || lower.contains("contour") {
            return SpriteProtocol::Sixel;
        }
    }

    if let Some(t) = term {
        let lower = t.trim().to_ascii_lowercase();
        if lower.contains("kitty") || lower.contains("ghostty") {
            return SpriteProtocol::Kitty;
        }
        if lower.contains("sixel")
            || lower.contains("mlterm")
            || lower.contains("yaft")
            || lower.contains("vt340")
            || lower.contains("foot")
        {
            return SpriteProtocol::Sixel;
        }
    }

    SpriteProtocol::UnicodeHalfBlock
}

/// Detect the active terminal's sprite protocol from process environment variables.
pub fn detect_sprite_protocol() -> SpriteProtocol {
    let override_proto = std::env::var("HERMES_SPRITE_PROTOCOL").ok();
    let kitty_window_id = std::env::var("KITTY_WINDOW_ID").ok();
    let term_program = std::env::var("TERM_PROGRAM").ok();
    let term = std::env::var("TERM").ok();
    detect_sprite_protocol_from_env(
        override_proto.as_deref(),
        kitty_window_id.as_deref(),
        term_program.as_deref(),
        term.as_deref(),
    )
}

/// Row-major RGBA pixel grid (`pixels[y * width + x] = [r, g, b, a]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbaGrid {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<[u8; 4]>,
}

impl RgbaGrid {
    /// Create a transparent `width x height` RGBA grid.
    pub fn new(width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            pixels: vec![[0, 0, 0, 0]; width.saturating_mul(height)],
        }
    }

    /// Set pixel at `(x, y)`; out-of-bounds coordinates are silently ignored.
    pub fn set_pixel(&mut self, x: usize, y: usize, rgba: [u8; 4]) {
        if x < self.width && y < self.height {
            let idx = y * self.width + x;
            if let Some(slot) = self.pixels.get_mut(idx) {
                *slot = rgba;
            }
        }
    }

    /// Read pixel at `(x, y)`; returns transparent `[0, 0, 0, 0]` if out of bounds.
    pub fn get_pixel(&self, x: usize, y: usize) -> [u8; 4] {
        if x < self.width && y < self.height {
            let idx = y * self.width + x;
            self.pixels.get(idx).copied().unwrap_or([0, 0, 0, 0])
        } else {
            [0, 0, 0, 0]
        }
    }

    /// Scale the grid using nearest-neighbor sampling with `factor` clamped to `0.1..=3.0`.
    /// Always produces at least a `1 x 1` grid.
    pub fn scale(&self, factor: f64) -> RgbaGrid {
        if self.width == 0 || self.height == 0 {
            return RgbaGrid::new(1, 1);
        }
        let clamped = if factor.is_finite() {
            factor.clamp(0.1, 3.0)
        } else {
            1.0
        };
        let new_w = ((self.width as f64 * clamped).round() as usize).max(1);
        let new_h = ((self.height as f64 * clamped).round() as usize).max(1);
        let mut out = RgbaGrid::new(new_w, new_h);
        for y in 0..new_h {
            let src_y = ((y * self.height) / new_h).min(self.height - 1);
            for x in 0..new_w {
                let src_x = ((x * self.width) / new_w).min(self.width - 1);
                out.set_pixel(x, y, self.get_pixel(src_x, src_y));
            }
        }
        out
    }

    /// Serialize the grid to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Deserialize a grid from JSON.
    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    /// Encode the grid as a standard 32-bit uncompressed BGRA BMP byte vector
    /// (54-byte BITMAPFILEHEADER + BITMAPINFOHEADER followed by bottom-up pixel rows).
    pub fn encode_bmp_bytes(&self) -> Vec<u8> {
        let w = self.width as u32;
        let h = self.height as u32;
        let pixel_bytes = w.saturating_mul(h).saturating_mul(4);
        let file_size = 54u32.saturating_add(pixel_bytes);
        let mut out = Vec::with_capacity(file_size as usize);

        // BITMAPFILEHEADER (14 bytes)
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&file_size.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&54u32.to_le_bytes()); // pixel array offset

        // BITMAPINFOHEADER (40 bytes)
        out.extend_from_slice(&40u32.to_le_bytes()); // header size
        out.extend_from_slice(&(w as i32).to_le_bytes());
        out.extend_from_slice(&(h as i32).to_le_bytes()); // positive height = bottom-up rows
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // 32 bpp (BGRA)
        out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB (uncompressed)
        out.extend_from_slice(&pixel_bytes.to_le_bytes());
        out.extend_from_slice(&2835i32.to_le_bytes()); // ~72 DPI X
        out.extend_from_slice(&2835i32.to_le_bytes()); // ~72 DPI Y
        out.extend_from_slice(&0u32.to_le_bytes()); // colors used
        out.extend_from_slice(&0u32.to_le_bytes()); // important colors

        // Pixel data: bottom-up rows in BGRA byte order.
        for y in (0..self.height).rev() {
            for x in 0..self.width {
                let [r, g, b, a] = self.get_pixel(x, y);
                out.extend_from_slice(&[b, g, r, a]);
            }
        }
        out
    }
}

/// Static definition of a built-in pixel-art companion pet.
pub struct BuiltinPet {
    pub slug: &'static str,
    pub name: &'static str,
    pub tagline: &'static str,
    pub palette: &'static [(char, [u8; 4])],
    pub art: &'static [&'static str],
}

static BUILTIN_PETS: &[BuiltinPet] = &[
    // 1. Boba — warm milk-tea boba cup with happy eyes & tapioca pearls
    BuiltinPet {
        slug: "boba",
        name: "Boba",
        tagline: "Cozy milk-tea companion fueled by tapioca pearls",
        palette: &[
            ('S', [120, 210, 195, 255]), // pastel mint straw
            ('L', [255, 240, 220, 255]), // cream dome lid
            ('C', [225, 185, 140, 255]), // milk tea body
            ('D', [185, 140, 95, 255]),  // tea shading
            ('E', [40, 30, 35, 255]),    // eyes & pearls
            ('P', [245, 150, 165, 255]), // rosy blush
            ('O', [95, 65, 45, 255]),    // outline
        ],
        art: &[
            ".......SS.......",
            ".......SS.......",
            ".....OOOOOO.....",
            "....OLLLLLLO....",
            "...OLLLLLLLLOO..",
            "...OOOOOOOOOOO..",
            "...OCCCCCCCCO...",
            "...OCCECCCCEO...",
            "...OCPCCCCPCO...",
            "...OCCCCCCCCO...",
            "...ODDDDDDDDO...",
            "...ODEEDDEEDO...",
            "...ODEEDDEEDO...",
            "....ODDDDDDO....",
            ".....OOOOOO.....",
            "................",
        ],
    },
    // 2. Kira — energetic cyber-fox with glowing cyan visor ears
    BuiltinPet {
        slug: "kira",
        name: "Kira",
        tagline: "Nimble cyber-fox with neon instincts",
        palette: &[
            ('O', [235, 115, 45, 255]),  // fox orange
            ('D', [180, 70, 25, 255]),   // deep russet
            ('W', [250, 245, 235, 255]), // cream muzzle & belly
            ('C', [60, 235, 245, 255]),  // cyber cyan accent
            ('E', [30, 25, 45, 255]),    // dark eyes & nose
            ('K', [65, 35, 25, 255]),    // ear tips & paws
        ],
        art: &[
            "..KK........KK..",
            "..KOK......KOK..",
            "..KOCK....CKOK..",
            "...OOOOOOOOOO...",
            "..OOOOOOOOOOOO..",
            "..OOEWOOWOEOOO..",
            "..OOWWWWWWWWOO..",
            "..OOWWWEEWWWOO..",
            "...OOWWWWWWOO...",
            "....OODDDDOO....",
            "...OOOWWWWOOC...",
            "...OOOWWWWOCC...",
            "...OODWWWWDOO...",
            "....KK....KK....",
            "....KK....KK....",
            "................",
        ],
    },
    // 3. Jule — emerald crystal sprout turtle
    BuiltinPet {
        slug: "jule",
        name: "Jule",
        tagline: "Patient emerald turtle carrying a tiny sprout",
        palette: &[
            ('G', [70, 200, 115, 255]),  // bright leaf green
            ('D', [35, 130, 80, 255]),   // deep shell emerald
            ('L', [145, 235, 155, 255]), // mint highlight
            ('B', [165, 215, 145, 255]), // turtle skin
            ('E', [25, 40, 35, 255]),    // eyes
            ('Y', [240, 215, 110, 255]), // shell rim
        ],
        art: &[
            ".......GG.......",
            "......GLLG......",
            ".......GG.......",
            ".....DDDDDD.....",
            "....DDGLGLDD....",
            "...DDGDDDDGDD...",
            "...DDLDDDDLDD...",
            "..BBDGDDDDGDDB..",
            ".BBEYYYYYYYYBBB.",
            ".BBBBYYYYYYBBBB.",
            "..BBBBBBBBBBBB..",
            "...BBB....BBB...",
            "...BBB....BBB...",
            "...DD......DD...",
            "................",
            "................",
        ],
    },
    // 4. Luna — starry midnight owl with golden crescent brow
    BuiltinPet {
        slug: "luna",
        name: "Luna",
        tagline: "Nocturnal stargazer owl who debugs after midnight",
        palette: &[
            ('N', [55, 50, 110, 255]),   // midnight indigo
            ('P', [95, 85, 165, 255]),   // soft periwinkle
            ('G', [250, 215, 95, 255]),  // moonlit gold
            ('W', [235, 235, 250, 255]), // star white
            ('E', [20, 18, 35, 255]),    // pupils
            ('S', [160, 150, 220, 255]), // lavender chest
        ],
        art: &[
            "..NN........NN..",
            "..NNN..GG..NNN..",
            "...NNNNNNNNNN...",
            "..NNNPPPPPPNNN..",
            "..NNWWENNEWWNN..",
            "..NNWWENNEWWNN..",
            "..NNNPPGPPPNNN..",
            "...NNNNGGNNNN...",
            "..NNPPSSSSPPNN..",
            "..NNPSSWWSSPNN..",
            "..NNPSSWWSSPNN..",
            "...NNPSSSSPNN...",
            "....NNNNNNNN....",
            ".....GG..GG.....",
            "................",
            "................",
        ],
    },
    // 5. Darcy — dapper tuxedo penguin with crimson bowtie
    BuiltinPet {
        slug: "darcy",
        name: "Darcy",
        tagline: "Formal tuxedo penguin who keeps builds spotless",
        palette: &[
            ('K', [32, 36, 48, 255]),    // tuxedo slate-black
            ('S', [65, 72, 92, 255]),    // charcoal highlight
            ('W', [248, 248, 252, 255]), // crisp white shirt
            ('O', [245, 160, 50, 255]),  // beak & feet orange
            ('R', [220, 55, 75, 255]),   // crimson bowtie
            ('E', [15, 15, 20, 255]),    // eyes
        ],
        art: &[
            ".....KKKKKK.....",
            "....KKSKKKKK....",
            "...KKKKKKKKKK...",
            "...KKWWKKWWKK...",
            "...KKWEKKWEKK...",
            "...KKKKOOKKKK...",
            "....KKWWWWKK....",
            "...KKWRRRRWKK...",
            "..KKKWWWWWWKKK..",
            "..KKKWWWWWWKKK..",
            "..KKKWWWWWWKKK..",
            "...KKWWWWWWKK...",
            "....KKWWWWKK....",
            ".....KKKKKK.....",
            "....OOO..OOO....",
            "................",
        ],
    },
    // 6. Hermes — winged golden-and-rainbow messenger emblem
    BuiltinPet {
        slug: "hermes",
        name: "Hermes",
        tagline: "Swift winged herald of Rainbow Hermes",
        palette: &[
            ('G', [250, 205, 65, 255]),  // olympian gold
            ('A', [215, 150, 35, 255]),  // amber shade
            ('W', [250, 250, 255, 255]), // wing feather white
            ('C', [95, 210, 250, 255]),  // sky cyan
            ('R', [245, 95, 125, 255]),  // rainbow coral
            ('V', [155, 115, 245, 255]), // rainbow violet
            ('E', [35, 30, 55, 255]),    // dark visor
        ],
        art: &[
            "WW.....GG.....WW",
            "WWW...GGGG...WWW",
            ".WWW.GGAGGG.WWW.",
            "..WWGGGGGGGGWW..",
            "...WGGCCCCGGW...",
            "....GGEEEEGG....",
            "....GGWWWWGG....",
            ".....GGAGGG.....",
            "....GRRGGVVG....",
            "...GRRRGGVVVG...",
            "....GGAAGGGG....",
            ".....GAGGAG.....",
            ".....GG..GG.....",
            "....WW....WW....",
            "................",
            "................",
        ],
    },
];

/// Return all 6 built-in companion pets.
pub fn builtin_pets() -> &'static [BuiltinPet] {
    BUILTIN_PETS
}

/// Find a built-in pet by slug (case-insensitive, trimmed).
pub fn find_builtin_pet(slug: &str) -> Option<&'static BuiltinPet> {
    let needle = slug.trim().to_ascii_lowercase();
    BUILTIN_PETS.iter().find(|p| p.slug == needle)
}

/// Render a built-in pet by slug into a `16 x 16` [`RgbaGrid`].
pub fn render_builtin_pet_grid(slug: &str) -> Option<RgbaGrid> {
    let pet = find_builtin_pet(slug)?;
    let height = pet.art.len();
    let width = pet.art.iter().map(|row| row.chars().count()).max().unwrap_or(0);
    let mut grid = RgbaGrid::new(width, height);
    for (y, row) in pet.art.iter().enumerate() {
        for (x, ch) in row.chars().enumerate() {
            if let Some((_, rgba)) = pet.palette.iter().find(|(k, _)| *k == ch) {
                grid.set_pixel(x, y, *rgba);
            }
        }
    }
    Some(grid)
}

/// Render an [`RgbaGrid`] using 24-bit ANSI true-color Unicode half-blocks (`▀`/`▄`/` `).
pub fn render_unicode_halfblock(grid: &RgbaGrid) -> String {
    if grid.width == 0 || grid.height == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut y = 0;
    while y < grid.height {
        if y > 0 {
            out.push('\n');
        }
        for x in 0..grid.width {
            let top = grid.get_pixel(x, y);
            let bot = if y + 1 < grid.height {
                grid.get_pixel(x, y + 1)
            } else {
                [0, 0, 0, 0]
            };
            let top_on = top[3] >= 128;
            let bot_on = bot[3] >= 128;
            match (top_on, bot_on) {
                (true, true) => {
                    out.push_str(&format!(
                        "\x1b[38;2;{};{};{}m\x1b[48;2;{};{};{}m▀",
                        top[0], top[1], top[2], bot[0], bot[1], bot[2]
                    ));
                }
                (true, false) => {
                    out.push_str(&format!("\x1b[38;2;{};{};{}m\x1b[49m▀", top[0], top[1], top[2]));
                }
                (false, true) => {
                    out.push_str(&format!("\x1b[38;2;{};{};{}m\x1b[49m▄", bot[0], bot[1], bot[2]));
                }
                (false, false) => {
                    out.push_str("\x1b[0m ");
                }
            }
        }
        out.push_str("\x1b[0m");
        y += 2;
    }
    out
}

/// Render an [`RgbaGrid`] using the Kitty Graphics Protocol (`f=32`, chunked at 4096 bytes).
pub fn render_kitty(grid: &RgbaGrid) -> String {
    let mut raw = Vec::with_capacity(grid.width.saturating_mul(grid.height).saturating_mul(4));
    for y in 0..grid.height {
        for x in 0..grid.width {
            raw.extend_from_slice(&grid.get_pixel(x, y));
        }
    }
    let b64 = encode_base64(&raw);
    const CHUNK_SIZE: usize = 4096;
    if b64.len() <= CHUNK_SIZE {
        return format!(
            "\x1b_Ga=T,f=32,s={},v={},m=0;{}\x1b\\",
            grid.width, grid.height, b64
        );
    }
    let mut out = String::new();
    let bytes = b64.as_bytes();
    let total_chunks = bytes.len().div_ceil(CHUNK_SIZE);
    for (idx, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
        let more = usize::from(idx + 1 < total_chunks);
        let chunk_str = std::str::from_utf8(chunk).unwrap_or("");
        if idx == 0 {
            out.push_str(&format!(
                "\x1b_Ga=T,f=32,s={},v={},m={};{}\x1b\\",
                grid.width, grid.height, more, chunk_str
            ));
        } else {
            out.push_str(&format!("\x1b_Gm={};{}\x1b\\", more, chunk_str));
        }
    }
    out
}

/// Render an [`RgbaGrid`] using iTerm2 OSC 1337 inline image protocol with a 32-bit BMP payload.
pub fn render_iterm2(grid: &RgbaGrid) -> String {
    let bmp = grid.encode_bmp_bytes();
    let b64 = encode_base64(&bmp);
    format!(
        "\x1b]1337;File=inline=1;width={}px;height={}px;size={}:{}\x07",
        grid.width,
        grid.height,
        bmp.len(),
        b64
    )
}

/// Render an [`RgbaGrid`] using DEC Sixel (`\x1bPq...\x1b\\`) with quantized RGB registers
/// and 6-pixel vertical bands.
pub fn render_sixel(grid: &RgbaGrid) -> String {
    let mut out = String::from("\x1bPq");
    out.push_str(&format!("\"1;1;{};{}", grid.width, grid.height));

    // Quantize opaque colors to 0..=100 percentage RGB registers (max 255 registers).
    let mut palette: BTreeMap<(u8, u8, u8), usize> = BTreeMap::new();
    let mut ordered_colors: Vec<(u8, u8, u8)> = Vec::new();
    for y in 0..grid.height {
        for x in 0..grid.width {
            let [r, g, b, a] = grid.get_pixel(x, y);
            if a < 128 {
                continue;
            }
            let key = (
                ((r as u16 * 100) / 255) as u8,
                ((g as u16 * 100) / 255) as u8,
                ((b as u16 * 100) / 255) as u8,
            );
            if !palette.contains_key(&key) && ordered_colors.len() < 255 {
                let reg = ordered_colors.len();
                palette.insert(key, reg);
                ordered_colors.push(key);
            }
        }
    }

    for (reg, (rp, gp, bp)) in ordered_colors.iter().enumerate() {
        out.push_str(&format!("#{reg};2;{rp};{gp};{bp}"));
    }

    let bands = grid.height.div_ceil(6);
    for band in 0..bands {
        let y_start = band * 6;
        let mut active_regs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        for x in 0..grid.width {
            for bit in 0..6 {
                let y = y_start + bit;
                if y >= grid.height {
                    break;
                }
                let [r, g, b, a] = grid.get_pixel(x, y);
                if a < 128 {
                    continue;
                }
                let key = (
                    ((r as u16 * 100) / 255) as u8,
                    ((g as u16 * 100) / 255) as u8,
                    ((b as u16 * 100) / 255) as u8,
                );
                let reg = palette.get(&key).copied().unwrap_or(0);
                let row_masks = active_regs
                    .entry(reg)
                    .or_insert_with(|| vec![0u8; grid.width]);
                row_masks[x] |= 1u8 << bit;
            }
        }

        for (idx, (reg, masks)) in active_regs.iter().enumerate() {
            if idx > 0 {
                out.push('$');
            }
            out.push_str(&format!("#{reg}"));
            for &m in masks {
                out.push((0x3F + (m & 0x3F)) as char);
            }
        }
        if band + 1 < bands {
            out.push('-');
        }
    }

    out.push_str("\x1b\\");
    out
}

/// Dispatch rendering to the requested [`SpriteProtocol`].
pub fn render_sprite(grid: &RgbaGrid, protocol: SpriteProtocol) -> String {
    match protocol {
        SpriteProtocol::UnicodeHalfBlock => render_unicode_halfblock(grid),
        SpriteProtocol::Kitty => render_kitty(grid),
        SpriteProtocol::ITerm2 => render_iterm2(grid),
        SpriteProtocol::Sixel => render_sixel(grid),
    }
}

/// Minimal dependency-free RFC 4648 standard Base64 encoder.
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
