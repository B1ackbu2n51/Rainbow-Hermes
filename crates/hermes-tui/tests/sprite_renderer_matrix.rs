//! Comprehensive integration matrix for `hermes-tui` (A-15c sprite renderer + A-20 state guards).
//! Covers built-in pets, `RgbaGrid`, BMP encoding, all 4 protocols, env detection, and `TuiState`.

use hermes_tui::sprite::{
    RgbaGrid, SpriteProtocol, builtin_pets, detect_sprite_protocol,
    detect_sprite_protocol_from_env, find_builtin_pet, render_builtin_pet_grid, render_iterm2,
    render_kitty, render_sixel, render_sprite, render_unicode_halfblock,
};
use hermes_tui::state::{Key, Mode, TuiState};
use serde_json::{Map, json};

// ── 1. Built-in 6 pets gallery & per-protocol rendering (34 tests) ──────────

#[test]
fn builtin_pets_contains_all_six_expected_slugs() {
    let pets = builtin_pets();
    assert_eq!(pets.len(), 6);
    let slugs: Vec<&str> = pets.iter().map(|p| p.slug).collect();
    assert_eq!(slugs, vec!["boba", "kira", "jule", "luna", "darcy", "hermes"]);
}

fn assert_pet_metadata(slug: &str) {
    let pet = find_builtin_pet(slug).expect("pet exists");
    assert_eq!(pet.slug, slug);
    assert!(!pet.name.is_empty());
    assert!(!pet.tagline.is_empty());
    assert!(!pet.palette.is_empty());
    assert_eq!(pet.art.len(), 16, "pet {} must be 16 rows", slug);
    for (i, row) in pet.art.iter().enumerate() {
        assert_eq!(
            row.chars().count(),
            16,
            "pet {} row {i} must be 16 cols",
            slug
        );
    }
}

fn assert_pet_grid(slug: &str) {
    let grid = render_builtin_pet_grid(slug).expect("grid renders");
    assert_eq!(grid.width, 16);
    assert_eq!(grid.height, 16);
    assert_eq!(grid.pixels.len(), 256);
    let opaque = grid.pixels.iter().filter(|p| p[3] == 255).count();
    assert!(opaque >= 40, "pet {} should have rich pixel art, got {opaque}", slug);
}

fn assert_pet_unicode(slug: &str) {
    let grid = render_builtin_pet_grid(slug).unwrap();
    let out = render_sprite(&grid, SpriteProtocol::UnicodeHalfBlock);
    assert_eq!(out.lines().count(), 8);
    assert!(out.contains("\x1b[38;2;"));
    assert!(out.ends_with("\x1b[0m"));
}

fn assert_pet_kitty(slug: &str) {
    let grid = render_builtin_pet_grid(slug).unwrap();
    let out = render_sprite(&grid, SpriteProtocol::Kitty);
    assert!(out.starts_with("\x1b_Ga=T,f=32,s=16,v=16,"));
    assert!(out.ends_with("\x1b\\"));
}

fn assert_pet_iterm2(slug: &str) {
    let grid = render_builtin_pet_grid(slug).unwrap();
    let out = render_sprite(&grid, SpriteProtocol::ITerm2);
    assert!(out.starts_with("\x1b]1337;File=inline=1;width=16px;height=16px;"));
    assert!(out.ends_with('\x07'));
}

#[test]
fn pet_boba_metadata() {
    assert_pet_metadata("boba");
}

#[test]
fn pet_boba_grid() {
    assert_pet_grid("boba");
}

#[test]
fn pet_boba_unicode() {
    assert_pet_unicode("boba");
}

#[test]
fn pet_boba_kitty() {
    assert_pet_kitty("boba");
}

#[test]
fn pet_boba_iterm2() {
    assert_pet_iterm2("boba");
}
#[test]
fn pet_kira_metadata() {
    assert_pet_metadata("kira");
}

#[test]
fn pet_kira_grid() {
    assert_pet_grid("kira");
}

#[test]
fn pet_kira_unicode() {
    assert_pet_unicode("kira");
}

#[test]
fn pet_kira_kitty() {
    assert_pet_kitty("kira");
}

#[test]
fn pet_kira_iterm2() {
    assert_pet_iterm2("kira");
}
#[test]
fn pet_jule_metadata() {
    assert_pet_metadata("jule");
}

#[test]
fn pet_jule_grid() {
    assert_pet_grid("jule");
}

#[test]
fn pet_jule_unicode() {
    assert_pet_unicode("jule");
}

#[test]
fn pet_jule_kitty() {
    assert_pet_kitty("jule");
}

#[test]
fn pet_jule_iterm2() {
    assert_pet_iterm2("jule");
}
#[test]
fn pet_luna_metadata() {
    assert_pet_metadata("luna");
}

#[test]
fn pet_luna_grid() {
    assert_pet_grid("luna");
}

#[test]
fn pet_luna_unicode() {
    assert_pet_unicode("luna");
}

#[test]
fn pet_luna_kitty() {
    assert_pet_kitty("luna");
}

#[test]
fn pet_luna_iterm2() {
    assert_pet_iterm2("luna");
}
#[test]
fn pet_darcy_metadata() {
    assert_pet_metadata("darcy");
}

#[test]
fn pet_darcy_grid() {
    assert_pet_grid("darcy");
}

#[test]
fn pet_darcy_unicode() {
    assert_pet_unicode("darcy");
}

#[test]
fn pet_darcy_kitty() {
    assert_pet_kitty("darcy");
}

#[test]
fn pet_darcy_iterm2() {
    assert_pet_iterm2("darcy");
}
#[test]
fn pet_hermes_metadata() {
    assert_pet_metadata("hermes");
}

#[test]
fn pet_hermes_grid() {
    assert_pet_grid("hermes");
}

#[test]
fn pet_hermes_unicode() {
    assert_pet_unicode("hermes");
}

#[test]
fn pet_hermes_kitty() {
    assert_pet_kitty("hermes");
}

#[test]
fn pet_hermes_iterm2() {
    assert_pet_iterm2("hermes");
}

#[test]
fn find_builtin_pet_is_case_insensitive_and_trimmed() {
    assert_eq!(find_builtin_pet("  BOBA ").unwrap().slug, "boba");
    assert_eq!(find_builtin_pet("Hermes").unwrap().slug, "hermes");
}

#[test]
fn find_builtin_pet_unknown_returns_none() {
    assert!(find_builtin_pet("dragon").is_none());
    assert!(render_builtin_pet_grid("dragon").is_none());
}

#[test]
fn all_six_pets_produce_distinct_pixel_grids() {
    let grids: Vec<RgbaGrid> = builtin_pets()
        .iter()
        .map(|p| render_builtin_pet_grid(p.slug).unwrap())
        .collect();
    for i in 0..grids.len() {
        for j in (i + 1)..grids.len() {
            assert_ne!(grids[i], grids[j], "pets {i} and {j} must be distinct");
        }
    }
}

// ── 2. RgbaGrid scaling, bounds, JSON & BMP encoding (26 tests) ─────────────

#[test]
fn grid_new_initializes_transparent_pixels() {
    let g = RgbaGrid::new(4, 3);
    assert_eq!(g.width, 4);
    assert_eq!(g.height, 3);
    assert_eq!(g.pixels.len(), 12);
    assert!(g.pixels.iter().all(|&p| p == [0, 0, 0, 0]));
}

#[test]
fn grid_set_and_get_pixel_in_bounds() {
    let mut g = RgbaGrid::new(3, 3);
    g.set_pixel(2, 1, [10, 20, 30, 255]);
    assert_eq!(g.get_pixel(2, 1), [10, 20, 30, 255]);
    assert_eq!(g.get_pixel(0, 0), [0, 0, 0, 0]);
}

#[test]
fn grid_out_of_bounds_set_and_get_are_safe() {
    let mut g = RgbaGrid::new(2, 2);
    g.set_pixel(99, 99, [255, 0, 0, 255]);
    assert_eq!(g.get_pixel(99, 99), [0, 0, 0, 0]);
    assert_eq!(g.get_pixel(2, 0), [0, 0, 0, 0]);
}

#[test]
fn grid_scale_clamps_tiny_factor_0_01_to_0_1() {
    let g = RgbaGrid::new(20, 20);
    let s = g.scale(0.01);
    assert_eq!(s.width, 2);
    assert_eq!(s.height, 2);
}

#[test]
fn grid_scale_factor_0_1_exact() {
    let g = RgbaGrid::new(20, 10);
    let s = g.scale(0.1);
    assert_eq!(s.width, 2);
    assert_eq!(s.height, 1);
}

#[test]
fn grid_scale_factor_0_5() {
    let g = render_builtin_pet_grid("boba").unwrap();
    let s = g.scale(0.5);
    assert_eq!(s.width, 8);
    assert_eq!(s.height, 8);
}

#[test]
fn grid_scale_factor_1_0_preserves_grid_exactly() {
    let g = render_builtin_pet_grid("kira").unwrap();
    let s = g.scale(1.0);
    assert_eq!(s, g);
}

#[test]
fn grid_scale_factor_2_0_doubles_dimensions() {
    let g = render_builtin_pet_grid("luna").unwrap();
    let s = g.scale(2.0);
    assert_eq!(s.width, 32);
    assert_eq!(s.height, 32);
}

#[test]
fn grid_scale_factor_3_0_triples_dimensions() {
    let g = render_builtin_pet_grid("darcy").unwrap();
    let s = g.scale(3.0);
    assert_eq!(s.width, 48);
    assert_eq!(s.height, 48);
}

#[test]
fn grid_scale_clamps_huge_factor_99_0_to_3_0() {
    let g = RgbaGrid::new(10, 10);
    let s = g.scale(99.0);
    assert_eq!(s.width, 30);
    assert_eq!(s.height, 30);
}

#[test]
fn grid_scale_negative_factor_clamps_to_minimum() {
    let g = RgbaGrid::new(4, 4);
    let s = g.scale(-5.0);
    assert_eq!(s.width, 1);
    assert_eq!(s.height, 1);
}

#[test]
fn grid_scale_nan_defaults_to_1_0() {
    let g = RgbaGrid::new(5, 7);
    let s = g.scale(f64::NAN);
    assert_eq!(s.width, 5);
    assert_eq!(s.height, 7);
}

#[test]
fn grid_scale_infinity_defaults_to_1_0() {
    let g = RgbaGrid::new(5, 7);
    let s = g.scale(f64::INFINITY);
    assert_eq!(s.width, 5);
    assert_eq!(s.height, 7);
}

#[test]
fn grid_scale_zero_sized_grid_returns_1x1() {
    let g = RgbaGrid::new(0, 0);
    let s = g.scale(2.0);
    assert_eq!(s.width, 1);
    assert_eq!(s.height, 1);
}

#[test]
fn grid_scale_nearest_neighbor_preserves_quadrant_colors() {
    let mut g = RgbaGrid::new(2, 2);
    g.set_pixel(0, 0, [255, 0, 0, 255]);
    g.set_pixel(1, 0, [0, 255, 0, 255]);
    g.set_pixel(0, 1, [0, 0, 255, 255]);
    g.set_pixel(1, 1, [255, 255, 0, 255]);
    let s = g.scale(2.0);
    assert_eq!(s.get_pixel(0, 0), [255, 0, 0, 255]);
    assert_eq!(s.get_pixel(1, 1), [255, 0, 0, 255]);
    assert_eq!(s.get_pixel(2, 0), [0, 255, 0, 255]);
    assert_eq!(s.get_pixel(0, 2), [0, 0, 255, 255]);
    assert_eq!(s.get_pixel(3, 3), [255, 255, 0, 255]);
}

#[test]
fn grid_json_roundtrip_exact() {
    let g = render_builtin_pet_grid("hermes").unwrap();
    let json = g.to_json().unwrap();
    let back = RgbaGrid::from_json(&json).unwrap();
    assert_eq!(g, back);
}

#[test]
fn grid_from_json_rejects_invalid_payload() {
    assert!(RgbaGrid::from_json("{not valid json").is_err());
    assert!(RgbaGrid::from_json(r#"{"width": 2}"#).is_err());
}

#[test]
fn bmp_header_magic_bm() {
    let g = RgbaGrid::new(2, 2);
    let bmp = g.encode_bmp_bytes();
    assert_eq!(&bmp[0..2], b"BM");
}

#[test]
fn bmp_file_size_matches_54_plus_4wh() {
    let g = RgbaGrid::new(4, 3);
    let bmp = g.encode_bmp_bytes();
    let expected = 54 + 4 * 3 * 4;
    assert_eq!(bmp.len(), expected);
    let declared = u32::from_le_bytes(bmp[2..6].try_into().unwrap()) as usize;
    assert_eq!(declared, expected);
}

#[test]
fn bmp_pixel_offset_is_54() {
    let bmp = RgbaGrid::new(1, 1).encode_bmp_bytes();
    let offset = u32::from_le_bytes(bmp[10..14].try_into().unwrap());
    assert_eq!(offset, 54);
}

#[test]
fn bmp_dib_header_size_is_40() {
    let bmp = RgbaGrid::new(1, 1).encode_bmp_bytes();
    let dib = u32::from_le_bytes(bmp[14..18].try_into().unwrap());
    assert_eq!(dib, 40);
}

#[test]
fn bmp_dimensions_recorded_in_dib_header() {
    let bmp = RgbaGrid::new(7, 5).encode_bmp_bytes();
    let w = i32::from_le_bytes(bmp[18..22].try_into().unwrap());
    let h = i32::from_le_bytes(bmp[22..26].try_into().unwrap());
    assert_eq!(w, 7);
    assert_eq!(h, 5);
}

#[test]
fn bmp_planes_1_bpp_32_compression_0() {
    let bmp = RgbaGrid::new(2, 2).encode_bmp_bytes();
    let planes = u16::from_le_bytes(bmp[26..28].try_into().unwrap());
    let bpp = u16::from_le_bytes(bmp[28..30].try_into().unwrap());
    let comp = u32::from_le_bytes(bmp[30..34].try_into().unwrap());
    assert_eq!(planes, 1);
    assert_eq!(bpp, 32);
    assert_eq!(comp, 0);
}

#[test]
fn bmp_encodes_bgra_order_and_bottom_up_rows() {
    let mut g = RgbaGrid::new(1, 2);
    g.set_pixel(0, 0, [10, 20, 30, 255]); // top row -> written second
    g.set_pixel(0, 1, [40, 50, 60, 200]); // bottom row -> written first
    let bmp = g.encode_bmp_bytes();
    assert_eq!(&bmp[54..58], &[60, 50, 40, 200]);
    assert_eq!(&bmp[58..62], &[30, 20, 10, 255]);
}

#[test]
fn bmp_image_size_field_matches_pixel_array() {
    let bmp = RgbaGrid::new(16, 16).encode_bmp_bytes();
    let img_sz = u32::from_le_bytes(bmp[34..38].try_into().unwrap());
    assert_eq!(img_sz, 16 * 16 * 4);
}

#[test]
fn bmp_zero_grid_is_valid_54_byte_header() {
    let bmp = RgbaGrid::new(0, 0).encode_bmp_bytes();
    assert_eq!(bmp.len(), 54);
    assert_eq!(&bmp[0..2], b"BM");
}

// ── 3. Protocol detection & renderer edge cases (31 tests) ──────────────────

#[test]
fn detect_override_kitty() {
    assert_eq!(
        detect_sprite_protocol_from_env(Some("kitty"), None, Some("iTerm.app"), Some("xterm-sixel")),
        SpriteProtocol::Kitty
    );
}

#[test]
fn detect_override_iterm2_and_iterm() {
    assert_eq!(
        detect_sprite_protocol_from_env(Some("iterm2"), Some("1"), None, None),
        SpriteProtocol::ITerm2
    );
    assert_eq!(
        detect_sprite_protocol_from_env(Some("ITERM"), Some("1"), None, None),
        SpriteProtocol::ITerm2
    );
}

#[test]
fn detect_override_sixel() {
    assert_eq!(
        detect_sprite_protocol_from_env(Some("sixel"), Some("1"), None, None),
        SpriteProtocol::Sixel
    );
}

#[test]
fn detect_override_unicode_aliases() {
    for alias in ["unicode", "halfblock", "unicode-halfblock", "unicode_halfblock", "ansi"] {
        assert_eq!(
            detect_sprite_protocol_from_env(Some(alias), Some("1"), Some("iTerm.app"), None),
            SpriteProtocol::UnicodeHalfBlock
        );
    }
}

#[test]
fn detect_unknown_override_falls_through_to_env() {
    assert_eq!(
        detect_sprite_protocol_from_env(Some("bogus"), Some("42"), None, None),
        SpriteProtocol::Kitty
    );
}

#[test]
fn detect_kitty_window_id() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, Some("7"), None, Some("xterm-256color")),
        SpriteProtocol::Kitty
    );
}

#[test]
fn detect_empty_kitty_window_id_ignored() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, Some("   "), None, Some("xterm-256color")),
        SpriteProtocol::UnicodeHalfBlock
    );
}

#[test]
fn detect_term_program_iterm_app() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, Some("iTerm.app"), None),
        SpriteProtocol::ITerm2
    );
}

#[test]
fn detect_term_program_wezterm() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, Some("WezTerm"), None),
        SpriteProtocol::ITerm2
    );
}

#[test]
fn detect_term_program_ghostty() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, Some("ghostty"), None),
        SpriteProtocol::Kitty
    );
}

#[test]
fn detect_term_program_foot_sixel() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, Some("foot"), None),
        SpriteProtocol::Sixel
    );
}

#[test]
fn detect_term_program_contour_sixel() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, Some("Contour"), None),
        SpriteProtocol::Sixel
    );
}

#[test]
fn detect_term_xterm_kitty() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, None, Some("xterm-kitty")),
        SpriteProtocol::Kitty
    );
}

#[test]
fn detect_term_xterm_ghostty() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, None, Some("xterm-ghostty")),
        SpriteProtocol::Kitty
    );
}

#[test]
fn detect_term_sixel_variants() {
    for term in ["xterm-sixel", "mlterm", "yaft-256color", "vt340", "foot-extra"] {
        assert_eq!(
            detect_sprite_protocol_from_env(None, None, None, Some(term)),
            SpriteProtocol::Sixel
        );
    }
}

#[test]
fn detect_default_fallback_is_unicode_halfblock() {
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, Some("vscode"), Some("xterm-256color")),
        SpriteProtocol::UnicodeHalfBlock
    );
    assert_eq!(
        detect_sprite_protocol_from_env(None, None, None, None),
        SpriteProtocol::UnicodeHalfBlock
    );
}

#[test]
fn detect_sprite_protocol_from_process_env_never_panics() {
    let proto = detect_sprite_protocol();
    assert!(matches!(
        proto,
        SpriteProtocol::UnicodeHalfBlock
            | SpriteProtocol::Kitty
            | SpriteProtocol::ITerm2
            | SpriteProtocol::Sixel
    ));
}

#[test]
fn unicode_halfblock_both_opaque_emits_fg_and_bg_upper_half() {
    let mut g = RgbaGrid::new(1, 2);
    g.set_pixel(0, 0, [10, 20, 30, 255]);
    g.set_pixel(0, 1, [40, 50, 60, 255]);
    let s = render_unicode_halfblock(&g);
    assert_eq!(s, "\x1b[38;2;10;20;30m\x1b[48;2;40;50;60m▀\x1b[0m");
}

#[test]
fn unicode_halfblock_top_only_opaque_emits_upper_half_default_bg() {
    let mut g = RgbaGrid::new(1, 2);
    g.set_pixel(0, 0, [10, 20, 30, 255]);
    let s = render_unicode_halfblock(&g);
    assert_eq!(s, "\x1b[38;2;10;20;30m\x1b[49m▀\x1b[0m");
}

#[test]
fn unicode_halfblock_bottom_only_opaque_emits_lower_half() {
    let mut g = RgbaGrid::new(1, 2);
    g.set_pixel(0, 1, [70, 80, 90, 255]);
    let s = render_unicode_halfblock(&g);
    assert_eq!(s, "\x1b[38;2;70;80;90m\x1b[49m▄\x1b[0m");
}

#[test]
fn unicode_halfblock_both_transparent_emits_space() {
    let g = RgbaGrid::new(1, 2);
    let s = render_unicode_halfblock(&g);
    assert_eq!(s, "\x1b[0m \x1b[0m");
}

#[test]
fn unicode_halfblock_odd_height_pads_bottom_transparent() {
    let mut g = RgbaGrid::new(1, 3);
    g.set_pixel(0, 0, [1, 2, 3, 255]);
    g.set_pixel(0, 1, [4, 5, 6, 255]);
    g.set_pixel(0, 2, [7, 8, 9, 255]);
    let s = render_unicode_halfblock(&g);
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[1].contains("\x1b[49m▀"));
}

#[test]
fn unicode_halfblock_empty_grid_returns_empty_string() {
    assert_eq!(render_unicode_halfblock(&RgbaGrid::new(0, 0)), "");
}

#[test]
fn kitty_small_grid_is_single_chunk_m0() {
    let g = RgbaGrid::new(2, 2);
    let s = render_kitty(&g);
    assert!(s.starts_with("\x1b_Ga=T,f=32,s=2,v=2,m=0;"));
    assert_eq!(s.matches("\x1b_G").count(), 1);
    assert!(s.ends_with("\x1b\\"));
}

#[test]
fn kitty_large_grid_chunks_at_4096_bytes() {
    // 48x48x4 = 9216 bytes -> ~12288 base64 chars -> 3 chunks (m=1, m=1, m=0)
    let g = render_builtin_pet_grid("boba").unwrap().scale(3.0);
    let s = render_kitty(&g);
    assert_eq!(s.matches("\x1b_G").count(), 3);
    assert!(s.starts_with("\x1b_Ga=T,f=32,s=48,v=48,m=1;"));
    assert!(s.contains("\x1b_Gm=1;"));
    assert!(s.contains("\x1b_Gm=0;"));
    assert!(s.ends_with("\x1b\\"));
}

#[test]
fn iterm2_embeds_base64_bmp_and_exact_size() {
    let g = RgbaGrid::new(3, 2);
    let expected_size = g.encode_bmp_bytes().len();
    let s = render_iterm2(&g);
    assert!(s.starts_with(&format!(
        "\x1b]1337;File=inline=1;width=3px;height=2px;size={expected_size}:"
    )));
    assert!(s.ends_with('\x07'));
    let payload = s.split(':').nth(1).unwrap().trim_end_matches('\x07');
    // "BM" (0x42, 0x4D) + 78 (0x4E) -> base64 starts with "Qk1"
    assert!(payload.starts_with("Qk1"));
}

#[test]
fn sixel_starts_with_dcs_and_ends_with_st() {
    let g = render_builtin_pet_grid("jule").unwrap();
    let s = render_sixel(&g);
    assert!(s.starts_with("\x1bPq\"1;1;16;16"));
    assert!(s.ends_with("\x1b\\"));
}

#[test]
fn sixel_defines_rgb_color_registers_and_bands() {
    let mut g = RgbaGrid::new(2, 12);
    g.set_pixel(0, 0, [255, 0, 0, 255]);
    g.set_pixel(1, 0, [0, 255, 0, 255]);
    g.set_pixel(0, 6, [0, 0, 255, 255]);
    let s = render_sixel(&g);
    assert!(s.contains("#0;2;100;0;0"));
    assert!(s.contains("#1;2;0;100;0"));
    assert!(s.contains("#2;2;0;0;100"));
    assert!(s.contains('$'), "multi-color band must emit carriage return '$'");
    assert!(s.contains('-'), "12px tall image must emit band separator '-'");
}

#[test]
fn sixel_all_transparent_grid_emits_valid_empty_sequence() {
    let g = RgbaGrid::new(4, 4);
    let s = render_sixel(&g);
    assert_eq!(s, "\x1bPq\"1;1;4;4\x1b\\");
}

#[test]
fn sixel_all_six_pets_render_cleanly() {
    for pet in builtin_pets() {
        let g = render_builtin_pet_grid(pet.slug).unwrap();
        let s = render_sprite(&g, SpriteProtocol::Sixel);
        assert!(s.starts_with("\x1bPq\"1;1;16;16"));
        assert!(s.contains("#0;2;"));
        assert!(s.ends_with("\x1b\\"));
    }
}

#[test]
fn render_sprite_matches_individual_protocol_functions() {
    let g = render_builtin_pet_grid("boba").unwrap();
    assert_eq!(render_sprite(&g, SpriteProtocol::UnicodeHalfBlock), render_unicode_halfblock(&g));
    assert_eq!(render_sprite(&g, SpriteProtocol::Kitty), render_kitty(&g));
    assert_eq!(render_sprite(&g, SpriteProtocol::ITerm2), render_iterm2(&g));
    assert_eq!(render_sprite(&g, SpriteProtocol::Sixel), render_sixel(&g));
}

// ── 4. TUI state safety & Clarify out-of-bounds regression tests (15 tests) ─

#[test]
fn clarify_single_select_out_of_bounds_index_does_not_panic() {
    let mut s = TuiState::new();
    s.mode = Mode::Clarify {
        id: "c-oob-1".into(),
        questions: vec![json!({ "qid": "q0", "question": "Pick?", "choices": ["OnlyOne"] })],
        current: 0,
        selected: vec![99], // out of bounds!
        answers: Map::new(),
    };
    let (out, quit) = s.handle_key(Key::Enter);
    assert!(!quit);
    assert!(out.is_empty());
}

#[test]
fn clarify_multi_select_out_of_bounds_indices_do_not_panic() {
    let mut s = TuiState::new();
    s.mode = Mode::Clarify {
        id: "c-oob-2".into(),
        questions: vec![json!({
            "qid": "q0",
            "question": "Pick many?",
            "choices": ["A", "B"],
            "multi_select": true
        })],
        current: 0,
        selected: vec![10, 20], // all out of bounds!
        answers: Map::new(),
    };
    let (out, quit) = s.handle_key(Key::Enter);
    assert!(!quit);
    assert!(out.is_empty());
}

#[test]
fn clarify_multi_select_mixed_valid_and_oob_filters_valid() {
    let mut s = TuiState::new();
    s.mode = Mode::Clarify {
        id: "c-oob-3".into(),
        questions: vec![json!({
            "qid": "q0",
            "question": "Pick?",
            "choices": ["Alpha", "Beta"],
            "multi_select": true
        })],
        current: 0,
        selected: vec![1, 50],
        answers: Map::new(),
    };
    let (out, quit) = s.handle_key(Key::Enter);
    assert!(!quit);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].params["answers"]["q0"], json!(["Beta"]));
}

#[test]
fn clarify_empty_selection_enter_stays_in_modal() {
    let mut s = TuiState::new();
    s.mode = Mode::Clarify {
        id: "c-empty".into(),
        questions: vec![json!({ "qid": "q0", "question": "Pick?", "choices": ["A", "B"] })],
        current: 0,
        selected: vec![],
        answers: Map::new(),
    };
    let (out, _) = s.handle_key(Key::Enter);
    assert!(out.is_empty());
    assert!(matches!(s.mode, Mode::Clarify { .. }));
}

#[test]
fn clarify_open_ended_whitespace_only_stays_in_modal() {
    let mut s = TuiState::new();
    s.mode = Mode::Clarify {
        id: "c-ws".into(),
        questions: vec![json!({ "qid": "q0", "question": "Name?" })],
        current: 0,
        selected: vec![],
        answers: Map::new(),
    };
    s.input = "   ".into();
    let (out, _) = s.handle_key(Key::Enter);
    assert!(out.is_empty());
}

#[test]
fn tui_initial_state_is_chat_mode_idle() {
    let s = TuiState::new();
    assert!(matches!(s.mode, Mode::Chat));
    assert!(!s.status.turn_active);
    assert!(s.input.is_empty());
}

#[test]
fn tui_quit_key_sets_quit_flag_when_idle_and_empty() {
    let mut s = TuiState::new();
    let (_, quit) = s.handle_key(Key::Quit);
    assert!(quit);
}

#[test]
fn tui_approval_choice_1_approves() {
    let mut s = TuiState::new();
    s.handle_client_msg(None, "approval_pending", &json!({ "id": "ap1", "tool_name": "fs" }));
    let (out, _) = s.handle_key(Key::Char('1'));
    assert_eq!(out[0].method, "approval.answer");
    assert_eq!(out[0].params["decision"], "approve");
}

#[test]
fn tui_approval_choice_3_approves_pattern() {
    let mut s = TuiState::new();
    s.handle_client_msg(None, "approval_pending", &json!({ "id": "ap2", "tool_name": "fs" }));
    let (out, _) = s.handle_key(Key::Char('3'));
    assert_eq!(out[0].params["decision"], "approve_pattern");
}

#[test]
fn tui_approval_esc_closes_modal_without_rpc() {
    let mut s = TuiState::new();
    s.handle_client_msg(None, "approval_pending", &json!({ "id": "ap3", "tool_name": "fs" }));
    let (out, quit) = s.handle_key(Key::Esc);
    assert!(!quit);
    assert!(out.is_empty());
    assert!(matches!(s.mode, Mode::Chat));
}

#[test]
fn tui_scroll_down_saturates_at_zero() {
    let mut s = TuiState::new();
    s.handle_key(Key::PageDown);
    assert_eq!(s.scroll_offset, 0);
}

#[test]
fn tui_backspace_on_empty_input_is_safe() {
    let mut s = TuiState::new();
    s.handle_key(Key::Backspace);
    assert!(s.input.is_empty());
}

#[test]
fn tui_paste_into_empty_input_preserves_unicode() {
    let mut s = TuiState::new();
    s.handle_key(Key::Paste("🌈 Hermes 🚀".into()));
    assert_eq!(s.input, "🌈 Hermes 🚀");
}

#[test]
fn tui_sessions_esc_returns_to_chat() {
    let mut s = TuiState::new();
    s.handle_key(Key::Char('s'));
    assert!(matches!(s.mode, Mode::Sessions));
    s.handle_key(Key::Esc);
    assert!(matches!(s.mode, Mode::Chat));
}

#[test]
fn tui_model_picker_esc_returns_to_chat() {
    let mut s = TuiState::new();
    s.handle_key(Key::Char('m'));
    assert!(matches!(s.mode, Mode::ModelPicker { .. }));
    s.handle_key(Key::Esc);
    assert!(matches!(s.mode, Mode::Chat));
}
