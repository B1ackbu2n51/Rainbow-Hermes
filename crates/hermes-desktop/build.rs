//! WP-8.1: Tauri v2 build support — validates tauri.conf.json, embeds the static ui/ assets
//! and (on Windows) generates the .rc resource file with version info + app icon.
fn main() {
    tauri_build::build();
}
