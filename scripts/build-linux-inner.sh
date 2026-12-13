#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="/work"
cd "$PROJECT_ROOT"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/target-linux}"
TARGET_RELEASE="$CARGO_TARGET_DIR/release"
PAYLOAD_DIR="$PROJECT_ROOT/crates/hermes-installer/payload-linux"
OUT_DIR="$PROJECT_ROOT/bin/linux"
LINUX_VARIANT="${HERMES_LINUX_VARIANT:-standard}"
TL_ROOT="${HERMES_TL_DIR:-$PROJECT_ROOT/local-tl}"
if [ ! -d "$TL_ROOT" ] && [ -d "/local-tl" ]; then
    TL_ROOT="/local-tl"
fi

PKG_VERSION="$(tr -d '\r' < "$PROJECT_ROOT/Cargo.toml" | sed -n '/^\[workspace\.package\]/,/^\[/{s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p}' | head -n1)"
if [ -z "$PKG_VERSION" ]; then
    echo "Fehler: Konnte [workspace.package] version nicht aus Cargo.toml lesen." >&2
    exit 1
fi

echo "=========================================="
echo "  Rusty Hermes - Linux Build & Packaging  "
echo "=========================================="
echo "Version    : v$PKG_VERSION"
echo "Variant    : $LINUX_VARIANT"
echo "Target Dir : $CARGO_TARGET_DIR"
echo "Output Dir : $OUT_DIR"

echo ""
echo "[1/6] Kompiliere hermes-desktop & hermes-cli (release)..."
cargo build --release -p hermes-desktop -p hermes-cli

echo ""
echo "[2/6] Synchronisiere Linux-Payload fuer hermes-installer..."
mkdir -p "$PAYLOAD_DIR"
cp -f "$TARGET_RELEASE/hermes-desktop" "$PAYLOAD_DIR/hermes-desktop"
cp -f "$TARGET_RELEASE/hermes-cli" "$PAYLOAD_DIR/hermes-cli"
chmod 0755 "$PAYLOAD_DIR/hermes-desktop" "$PAYLOAD_DIR/hermes-cli"

mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR"/hermes-installer-linux-x86_64-v* "$OUT_DIR"/rusty-hermes_*_amd64.deb "$OUT_DIR/hermes"
cp -f "$PAYLOAD_DIR/hermes-desktop" "$OUT_DIR/hermes-desktop"
cp -f "$PAYLOAD_DIR/hermes-cli" "$OUT_DIR/hermes-cli"
cp -f "$PAYLOAD_DIR/hermes-cli" "$OUT_DIR/rusty_hermes"
chmod 0755 "$OUT_DIR/hermes-desktop" "$OUT_DIR/hermes-cli" "$OUT_DIR/rusty_hermes"

SMOKE_HOME=""
SMOKE_BIN=""
SMOKE_TL_HOME=""
SMOKE_TL_BIN=""
DEB_STAGE=""
DEB_TL_STAGE=""
trap 'rm -rf "$SMOKE_HOME" "$SMOKE_BIN" "$SMOKE_TL_HOME" "$SMOKE_TL_BIN" "$DEB_STAGE" "$DEB_TL_STAGE"' EXIT

build_deb_pkg() {
    local deb_name="$1"
    local deb_version="$2"
    local is_tl="$3"
    local stage_dir="$4"

    install -d -m 0755 \
        "$stage_dir/DEBIAN" \
        "$stage_dir/usr/bin" \
        "$stage_dir/usr/share/applications" \
        "$stage_dir/usr/share/icons/hicolor/128x128/apps" \
        "$stage_dir/usr/share/rusty-hermes/default-state"

    install -m 0755 "$OUT_DIR/hermes-desktop" "$stage_dir/usr/bin/hermes-desktop"
    install -m 0755 "$OUT_DIR/hermes-cli" "$stage_dir/usr/bin/hermes-cli"
    ln -sf "hermes-desktop" "$stage_dir/usr/bin/rusty-hermes-desktop"
    ln -sf "hermes-cli" "$stage_dir/usr/bin/rusty_hermes"

    install -m 0644 "$PROJECT_ROOT/crates/hermes-desktop/icons/128x128.png" \
        "$stage_dir/usr/share/icons/hicolor/128x128/apps/rusty-hermes.png"

    cat > "$stage_dir/usr/share/applications/rusty-hermes.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Rainbow Hermes
Comment=Rainbow Hermes AI Coding Agent
Exec="/usr/bin/hermes-desktop" %U
Icon=rusty-hermes
Terminal=false
Categories=Development;Utility;
StartupWMClass=hermes-desktop
EOF
    chmod 0644 "$stage_dir/usr/share/applications/rusty-hermes.desktop"

    tar -C "$PROJECT_ROOT/default-state" \
        --exclude='./artifacts' \
        --exclude='./media' \
        --exclude='./screenshots' \
        --exclude='./workspace' \
        --exclude='./backups' \
        --exclude='*.db' \
        --exclude='*.db-shm' \
        --exclude='*.db-wal' \
        --exclude='*.db-journal' \
        --exclude='MEMORY.md' \
        --exclude='USER.md' \
        --exclude='MEMORY_ARCHIVE.md' \
        --exclude='FOLDER_MEMORY.md' \
        -cf - . | tar -C "$stage_dir/usr/share/rusty-hermes/default-state" -xf -

    if [ "$is_tl" = "1" ]; then
        mkdir -p "$stage_dir/usr/share/rusty-hermes/default-state/skills"
        if [ -d "$TL_ROOT/skills" ]; then
            tar -C "$TL_ROOT/skills" -cf - . | tar -C "$stage_dir/usr/share/rusty-hermes/default-state/skills" -xf -
        fi
        if [ -d "$TL_ROOT/default-state-skills" ]; then
            tar -C "$TL_ROOT/default-state-skills" -cf - . | tar -C "$stage_dir/usr/share/rusty-hermes/default-state/skills" -xf -
        fi
        if [ -f "$stage_dir/usr/share/rusty-hermes/default-state/capability-seed.json" ]; then
            sed -i \
                -e 's/"build\.variant": "standard"/"build.variant": "tl"/g' \
                -e 's/"plugin\.timeline-erp-sync\.enabled": "false"/"plugin.timeline-erp-sync.enabled": "true"/g' \
                -e 's/"skill\.timeline-customization\.enabled": "false"/"skill.timeline-customization.enabled": "true"/g' \
                -e 's/"toolset\.timeline": "false"/"toolset.timeline": "true"/g' \
                "$stage_dir/usr/share/rusty-hermes/default-state/capability-seed.json"
            if command -v python3 >/dev/null 2>&1; then
                python3 -m json.tool "$stage_dir/usr/share/rusty-hermes/default-state/capability-seed.json" >/dev/null
            fi
        fi
    else
        rm -rf "$stage_dir/usr/share/rusty-hermes/default-state/skills"/timeline-* \
               "$stage_dir/usr/share/rusty-hermes/default-state/skills"/tl-path-init
    fi
    find "$stage_dir/usr/share/rusty-hermes/default-state" -type f \
        \( -iname 'memory.md' -o -iname 'user.md' -o -iname 'memory_archive.md' -o -iname 'folder_memory.md' \) \
        -delete

    cat > "$stage_dir/DEBIAN/control" <<EOF
Package: rusty-hermes
Version: ${deb_version}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: B1ackbu2n51
Depends: libwebkit2gtk-4.1-0, libgtk-3-0, libssl3, liblzma5
Recommends: nodejs, npm, python3, python3-pip
Description: Rainbow Hermes AI Coding Agent (Desktop + CLI)
 Self-contained native Rust coding assistant with local gateway,
 desktop WebKitGTK UI, CLI client, and bundled skills/plugins.
EOF
    chmod 0755 "$stage_dir/DEBIAN"
    chmod 0644 "$stage_dir/DEBIAN/control"

    dpkg-deb --build --root-owner-group "$stage_dir" "$OUT_DIR/$deb_name"
    dpkg-deb --info "$OUT_DIR/$deb_name"
}

if [ "$LINUX_VARIANT" = "standard" ] || [ "$LINUX_VARIANT" = "both" ]; then
    echo ""
    echo "[3/6] Kompiliere & teste hermes-installer (Standard, ohne Timeline-Skills)..."
    HERMES_BUILD_VARIANT=standard cargo build --release -p hermes-installer
    HERMES_BUILD_VARIANT=standard cargo test -p hermes-installer

    cp -f "$TARGET_RELEASE/hermes-installer" "$OUT_DIR/hermes-installer-linux-x86_64"
    cp -f "$TARGET_RELEASE/hermes-installer" "$OUT_DIR/hermes-installer-linux-x86_64-v${PKG_VERSION}"
    chmod 0755 "$OUT_DIR/hermes-installer-linux-x86_64" "$OUT_DIR/hermes-installer-linux-x86_64-v${PKG_VERSION}"

    "$OUT_DIR/hermes-installer-linux-x86_64" --version | grep -q "v${PKG_VERSION}"

    SMOKE_HOME="$(mktemp -d /tmp/hermes-smoke-home.XXXXXX)"
    SMOKE_BIN="$(mktemp -d /tmp/hermes-smoke-bin.XXXXXX)"

    HOME="$SMOKE_HOME" XDG_DATA_HOME="$SMOKE_HOME/.local/share" \
        "$OUT_DIR/hermes-installer-linux-x86_64" --dir "$SMOKE_BIN" --no-extras --cli

    test -x "$SMOKE_BIN/hermes-desktop"
    test -x "$SMOKE_BIN/rusty-hermes-desktop"
    test -x "$SMOKE_BIN/hermes-cli"
    test -x "$SMOKE_BIN/rusty_hermes"
    ! test -e "$SMOKE_BIN/hermes"
    test -f "$SMOKE_HOME/.hermes/capability-seed.json"
    ! test -e "$SMOKE_HOME/.hermes/hermes.db"
    HOME="$SMOKE_HOME" "$SMOKE_BIN/rusty_hermes" config get ui.experience_mode | grep -q "easy"
    test -f "$SMOKE_HOME/.hermes/hermes.db"
    test -f "$SMOKE_HOME/.hermes/SOUL.md"
    test -f "$SMOKE_HOME/.hermes/AGENTS.md"
    ! test -e "$SMOKE_HOME/.hermes/MEMORY.md"
    ! test -e "$SMOKE_HOME/.hermes/USER.md"
    ! test -e "$SMOKE_HOME/.hermes/MEMORY_ARCHIVE.md"
    ! test -e "$SMOKE_HOME/.hermes/FOLDER_MEMORY.md"
    test -f "$SMOKE_HOME/.hermes/profiles/Blacky/AGENTS.md"
    test -f "$SMOKE_HOME/.hermes/skills/struktur-analyse/SKILL.md"
    ! test -e "$SMOKE_HOME/.hermes/skills/timeline-13-coding"
    test -f "$SMOKE_HOME/.hermes/skills/weather-visualizer/SKILL.md"
    test -f "$SMOKE_HOME/.hermes/skills/subagent-delegation/SKILL.md"
    test -f "$SMOKE_HOME/.hermes/skills/hermes-rust-port/SKILL.md"
    test -f "$SMOKE_HOME/.local/share/applications/rusty-hermes.desktop"
    test -f "$SMOKE_HOME/.local/share/icons/hicolor/128x128/apps/rusty-hermes.png"
    test -f "$SMOKE_HOME/.hermes/optional-mcps/bundled/package.json"
    test -f "$SMOKE_HOME/.hermes/optional-mcps/bundled/server-filesystem.cjs"
    test -f "$SMOKE_HOME/.hermes/optional-mcps/bundled/server-memory.cjs"
    test -f "$SMOKE_HOME/.hermes/optional-mcps/graphify/graphify_server.py"
    test -f "$SMOKE_HOME/.hermes/optional-mcps/graphify/manifest.yaml"
    echo "[OK] Smoke-Test Standard Linux-Installer bestanden."

    DEB_STAGE="$(mktemp -d /tmp/hermes-deb-staging.XXXXXX)"
    build_deb_pkg "rusty-hermes_${PKG_VERSION}_amd64.deb" "${PKG_VERSION}" "0" "$DEB_STAGE"
fi

if [ "$LINUX_VARIANT" = "tl" ] || [ "$LINUX_VARIANT" = "both" ]; then
    if [ ! -d "$TL_ROOT/skills" ] && [ ! -d "$TL_ROOT/default-state-skills" ]; then
        echo "Fehler: TL-Variante gewaehlt, aber weder local-tl/ noch $TL_ROOT existiert." >&2
        exit 1
    fi

    echo ""
    echo "[4/6] Kompiliere & teste hermes-installer (TL-Variante, mit Timeline-Skills)..."
    HERMES_BUILD_VARIANT=tl cargo build --release -p hermes-installer
    HERMES_BUILD_VARIANT=tl cargo test -p hermes-installer

    cp -f "$TARGET_RELEASE/hermes-installer" "$OUT_DIR/hermes-installer-linux-x86_64-v${PKG_VERSION}-TL"
    chmod 0755 "$OUT_DIR/hermes-installer-linux-x86_64-v${PKG_VERSION}-TL"
    if [ "$LINUX_VARIANT" = "tl" ]; then
        cp -f "$TARGET_RELEASE/hermes-installer" "$OUT_DIR/hermes-installer-linux-x86_64"
        chmod 0755 "$OUT_DIR/hermes-installer-linux-x86_64"
    fi

    SMOKE_TL_HOME="$(mktemp -d /tmp/hermes-smoke-tl-home.XXXXXX)"
    SMOKE_TL_BIN="$(mktemp -d /tmp/hermes-smoke-tl-bin.XXXXXX)"

    HOME="$SMOKE_TL_HOME" XDG_DATA_HOME="$SMOKE_TL_HOME/.local/share" \
        "$OUT_DIR/hermes-installer-linux-x86_64-v${PKG_VERSION}-TL" --dir "$SMOKE_TL_BIN" --no-extras --cli

    test -f "$SMOKE_TL_HOME/.hermes/skills/timeline-13-coding/SKILL.md"
    test -f "$SMOKE_TL_HOME/.hermes/skills/timeline-15-coding/SKILL.md"
    echo "[OK] Smoke-Test TL Linux-Installer bestanden."

    DEB_TL_STAGE="$(mktemp -d /tmp/hermes-deb-tl-staging.XXXXXX)"
    build_deb_pkg "rusty-hermes_${PKG_VERSION}-TL_amd64.deb" "${PKG_VERSION}-tl" "1" "$DEB_TL_STAGE"
fi

echo ""
echo "[5/6] Erzeuge SHA256SUMS.txt (+ optionale Ed25519-Signatur)..."
(
    cd "$OUT_DIR"
    rm -f SHA256SUMS.txt SHA256SUMS.txt.sig
    sha256sum * > SHA256SUMS.txt
)
if [ -n "${HERMES_SIGNING_KEY:-}" ]; then
    cargo run --quiet -p hermes-dev-tools -- sign-file --key "$HERMES_SIGNING_KEY" --file "$OUT_DIR/SHA256SUMS.txt"
    echo "[OK] Signatur erzeugt: $OUT_DIR/SHA256SUMS.txt.sig"
fi

echo ""
echo "[6/6] [OK] Linux-Build abgeschlossen: $OUT_DIR"
ls -lh "$OUT_DIR"
