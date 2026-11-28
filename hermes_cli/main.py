"""main — Bridge vom Python-Launcher ``hermes`` zur Rust-CLI-Binary.

Verhalten wie die installierte ``hermes``-Command: alle Subcommands
(gateway, cron, doctor, config, sessions, ...) werden unverändert an die
Rust-Binary weitergereicht und deren Exit-Code wird zurückgegeben.

Auflösungsreihenfolge der Binary:
1. Env ``HERMES_RUST_BIN`` (expliziter Override)
2. ``<repo>/bin/hermes.exe``, dann ``<repo>/bin/hermes-cli.exe``
3. ``%LOCALAPPDATA%\\rusty-hermes\\bin\\hermes.exe`` (installierte Kopie)
4. ``hermes`` auf dem PATH
"""

import os
import shutil
import subprocess
import sys


def _find_rust_bin():
    env = os.environ.get("HERMES_RUST_BIN")
    if env and os.path.exists(env):
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(here)
    candidates = [
        os.path.join(repo_root, "bin", "hermes.exe"),
        os.path.join(repo_root, "bin", "hermes-cli.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\rusty-hermes\bin\hermes.exe"),
        shutil.which("hermes") or "",
    ]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    exe = _find_rust_bin()
    if not exe:
        print(
            "hermes_cli: Rust-CLI-Binary nicht gefunden. Gesucht: HERMES_RUST_BIN, "
            "<repo>\\bin\\hermes.exe, %LOCALAPPDATA%\\rusty-hermes\\bin\\hermes.exe, PATH.",
            file=sys.stderr,
        )
        return 127
    try:
        return subprocess.call([exe] + argv)
    except OSError as exc:
        print(f"hermes_cli: Start fehlgeschlagen: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
