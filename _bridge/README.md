# Python Bridge Shim (WP-0.3 spike)

`bootstrap.py` runs inside a vendored CPython and lets the Rust side load upstream Hermes
plugins **unmodified** over stdio JSON-RPC. Stdlib only — no pip packages.

## Protocol

One JSON object per line on stdin/stdout. Anything logged goes to stderr, never stdout.

Request:

```json
{"id": 1, "method": "init", "params": {"plugin_dir": "/path/to/plugin", "kind": "general"}}
```

Response (success): `{"id": 1, "ok": true, "result": ...}`
Response (failure): `{"id": 1, "ok": false, "error": "<message>"}` — the shim keeps serving.

### Methods

| method | params | result |
|--------|--------|--------|
| `init` | `plugin_dir` (path), `kind` (`general` \| `platform-adapter`), optional `module_name` (default `"adapter"`) | general: `{"name": <dir name>, "hooks": [...], "tools": []}` — imports the plugin package from `plugin_dir` without modifying it (spec built from `<plugin_dir>/__init__.py`, module name = directory name, mirroring upstream `plugins/plugin_loader.py`), calls `register(ctx)` with a shim context that records hook registrations. platform-adapter: `{"name": <dir name>, "classes": [...], "functions": [...]}` — imports `<plugin_dir>/<module_name>.py` and introspects it only (no servers/threads started by the shim). |
| `hook` | `hook` (registered name), `args` (object) | JSON-serialized return value of the hook called with `**args` (`None` → `null`). Unknown hook / no plugin loaded → `ok=false`. |
| `ping` | — | `"pong"` |

## Missing third-party modules

Upstream plugins import packages that a bare CPython does not have (e.g. `ruamel.yaml`,
`aiohttp`) or Unix-only stdlib on Windows (`fcntl`, `termios`). A meta-path finder auto-stubs
**only** modules no other finder can resolve, so resolvable modules are never shadowed and the
plugin files stay unmodified. Stubs are permissive (callable classes; `*Error`/`*Exception`
names subclass `BaseException`) — enough for import + introspection, not a real implementation.

## Run manually

```bat
set PY=%PYTHON_EXE%
echo {"id": 1, "method": "init", "params": {"plugin_dir": "<UPSTREAM_HERMES_DIR>\\plugins\\security-guidance", "kind": "general"}} | %PY% <HERMES_ROOT>\_bridge\bootstrap.py
```

Expected: one line `{"id": 1, "ok": true, "result": {"name": "security-guidance", "hooks": ["pre_tool_call", "transform_tool_result"], "tools": []}}`.
