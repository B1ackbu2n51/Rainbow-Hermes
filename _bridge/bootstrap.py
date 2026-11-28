#!/usr/bin/env python3
"""Line-oriented JSON-RPC bridge shim for the Hermes Rust port (WP-0.3 spike).

Protocol — one JSON object per line on stdin/stdout; all logs go to stderr:

  Request : {"id": <int>, "method": "init" | "hook" | "ping", "params": {...}}
  Response: {"id": <int>, "ok": true,  "result": ...}
            or {"id": <int>, "ok": false, "error": "<message>"}

Methods:
  init   params: plugin_dir (path string), kind ("general" | "platform-adapter"),
                module_name (optional string, default "adapter")
         general          -> import the plugin package from plugin_dir WITHOUT modifying it.
                             Mirrors upstream plugins/plugin_loader.py pragmatically: a spec is
                             built from <plugin_dir>/__init__.py with the directory name as module
                             name and submodule_search_locations=[plugin_dir], so relative imports
                             (``from . import patterns``) resolve; parent dir + plugin dir are also
                             added to sys.path. register(ctx) is then called with a shim
                             PluginContext that records hook registrations.
                             result = {"name": <dir name>, "hooks": [...], "tools": []}
         platform-adapter -> import <plugin_dir>/<module_name>.py and introspect it only (no
                             servers or threads are started by this shim; if the module itself
                             spawns background work at import time that is out of scope here).
                             result = {"name": <dir name>, "classes": [...], "functions": [...]}
  hook   params: hook (name string), args (object) -> call the registered hook with the decoded
         args as keyword arguments; result is the JSON-serialized return value (None becomes null).
         Unknown hook or missing plugin -> ok=false with a clear error.
  ping   -> result "pong".

Stdlib only, no pip packages. Modules that are genuinely unresolvable under this interpreter
(third-party dependencies, Unix-only stdlib modules on Windows) are auto-stubbed so upstream
plugins import unmodified; any module that resolves normally is never shadowed.
"""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import sys
import traceback
import types

# Mutable bridge state: hooks registered by the last successful init (general kind).
STATE: dict = {"hooks": {}}


def _log(message: str) -> None:
    print(f"[bridge] {message}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Auto-stub finder: keeps a bare CPython from choking on missing third-party or
# platform-specific modules. Never shadows a module that resolves normally.
# ---------------------------------------------------------------------------

class _Anything:
    """Permissive stand-in object: instantiable/callable with anything, falsy, attribute-transparent."""

    def __init__(self, *args, **kwargs):
        pass

    def __call__(self, *args, **kwargs):
        return self

    def __getattr__(self, name):
        return self

    def __iter__(self):
        return iter(())

    def __bool__(self):
        return False


class _StubLoader(importlib.abc.Loader):
    """Loader that installs a pre-built stub module (so attribute lookup works on it)."""

    def __init__(self, module: types.ModuleType) -> None:
        self._module = module

    def create_module(self, spec):  # noqa: D102 - importlib protocol
        return self._module

    def exec_module(self, module):  # noqa: D102 - importlib protocol
        pass


_STUB_ATTR_CACHE: dict[str, type] = {}


def _stub_attr(dotted_path: str) -> type:
    """A permissive class for <dotted_path>; exception-looking names subclass BaseException."""
    if dotted_path not in _STUB_ATTR_CACHE:
        leaf = dotted_path.rsplit(".", 1)[-1]
        bases = (_Anything, BaseException) if leaf.endswith(("Error", "Exception")) else (_Anything,)
        _STUB_ATTR_CACHE[dotted_path] = type(
            f"Stub{len(_STUB_ATTR_CACHE)}", bases, {"__getattr__": lambda self, name: self}
        )
    return _STUB_ATTR_CACHE[dotted_path]


def _make_stub_module(name: str) -> types.ModuleType:
    module = types.ModuleType(name)
    module.__path__ = []  # mark as package so submodule requests keep coming to us

    def _module_getattr(attr_name: str, _name: str = name):
        if attr_name.startswith("__") and attr_name.endswith("__"):
            raise AttributeError(attr_name)
        return _stub_attr(f"{_name}.{attr_name}")

    module.__getattr__ = _module_getattr  # PEP 562 module-level __getattr__
    return module


class _AutoStubFinder(importlib.abc.MetaPathFinder):
    """Meta path finder that stubs only modules no other finder can resolve."""

    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in sys.builtin_module_names:
            return None
        for finder in sys.meta_path:
            if finder is self:
                continue
            try:
                spec = finder.find_spec(name, path, target)
            except Exception:
                spec = None
            if spec is not None:
                return None  # resolvable normally -> never shadow it
        module = _make_stub_module(name)
        sys.modules[name] = module
        return importlib.machinery.ModuleSpec(name, _StubLoader(module), is_package=True)


def _install_stub_finder() -> None:
    sys.meta_path.insert(0, _AutoStubFinder())


# ---------------------------------------------------------------------------
# Shim PluginContext (upstream fallback equivalent of NoopPluginContext, but it
# records hook registrations).
# ---------------------------------------------------------------------------

class _ShimPluginContext:
    """Minimal PluginContext: register_hook is recorded, everything else no-ops."""

    def __init__(self) -> None:
        self.hooks: dict[str, callable] = {}

    def register_hook(self, name: str, fn) -> None:
        if not callable(fn):
            raise TypeError(f"register_hook({name!r}) expects a callable")
        self.hooks[name] = fn

    def register_tool(self, *args, **kwargs) -> None:  # tools out of scope for the spike
        pass

    def __getattr__(self, name: str):
        if name.startswith("__"):
            raise AttributeError(name)
        return lambda *args, **kwargs: None


# ---------------------------------------------------------------------------
# init handlers
# ---------------------------------------------------------------------------

def _exec_module_from_spec(spec, module_name: str) -> types.ModuleType:
    """module_from_spec + exec with sys.modules bookkeeping (upstream _new_module/_exec pattern)."""
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create import spec for module {module_name!r}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module


def _load_general(plugin_dir: str) -> dict:
    plugin_dir = os.path.abspath(os.path.normpath(plugin_dir))
    if not os.path.isdir(plugin_dir):
        raise NotADirectoryError(f"plugin_dir is not a directory: {plugin_dir}")
    init_file = os.path.join(plugin_dir, "__init__.py")
    if not os.path.isfile(init_file):
        raise FileNotFoundError(f"no __init__.py in plugin dir: {plugin_dir}")
    name = os.path.basename(plugin_dir)

    # Make the package and its submodules importable by bare name as well. Append (not
    # prepend) so sibling plugin dirs can never shadow stdlib modules (e.g. a platform
    # adapter dir named "signal" or "email").
    for extra in (os.path.dirname(plugin_dir), plugin_dir):
        if extra and extra not in sys.path:
            sys.path.append(extra)

    module = sys.modules.get(name)
    if module is None or not getattr(module, "__file__", None):
        spec = importlib.util.spec_from_file_location(
            name, init_file, submodule_search_locations=[plugin_dir]
        )
        module = _exec_module_from_spec(spec, name)

    register = getattr(module, "register", None)
    if not callable(register):
        raise AttributeError(f"plugin {name!r} does not expose a callable register(ctx)")
    ctx = _ShimPluginContext()
    register(ctx)
    STATE["hooks"] = ctx.hooks
    return {"name": name, "hooks": sorted(ctx.hooks), "tools": []}


def _load_adapter(plugin_dir: str, module_name: str) -> dict:
    plugin_dir = os.path.abspath(os.path.normpath(plugin_dir))
    if not os.path.isdir(plugin_dir):
        raise NotADirectoryError(f"plugin_dir is not a directory: {plugin_dir}")
    file_name = module_name if module_name.endswith(".py") else f"{module_name}.py"
    adapter_file = os.path.join(plugin_dir, file_name)
    if not os.path.isfile(adapter_file):
        raise FileNotFoundError(f"adapter module not found: {adapter_file}")

    # Upstream adapters import repo-level packages (gateway.*, agent.*, utils, ...);
    # append every ancestor of the plugin dir to sys.path so those resolve. Appending
    # keeps stdlib first — sibling adapter dirs are often named after stdlib modules
    # ("signal", "email") and must not shadow them.
    current = plugin_dir
    while True:
        if current not in sys.path:
            sys.path.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent

    mod_name = file_name[:-3] if file_name.endswith(".py") else file_name
    module = _exec_module_from_spec(importlib.util.spec_from_file_location(mod_name, adapter_file), mod_name)

    classes: list[str] = []
    functions: list[str] = []
    for attr_name in dir(module):
        if attr_name.startswith("_"):
            continue
        value = getattr(module, attr_name)
        if isinstance(value, type):
            classes.append(attr_name)
        elif callable(value):
            functions.append(attr_name)
    return {
        "name": os.path.basename(plugin_dir),
        "classes": sorted(classes),
        "functions": sorted(functions),
    }


def _handle_init(params: dict) -> dict:
    plugin_dir = params.get("plugin_dir")
    kind = params.get("kind")
    if not isinstance(plugin_dir, str) or not plugin_dir:
        raise ValueError("init.params.plugin_dir must be a path string")
    if kind == "general":
        return _load_general(plugin_dir)
    if kind == "platform-adapter":
        module_name = params.get("module_name") or "adapter"
        if not isinstance(module_name, str) or not module_name:
            raise ValueError("init.params.module_name must be a non-empty string")
        return _load_adapter(plugin_dir, module_name)
    raise ValueError(f"unknown init kind {kind!r} (expected 'general' or 'platform-adapter')")


# ---------------------------------------------------------------------------
# hook / ping handlers
# ---------------------------------------------------------------------------

def _jsonable(value):
    """Round-trip through JSON so the response is guaranteed serializable; None stays null."""
    return json.loads(json.dumps(value, default=repr))


def _handle_hook(params: dict) -> object:
    hooks = STATE.get("hooks") or {}
    if not hooks:
        raise RuntimeError("no plugin loaded — send an init request first")
    hook_name = params.get("hook")
    args = params.get("args", {})
    fn = hooks.get(hook_name)
    if fn is None:
        raise KeyError(f"unknown hook {hook_name!r} (registered: {sorted(hooks)})")
    if not isinstance(args, dict):
        raise ValueError("hook.params.args must be a JSON object of keyword arguments")
    return _jsonable(fn(**args))


# ---------------------------------------------------------------------------
# main loop
# ---------------------------------------------------------------------------

def _respond(request_id, ok: bool, payload) -> None:
    message = {"id": request_id, "ok": ok}
    if ok:
        message["result"] = payload
    else:
        message["error"] = str(payload)
    sys.stdout.write(json.dumps(message, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass
    _install_stub_finder()
    _log(f"bridge ready (python {sys.version.split()[0]})")

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        request_id = None
        try:
            request = json.loads(line)
            if not isinstance(request, dict):
                raise ValueError("request must be a JSON object")
            request_id = request.get("id")
            method = request.get("method")
            params = request.get("params") or {}
            if not isinstance(params, dict):
                raise ValueError("params must be a JSON object")
            if method == "init":
                result = _handle_init(params)
            elif method == "hook":
                result = _handle_hook(params)
            elif method == "ping":
                result = "pong"
            else:
                raise ValueError(f"unknown method {method!r} (expected init | hook | ping)")
            _respond(request_id, True, result)
        except Exception as exc:  # per-request isolation: keep serving after any failure
            traceback.print_exc(file=sys.stderr)
            _respond(request_id, False, f"{type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
