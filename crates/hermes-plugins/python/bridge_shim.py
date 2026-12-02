#!/usr/bin/env python3
"""Python plugin bridge runtime (WP-2.2) — full-lifecycle JSON-RPC shim over stdio.

Extends the WP-0.3 spike protocol (_bridge/bootstrap.py) from ``init | hook | ping`` to a
complete plugin lifecycle for all six upstream kind families:

  Request : {"id": <int>, "method": M, "params": {...}}   (one JSON object per line on stdin)
  Response: {"id": <int>, "ok": true,  "result": ...}
            or {"id": <int>, "ok": false, "error": "<message>", "error_type": "<ExcName>"}

Methods:
  load         params: plugin_dir (path), kind ("general" | "memory-provider" | "model-provider"
                       | "context-engine" | "image-gen" | "delegation" | "platform-adapter"),
                       module_name (optional, platform adapters; default "adapter"),
                       extra_sys_path (optional list of dirs appended to sys.path — e.g. the
                       upstream hermes-agent checkout root so ``agent.*`` / ``tools.*`` resolve),
                       force (optional bool: re-import even if this dir is already loaded).
               Imports the plugin exactly like upstream does for its kind and returns an info dict:
                 general          {"name", "hooks": [...], "tools": [{name, description}],
                                    "cli_commands": [...]}
                 memory-provider  {"name", "provider_name", "kind": "memory-provider",
                                    "tool_count"}
                 model-provider   {"name", "profiles": [{...JSON-safe profile fields...}]}
                 context-engine / image-gen / delegation
                                  {"name", "provider_name", "kind": ...}
                 platform-adapter {"name", "classes": [...], "functions": [...]}
  call_hook    params: name (str), payload (object of keyword arguments).
               general plugins: calls the hook registered under ``name`` with **payload.
               provider kinds:  calls the loaded instance's method ``name(**payload)`` — this is
                                 how lifecycle methods (initialize, sync_turn, prefetch, shutdown,
                                 route_task, generate, compress, ...) are driven.
  list_tools   params: {}. general: registered tools; memory-provider: get_tool_schemas();
               other provider kinds: [] (their surface is the instance method set).
  call_tool    params: name (str), args (object). general: tool handler(**args);
               memory-provider: handle_tool_call(name, args) — returns the JSON string verbatim;
               image-gen: generate(prompt=..., **args); delegation: route_task(task=..., config=...);
               context-engine / other instance methods by name.
  capabilities params: {}. load info + python version, plugin dir and kind (the "info" surface).
  unload       params: {}. Drops the loaded module/instance from sys.modules; subsequent calls
               fail with a clean error until the next load.
  ping         -> "pong".

Entry-point resolution mirrors upstream per kind:
  general          — package import of <plugin_dir>/__init__.py (spec with
                     submodule_search_locations so relative imports resolve), then register(ctx).
  memory-provider  — same import; register(ctx) captured by a collector that records
                     ctx.register_memory_provider(instance); fallback: first MemoryProvider
                     subclass in the module, instantiated (upstream _load_provider_from_dir).
  model-provider   — package import; profiles registered via providers.register_provider() during
                     the import are diffed against a pre-import snapshot of the registry.
  context-engine / image-gen / delegation — same import; register(ctx) captured through
                     ctx.register_context_engine / register_image_gen_provider /
                     register_delegation_provider; fallback: subclass scan + instantiation.
  platform-adapter — <plugin_dir>/<module_name>.py imported and introspected (classes/functions),
                     no servers started (same scope as the WP-0.3 spike).

Contract modules (agent.memory_provider, tools.registry, hermes_cli.config, providers, ...) are
resolved from ``extra_sys_path`` when possible; only what genuinely does not resolve is replaced
by a minimal in-shim stand-in so synthetic test plugins import unmodified. Third-party modules
that no finder can resolve are auto-stubbed (WP-0.3 behavior) — never shadowing real imports.

Stdlib only, no pip packages. All logs go to stderr; stdout carries protocol lines only.
"""

from __future__ import annotations

import dataclasses
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import threading
import traceback
import types

STATE: dict = {"loaded": False, "kind": None, "plugin_dir": None, "info": {}, "hooks": {},
               "tools": {}, "cli_commands": [], "instance": None, "profiles": [],
               "module": None, "_adapter_pkg": None, "sandbox": {"active": False}}


# ---------------------------------------------------------------------------
# RH-002: Immutable PEP 578 sys.addaudithook sandbox defense-in-depth layer.
# Complements OS-level isolation (Linux Landlock FS+TCP ABI v4, Windows Job
# Object, bwrap/docker) and enforces network, subprocess, and cross-profile
# filesystem boundaries directly inside the CPython interpreter state.
# ---------------------------------------------------------------------------

_SANDBOX_HOOK_LOCAL = threading.local()

_SENSITIVE_HOST_BASENAMES = frozenset({
    "hermes.db",
    "hermes.db-wal",
    "hermes.db-shm",
    "loopback.token",
    "vault.json",
    "auth.json",
    "master.key",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".netrc",
    "memory.md",
    "user.md",
})

_NETWORK_AUDIT_EVENTS = frozenset({
    "socket.connect",
    "socket.bind",
    "socket.sendto",
    "socket.sendmsg",
    "socket.getaddrinfo",
    "urllib.Request",
    "http.client.connect",
    "ftplib.connect",
    "smtplib.connect",
})

_SUBPROCESS_AUDIT_EVENTS = frozenset({
    "subprocess.Popen",
    "os.system",
    "os.posix_spawn",
    "os.spawn",
    "os.exec",
    "os.fork",
    "os.forkpty",
})

_FS_WRITE_EVENTS = frozenset({
    "os.remove",
    "os.unlink",
    "os.rename",
    "os.replace",
    "os.mkdir",
    "os.makedirs",
    "os.rmdir",
    "shutil.copyfile",
    "shutil.copymode",
    "shutil.copystat",
})


def _norm_sandbox_path(raw: str) -> str:
    try:
        expanded = os.path.expanduser(raw)
        resolved = os.path.realpath(expanded)
    except Exception:
        resolved = os.path.abspath(raw)
    norm = os.path.normpath(resolved)
    if os.name == "nt":
        if norm.startswith("\\\\?\\"):
            norm = norm[4:]
        norm = os.path.normcase(norm)
    return norm


def _path_is_within(target: str, root: str) -> bool:
    if not root:
        return False
    if target == root:
        return True
    sep = os.sep
    prefix = root if root.endswith(sep) else root + sep
    return target.startswith(prefix)


def _split_env_paths(env_key: str) -> list[str]:
    raw = os.environ.get(env_key, "")
    if not raw:
        return []
    out: list[str] = []
    for part in raw.split(os.pathsep):
        part = part.strip()
        if part:
            out.append(_norm_sandbox_path(part))
    return out


def _install_sandbox_audit_hook() -> None:
    """Install an immutable PEP 578 audit hook capturing sandbox policy in closure state."""
    if os.environ.get("HERMES_PLUGIN_SANDBOX_ACTIVE", "").strip() not in ("1", "true", "yes"):
        return

    allow_network = os.environ.get("HERMES_PLUGIN_SANDBOX_ALLOW_NETWORK", "0").strip() in ("1", "true", "yes")
    allow_subprocess = os.environ.get("HERMES_PLUGIN_SANDBOX_ALLOW_SUBPROCESS", "0").strip() in ("1", "true", "yes")
    allow_native_ext = os.environ.get("HERMES_PLUGIN_SANDBOX_ALLOW_NATIVE_EXT", "0").strip() in ("1", "true", "yes")
    isolation_tier = os.environ.get("HERMES_PLUGIN_SANDBOX_ISOLATION_TIER", "").strip() or (
        "linux_landlock" if sys.platform.startswith("linux") else ("windows_job_object" if os.name == "nt" else "unix_rlimits")
    )
    network_isolation_tier = os.environ.get("HERMES_PLUGIN_SANDBOX_NETWORK_TIER", "").strip() or (
        "network_allowed" if allow_network else "python_audit_hook_only"
    )
    os_network_enforced = os.environ.get("HERMES_PLUGIN_SANDBOX_OS_NET_ENFORCED", "0").strip() in ("1", "true", "yes")
    trust_level = os.environ.get("HERMES_PLUGIN_SANDBOX_TRUST_LEVEL", "trusted_builtin").strip() or "trusted_builtin"
    restricted_token_applied = os.environ.get("HERMES_PLUGIN_SANDBOX_RESTRICTED_TOKEN", "0").strip() in ("1", "true", "yes")
    work_dir_raw = os.environ.get("HERMES_PLUGIN_SANDBOX_WORK_DIR", "").strip()
    work_dir = _norm_sandbox_path(work_dir_raw) if work_dir_raw else ""

    rw_roots: list[str] = []
    if work_dir:
        rw_roots.append(work_dir)
    for p in _split_env_paths("HERMES_PLUGIN_SANDBOX_EXTRA_RW"):
        if p and p not in rw_roots:
            rw_roots.append(p)

    ro_roots: list[str] = list(rw_roots)
    for p in _split_env_paths("HERMES_PLUGIN_SANDBOX_ALLOWED_RO"):
        if p and p not in ro_roots:
            ro_roots.append(p)
    # Always allow CPython runtime / stdlib / shim directory read-only.
    for runtime_dir in {
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        getattr(sys, "base_exec_prefix", ""),
        os.path.dirname(os.path.abspath(__file__)),
    }:
        if runtime_dir:
            norm_rt = _norm_sandbox_path(runtime_dir)
            if norm_rt not in ro_roots:
                ro_roots.append(norm_rt)
    for sp in list(sys.path):
        if sp and os.path.isdir(sp):
            norm_sp = _norm_sandbox_path(sp)
            if norm_sp not in ro_roots:
                ro_roots.append(norm_sp)
    if os.name == "nt":
        windir = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        ro_roots.append(_norm_sandbox_path(windir))
    else:
        for sys_ro in ("/usr", "/lib", "/lib64", "/lib32", "/etc/ssl", "/etc/ca-certificates", "/etc/localtime", "/proc/self", "/proc/cpuinfo", "/proc/meminfo", "/dev"):
            if os.path.exists(sys_ro):
                ro_roots.append(_norm_sandbox_path(sys_ro))

    denied_roots: list[str] = _split_env_paths("HERMES_PLUGIN_SANDBOX_DENIED_ROOTS")
    strict_read = bool(work_dir)

    # Remove policy config env vars so untrusted plugin code cannot inspect or mutate them;
    # the closure captures immutable tuples/booleans.
    for key in (
        "HERMES_PLUGIN_SANDBOX_ALLOW_NETWORK",
        "HERMES_PLUGIN_SANDBOX_ALLOW_SUBPROCESS",
        "HERMES_PLUGIN_SANDBOX_ALLOW_NATIVE_EXT",
        "HERMES_PLUGIN_SANDBOX_ISOLATION_TIER",
        "HERMES_PLUGIN_SANDBOX_NETWORK_TIER",
        "HERMES_PLUGIN_SANDBOX_OS_NET_ENFORCED",
        "HERMES_PLUGIN_SANDBOX_TRUST_LEVEL",
        "HERMES_PLUGIN_SANDBOX_RESTRICTED_TOKEN",
        "HERMES_PLUGIN_SANDBOX_ALLOWED_RO",
        "HERMES_PLUGIN_SANDBOX_EXTRA_RW",
        "HERMES_PLUGIN_SANDBOX_DENIED_ROOTS",
    ):
        os.environ.pop(key, None)

    rw_tuple = tuple(rw_roots)
    ro_tuple = tuple(ro_roots)
    denied_tuple = tuple(denied_roots)
    nul_device = os.path.normcase(os.path.normpath(os.devnull))
    runtime_lib_roots = tuple(
        _norm_sandbox_path(r)
        for r in {sys.prefix, sys.base_prefix, sys.exec_prefix, getattr(sys, "base_exec_prefix", "")}
        if r
    )
    stdlib_dir = _norm_sandbox_path(os.path.dirname(os.__file__))
    shim_file_norm = _norm_sandbox_path(__file__)
    native_ext_suffixes = tuple(
        dict.fromkeys(
            [s.lower() for s in importlib.machinery.EXTENSION_SUFFIXES]
            + [".pyd", ".so", ".dll", ".dylib"]
        )
    )

    STATE["sandbox"] = {
        "active": True,
        "allow_network": allow_network,
        "allow_subprocess": allow_subprocess,
        "allow_native_ext": allow_native_ext,
        "isolation_tier": isolation_tier,
        "network_isolation_tier": network_isolation_tier,
        "os_network_enforced": os_network_enforced,
        "trust_level": trust_level,
        "restricted_token_applied": restricted_token_applied,
        "pep578_defense_in_depth": True,
        "native_ext_loader_guard": not allow_native_ext,
        "work_dir": work_dir,
        "strict_read": strict_read,
    }

    def _is_native_ext_filename(raw_path) -> bool:
        if not raw_path:
            return False
        if isinstance(raw_path, bytes):
            try:
                raw_path = os.fsdecode(raw_path)
            except Exception:
                return False
        if not isinstance(raw_path, str):
            try:
                raw_path = os.fspath(raw_path)
            except Exception:
                return False
        low = os.path.basename(raw_path).lower()
        return any(low.endswith(suf) for suf in native_ext_suffixes) or ".so." in low

    def _is_trusted_native_ext_path(raw_path) -> bool:
        if not raw_path:
            return False
        if isinstance(raw_path, bytes):
            try:
                raw_path = os.fsdecode(raw_path)
            except Exception:
                return False
        if not isinstance(raw_path, str):
            try:
                raw_path = os.fspath(raw_path)
            except Exception:
                return False
        norm_p = _norm_sandbox_path(raw_path)
        if any(_path_is_within(norm_p, r) for r in rw_tuple):
            return False
        plugin_root_norm = _norm_sandbox_path(STATE["plugin_dir"]) if STATE.get("plugin_dir") else ""
        if plugin_root_norm and _path_is_within(norm_p, plugin_root_norm):
            return False
        return _path_is_within(norm_p, stdlib_dir) or any(_path_is_within(norm_p, r) for r in runtime_lib_roots)

    def _caller_is_trusted_runtime_frame(skip_frames: int = 2) -> bool:
        plugin_root_norm = _norm_sandbox_path(STATE["plugin_dir"]) if STATE.get("plugin_dir") else ""
        try:
            frame = sys._getframe(skip_frames)
            while frame is not None:
                fname = frame.f_code.co_filename or ""
                if fname.startswith("<frozen"):
                    frame = frame.f_back
                    continue
                if fname.startswith("<"):
                    return False
                nf = _norm_sandbox_path(fname)
                if nf == shim_file_norm:
                    return True
                if (
                    _path_is_within(nf, stdlib_dir)
                    and (os.sep + "importlib" + os.sep in nf or nf.endswith(os.sep + "importlib.py"))
                ):
                    frame = frame.f_back
                    continue
                if plugin_root_norm and _path_is_within(nf, plugin_root_norm):
                    return False
                if any(_path_is_within(nf, r) for r in rw_tuple):
                    return False
                return _path_is_within(nf, stdlib_dir) or any(_path_is_within(nf, r) for r in runtime_lib_roots)
        except Exception:
            return False
        return False

    def _is_rw_allowed(target: str) -> bool:
        if target == nul_device or target.endswith("\\nul") or target == "/dev/null":
            return True
        return any(_path_is_within(target, r) for r in rw_tuple)

    def _is_ro_allowed(target: str) -> bool:
        if _is_rw_allowed(target):
            return True
        return any(_path_is_within(target, r) for r in ro_tuple)

    def _check_path_access(raw_path, write_intent: bool, event_name: str) -> None:
        if raw_path is None or isinstance(raw_path, int):
            return
        if isinstance(raw_path, bytes):
            try:
                raw_path = os.fsdecode(raw_path)
            except Exception:
                return
        if not isinstance(raw_path, str):
            try:
                raw_path = os.fspath(raw_path)
            except Exception:
                return
        if not raw_path or raw_path == ":memory:" or raw_path.startswith("file::memory:"):
            return
        target = _norm_sandbox_path(raw_path)
        if _is_rw_allowed(target):
            return
        # Explicitly denied roots (foreign profiles, host Hermes state, ~/.ssh, ~/.aws, etc.)
        for denied in denied_tuple:
            if _path_is_within(target, denied):
                raise PermissionError(
                    f"Plugin sandbox (RH-002): access to protected host/profile path denied ({event_name})"
                )
        base = os.path.basename(target).lower()
        if base in _SENSITIVE_HOST_BASENAMES and not _is_rw_allowed(target):
            # Allow only if explicitly inside plugin's own allowed RO dir and NOT a write
            in_plugin_ro = any(_path_is_within(target, r) for r in ro_tuple)
            if write_intent or not in_plugin_ro or base in ("hermes.db", "hermes.db-wal", "hermes.db-shm", "loopback.token", "vault.json", "master.key", "id_rsa", "id_ed25519"):
                raise PermissionError(
                    f"Plugin sandbox (RH-002): access to sensitive file '{base}' outside plugin sandbox denied ({event_name})"
                )
        if write_intent:
            raise PermissionError(
                f"Plugin sandbox (RH-002): write access outside plugin work_dir denied ({event_name})"
            )
        if strict_read and not _is_ro_allowed(target):
            raise PermissionError(
                f"Plugin sandbox (RH-002): read access outside allowed plugin paths denied ({event_name})"
            )

    def _audit_hook(event: str, args: tuple) -> None:
        if getattr(_SANDBOX_HOOK_LOCAL, "active", False):
            return
        _SANDBOX_HOOK_LOCAL.active = True
        try:
            if not allow_network and event in _NETWORK_AUDIT_EVENTS:
                raise PermissionError(
                    f"Plugin sandbox (RH-002): network operation '{event}' denied (manifest lacks 'network' capability)"
                )
            if not allow_subprocess and event in _SUBPROCESS_AUDIT_EVENTS:
                raise PermissionError(
                    f"Plugin sandbox (RH-002): subprocess operation '{event}' denied (manifest lacks 'subprocess' capability)"
                )
            if not allow_native_ext and event == "ctypes.dlopen":
                lib_arg = args[0] if args else None
                lib_str = "" if lib_arg is None else (os.fsdecode(lib_arg) if isinstance(lib_arg, bytes) else str(lib_arg))
                # Allow CPython's own `import ctypes` module init (`ctypes/__init__.py` <module> setting
                # up pythonapi), internal stdlib / site-packages wheel DLL loading (e.g. uuid, numpy),
                # and the read-only host `hermes_dir_acl.py` elevation check (outside plugin_dir/work_dir),
                # while blocking direct ctypes.CDLL / WinDLL / PyDLL / _ctypes.dlopen calls from plugin code.
                caller_in_trusted_runtime = False
                is_ctypes_module_init = False
                is_host_dir_acl = False
                plugin_root_norm = _norm_sandbox_path(STATE["plugin_dir"]) if STATE.get("plugin_dir") else ""
                try:
                    frame = sys._getframe(1)
                    while frame is not None:
                        fname = frame.f_code.co_filename or ""
                        if fname.startswith("<frozen"):
                            frame = frame.f_back
                            continue
                        if fname.startswith("<"):
                            # `<string>` / dynamic exec is never trusted for native FFI
                            caller_in_trusted_runtime = False
                            break
                        nf = _norm_sandbox_path(fname)
                        in_ctypes_pkg = (
                            _path_is_within(nf, stdlib_dir)
                            and (os.sep + "ctypes" + os.sep in nf or nf.endswith(os.sep + "ctypes.py"))
                        )
                        if in_ctypes_pkg:
                            if frame.f_code.co_name == "<module>":
                                is_ctypes_module_init = True
                                break
                            frame = frame.f_back
                            continue
                        if _path_is_within(nf, stdlib_dir) or any(_path_is_within(nf, r) for r in runtime_lib_roots):
                            caller_in_trusted_runtime = True
                        elif (
                            os.path.basename(nf).lower() == "hermes_dir_acl.py"
                            and any(_path_is_within(nf, r) for r in ro_tuple)
                            and not any(_path_is_within(nf, r) for r in rw_tuple)
                            and (not plugin_root_norm or not _path_is_within(nf, plugin_root_norm))
                        ):
                            is_host_dir_acl = True
                        break
                except Exception:
                    caller_in_trusted_runtime = False
                if not is_ctypes_module_init and not caller_in_trusted_runtime and not is_host_dir_acl:
                    raise PermissionError(
                        f"Plugin sandbox (RH-A03): ctypes.dlopen({lib_str!r}) denied (manifest lacks 'native_ext' capability)"
                    )
                if not is_ctypes_module_init and not is_host_dir_acl and lib_str and (os.sep in lib_str or "/" in lib_str or "\\" in lib_str):
                    norm_lib = _norm_sandbox_path(lib_str)
                    if not any(_path_is_within(norm_lib, r) for r in runtime_lib_roots):
                        raise PermissionError(
                            f"Plugin sandbox (RH-A03): ctypes.dlopen outside Python runtime denied ({lib_str!r})"
                        )
            if not allow_native_ext and event == "os.add_dll_directory" and args:
                dll_dir = args[0]
                if not _is_trusted_native_ext_path(dll_dir):
                    raise PermissionError(
                        f"Plugin sandbox (RH43-04): os.add_dll_directory({dll_dir!r}) denied (manifest lacks 'native_ext' capability)"
                    )
            if not allow_native_ext and event == "import" and args:
                mod_name = str(args[0] or "")
                imp_file = args[1] if len(args) >= 2 else None
                if imp_file and _is_native_ext_filename(imp_file) and not _is_trusted_native_ext_path(imp_file):
                    raise PermissionError(
                        f"Plugin sandbox (RH43-04): native Python extension import '{mod_name}' ({imp_file!r}) denied (manifest lacks 'native_ext' capability)"
                    )
                if (
                    mod_name in ("_imp", "_ctypes", "_cffi_backend", "cffi")
                    or mod_name.startswith("cffi.")
                ) and not _caller_is_trusted_runtime_frame(skip_frames=2):
                    raise PermissionError(
                        f"Plugin sandbox (RH43-04): direct native FFI module import '{mod_name}' denied (manifest lacks 'native_ext' capability)"
                    )
            if event == "open" and len(args) >= 2:
                path_arg, mode_arg = args[0], args[1]
                mode_str = str(mode_arg or "")
                flags_val = args[2] if len(args) >= 3 and isinstance(args[2], int) else 0
                o_wronly = getattr(os, "O_WRONLY", 1)
                o_rdwr = getattr(os, "O_RDWR", 2)
                o_creat = getattr(os, "O_CREAT", 0)
                o_trunc = getattr(os, "O_TRUNC", 0)
                write_intent = (
                    any(ch in mode_str for ch in ("w", "a", "x", "+"))
                    or bool(flags_val & (o_wronly | o_rdwr | o_creat | o_trunc))
                )
                _check_path_access(path_arg, write_intent, event)
            elif event == "sqlite3.connect" and args:
                _check_path_access(args[0], True, event)
            elif event in ("os.listdir", "os.scandir") and args:
                _check_path_access(args[0], False, event)
            elif event in _FS_WRITE_EVENTS and args:
                for p_arg in args[:2]:
                    _check_path_access(p_arg, True, event)
        finally:
            _SANDBOX_HOOK_LOCAL.active = False

    if not allow_native_ext:
        _orig_ext_create = importlib.machinery.ExtensionFileLoader.create_module

        def _guarded_ext_create_module(self, spec):
            origin = getattr(spec, "origin", None) or getattr(self, "path", None)
            if not _is_trusted_native_ext_path(origin):
                raise PermissionError(
                    f"Plugin sandbox (RH43-04): ExtensionFileLoader blocked untrusted native binary {origin!r} (manifest lacks 'native_ext' capability)"
                )
            return _orig_ext_create(self, spec)

        importlib.machinery.ExtensionFileLoader.create_module = _guarded_ext_create_module

        try:
            import _imp as _imp_mod
            _orig_create_dynamic = _imp_mod.create_dynamic

            def _guarded_create_dynamic(spec, file=None):
                origin = getattr(spec, "origin", None)
                if not _is_trusted_native_ext_path(origin):
                    raise PermissionError(
                        f"Plugin sandbox (RH43-04): _imp.create_dynamic blocked untrusted native binary {origin!r} (manifest lacks 'native_ext' capability)"
                    )
                if file is None:
                    return _orig_create_dynamic(spec)
                return _orig_create_dynamic(spec, file)

            _imp_mod.create_dynamic = _guarded_create_dynamic
        except Exception:
            pass

        try:
            import mmap as _mmap_mod
            if hasattr(_mmap_mod, "PROT_EXEC"):
                _orig_mmap_cls = _mmap_mod.mmap
                _prot_exec_bit = _mmap_mod.PROT_EXEC

                class _GuardedMmap(_orig_mmap_cls):
                    def __new__(cls, *m_args, **m_kwargs):
                        prot = m_kwargs.get("prot")
                        if prot is None and len(m_args) >= 4:
                            prot = m_args[3]
                        if isinstance(prot, int) and (prot & _prot_exec_bit):
                            raise PermissionError(
                                "Plugin sandbox (RH43-04): executable mmap(PROT_EXEC) denied (manifest lacks 'native_ext' capability)"
                            )
                        return _orig_mmap_cls.__new__(cls, *m_args, **m_kwargs)

                _mmap_mod.mmap = _GuardedMmap
        except Exception:
            pass

    sys.addaudithook(_audit_hook)
    _log(
        f"sandbox audit hook installed (allow_network={allow_network}, "
        f"allow_subprocess={allow_subprocess}, allow_native_ext={allow_native_ext}, "
        f"isolation_tier={isolation_tier}, network_tier={network_isolation_tier}, strict_read={strict_read})"
    )


def _log(message: str) -> None:
    print(f"[bridge-shim] {message}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Auto-stub finder (WP-0.3 behavior): stubs only modules no other finder can
# resolve, so a bare CPython never chokes on missing third-party dependencies.
# ---------------------------------------------------------------------------

class _Anything:
    """Permissive stand-in object: instantiable/callable with anything, falsy."""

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
    def __init__(self, module: types.ModuleType) -> None:
        self._module = module

    def create_module(self, spec):  # noqa: D102 - importlib protocol
        return self._module

    def exec_module(self, module):  # noqa: D102 - importlib protocol
        pass


_STUB_ATTR_CACHE: dict[str, type] = {}


def _stub_attr(dotted_path: str) -> type:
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
    # Neutral values for version probes (`from X import __version__`): without them the
    # from-import falls back to importing `X.__version__` AS A SUBMODULE (the stub finder
    # would happily create one), and real packages like `requests` then choke on a module
    # where they expect a version string. Falsy values make probes behave as "not present".
    module.__version__ = ""
    module.__all__ = []

    def _module_getattr(attr_name: str, _name: str = name):
        if attr_name.startswith("__") and attr_name.endswith("__"):
            raise AttributeError(attr_name)
        return _stub_attr(f"{_name}.{attr_name}")

    module.__getattr__ = _module_getattr  # PEP 562 module-level __getattr__
    return module


_STDLIB_DIR = os.path.dirname(os.path.abspath(os.__file__)).replace("\\", "/")
_SHIM_FILE_NORM = os.path.abspath(__file__).replace("\\", "/")


def _importing_from_site_packages() -> bool:
    """True when the immediate non-importlib caller lives in site/dist-packages or stdlib.

    Skipping `<frozen importlib...>` and `importlib/` frames ensures plugin imports like
    `import ruamel.yaml` still use the auto-stub fallback while real stdlib modules
    (e.g. `subprocess.py` probing OS-specific `msvcrt`/`_winapi`) and installed packages
    (e.g. `requests` probing `simplejson`) receive normal `ImportError`s.
    """
    frame = sys._getframe(1)
    while frame is not None:
        file = frame.f_globals.get("__file__") or ""
        normalized = file.replace("\\", "/")
        if (
            not normalized
            or normalized.startswith("<")
            or normalized == _SHIM_FILE_NORM
            or "/importlib/" in normalized
            or normalized.endswith("/importlib.py")
        ):
            frame = frame.f_back
            continue
        if "site-packages" in normalized or "dist-packages" in normalized:
            return True
        if _STDLIB_DIR and normalized.startswith(_STDLIB_DIR + "/"):
            return True
        return False
    return False


class _AutoStubFinder(importlib.abc.MetaPathFinder):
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
        # Optional-dependency probes made by REAL installed packages (e.g. requests trying
        # `import simplejson` before falling back to stdlib json, or version probes like
        # `from chardet import __version__`) must fail with ImportError — a permissive stub
        # would let the package silently run on stand-ins and break at call time. Plugin and
        # in-tree code (no site-packages frame) keeps the WP-0.3 auto-stub behavior.
        if _importing_from_site_packages():
            return None
        module = _make_stub_module(name)
        sys.modules[name] = module
        return importlib.machinery.ModuleSpec(name, _StubLoader(module), is_package=True)


def _install_stub_finder() -> None:
    if not any(isinstance(f, _AutoStubFinder) for f in sys.meta_path):
        sys.meta_path.insert(0, _AutoStubFinder())


# ---------------------------------------------------------------------------
# Minimal contract stand-ins — installed ONLY when the real module does not
# resolve (synthetic test plugins without an upstream checkout on the path).
# Real checkouts are never shadowed.
# ---------------------------------------------------------------------------

def _resolves(dotted: str) -> bool:
    """True when a REAL finder (not the auto-stub fallback) can resolve ``dotted``."""
    stub_finders = [f for f in sys.meta_path if isinstance(f, _AutoStubFinder)]
    if not stub_finders:
        try:
            return importlib.util.find_spec(dotted) is not None
        except Exception:
            return False
    saved = list(sys.meta_path)
    sys.meta_path[:] = [f for f in sys.meta_path if f not in stub_finders]
    try:
        return importlib.util.find_spec(dotted) is not None
    except Exception:
        return False
    finally:
        sys.meta_path[:] = saved


def _ensure_module(name: str, package: bool = False) -> types.ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    module = types.ModuleType(name)
    if package or "." in name:
        module.__path__ = []
    sys.modules[name] = module
    parent_name, _, child = name.rpartition(".")
    if parent_name and parent_name in sys.modules:
        setattr(sys.modules[parent_name], child, module)
    return module


def _install_contract_fallbacks() -> None:
    """Install minimal contract modules for whatever does not resolve. Idempotent."""

    # -- agent.* -------------------------------------------------------------
    if not _resolves("agent.memory_provider"):
        mod = _ensure_module("agent.memory_provider")

        class MemoryProvider:  # noqa: N801 - mirrors the upstream ABC name
            """Minimal stand-in for agent.memory_provider.MemoryProvider (upstream defaults)."""

            @property
            def name(self) -> str:
                raise NotImplementedError

            def is_available(self) -> bool:
                return True

            def initialize(self, session_id: str, **kwargs):
                pass

            def unavailable_reason(self) -> str:
                return ""

            def system_prompt_block(self) -> str:
                return ""

            def prefetch(self, query: str, *, session_id: str = "") -> str:
                return ""

            def queue_prefetch(self, query: str, *, session_id: str = "") -> None:
                pass

            def recall_status(self):
                return None

            def sync_turn(self, user_content: str, assistant_content: str, **kwargs) -> None:
                pass

            def get_tool_schemas(self) -> list:
                return []

            def handle_tool_call(self, tool_name: str, args: dict, **kwargs) -> str:
                raise NotImplementedError(f"provider {self.name} does not handle tool {tool_name}")

            def shutdown(self) -> None:
                pass

        @dataclasses.dataclass(frozen=True)
        class RecallStatus:  # noqa: N801
            provider_label: str
            count: int
            glyph: str = "\U0001F9E0"

        def spawn_context_thread(target, *, name: str, daemon: bool = True, args=(), kwargs=None):
            return threading.Thread(target=target, args=args, kwargs=kwargs or {}, name=name, daemon=daemon)

        mod.MemoryProvider = MemoryProvider
        mod.RecallStatus = RecallStatus
        mod.spawn_context_thread = spawn_context_thread
        mod.ctx_bound = lambda fn: fn

    if not _resolves("agent.context_engine"):
        mod = _ensure_module("agent.context_engine")

        class ContextEngine:  # noqa: N801 - mirrors the upstream ABC name
            last_prompt_tokens = 0
            last_completion_tokens = 0
            last_total_tokens = 0
            threshold_tokens = 0
            context_length = 0
            compression_count = 0
            threshold_percent = 0.75
            protect_first_n = 3
            protect_last_n = 6

            @property
            def name(self) -> str:
                raise NotImplementedError

            def update_from_response(self, usage):
                pass

            def should_compress(self, prompt_tokens=None) -> bool:
                return False

            def compress(self, messages, current_tokens=None, focus_topic=None, force=False, memory_context=""):
                return list(messages)

        mod.ContextEngine = ContextEngine

    if not _resolves("agent.image_gen_provider"):
        mod = _ensure_module("agent.image_gen_provider")
        mod.DEFAULT_ASPECT_RATIO = "landscape"
        mod.VALID_ASPECT_RATIOS = ("landscape", "square", "portrait")

        def resolve_aspect_ratio(value):
            v = value.strip().lower() if isinstance(value, str) else ""
            return v if v in mod.VALID_ASPECT_RATIOS else mod.DEFAULT_ASPECT_RATIO

        def success_response(*, image, model, prompt, aspect_ratio, provider, modality="text", extra=None):
            payload = {"success": True, "image": image, "model": model, "prompt": prompt,
                       "aspect_ratio": aspect_ratio, "modality": modality, "provider": provider}
            for k, v in (extra or {}).items():
                payload.setdefault(k, v)
            return payload

        def error_response(*, error, error_type="provider_error", provider="", model="", prompt="",
                           aspect_ratio=mod.DEFAULT_ASPECT_RATIO):
            return {"success": False, "image": None, "error": error, "error_type": error_type,
                    "model": model, "prompt": prompt, "aspect_ratio": aspect_ratio, "provider": provider}

        class ImageGenProvider:  # noqa: N801 - mirrors the upstream ABC name
            @property
            def name(self) -> str:
                raise NotImplementedError

            def capabilities(self):
                return {"modalities": ["text"], "max_reference_images": 0}

            def generate(self, prompt, aspect_ratio=mod.DEFAULT_ASPECT_RATIO, **kwargs):
                raise NotImplementedError

        mod.resolve_aspect_ratio = resolve_aspect_ratio
        mod.success_response = success_response
        mod.error_response = error_response
        mod.ImageGenProvider = ImageGenProvider

    if not _resolves("agent.delegation_provider"):
        mod = _ensure_module("agent.delegation_provider")

        class DelegationRouteError(ValueError):  # noqa: N801
            pass

        class DelegationProvider:  # noqa: N801 - mirrors the upstream ABC name
            def __init__(self, name: str = ""):
                self._name = name

            @property
            def name(self) -> str:
                return self._name or type(self).__name__

            @property
            def summary(self) -> str:
                return ""

            def is_available(self) -> bool:
                return True

            def settings(self, config):
                backends = config.get("backends") if isinstance(config, dict) else None
                own = backends.get(self.name) if isinstance(backends, dict) else None
                return own if isinstance(own, dict) else {}

            def task_parameters(self, config):
                return {}

            def description(self, config):
                return ""

            def route_task(self, task, config):
                raise NotImplementedError

        mod.DelegationProvider = DelegationProvider
        mod.DelegationRouteError = DelegationRouteError
        mod.ROUTE_KEYS = frozenset({"model", "provider", "base_url", "api_key", "api_mode",
                                    "request_overrides", "reasoning_effort", "service_tier",
                                    "fallback_providers", "profile", "label"})

    if not _resolves("agent.secret_scope"):
        mod = _ensure_module("agent.secret_scope")
        mod.get_secret = lambda name, default=None: os.environ.get(name, default)
        mod.get_secret_str = lambda name, default="": os.environ.get(name, default or "")

    if not _resolves("agent.file_safety"):
        mod = _ensure_module("agent.file_safety")
        mod.raise_if_read_blocked = lambda path: None

    # -- tools.registry --------------------------------------------------------
    if not _resolves("tools.registry"):
        mod = _ensure_module("tools.registry")

        def tool_error(message, **extra) -> str:
            return json.dumps({"error": str(message), **extra}, ensure_ascii=False)

        def tool_result(data=None, **kwargs) -> str:
            return json.dumps(data if data is not None else kwargs, ensure_ascii=False)

        mod.tool_error = tool_error
        mod.tool_result = tool_result

    # -- hermes_constants / hermes_cli.config ----------------------------------
    if not _resolves("hermes_constants"):
        mod = _ensure_module("hermes_constants")

        def get_hermes_home():
            from pathlib import Path
            return Path(os.environ.get("HERMES_HOME", "~/.hermes")).expanduser()

        mod.get_hermes_home = get_hermes_home
        mod.hermes_home_key = lambda: str(get_hermes_home())
        mod.normalize_scope = lambda scope, default="default": (scope or "").strip() or default

    if not _resolves("hermes_cli.config"):
        cli_pkg = _ensure_module("hermes_cli")
        mod = _ensure_module("hermes_cli.config")

        def load_config_readonly():
            from pathlib import Path
            path = get_hermes_home() / "config.yaml"
            if not path.exists():
                return {}
            try:
                import yaml  # type: ignore
                data = yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}

        def load_config():
            return load_config_readonly()

        def cfg_get(cfg, *keys, default=None):
            node = cfg
            for key in keys:
                if not isinstance(node, dict) or key not in node:
                    return default
                node = node[key]
            return node

        mod.load_config = load_config
        mod.load_config_readonly = load_config_readonly
        mod.cfg_get = cfg_get
        cli_pkg.config = mod

    # -- utils -------------------------------------------------------------------
    if not _resolves("utils"):
        mod = _ensure_module("utils")

        def is_truthy_value(value, default: bool = False) -> bool:
            if isinstance(value, str):
                return value.strip().lower() in {"1", "true", "yes", "on"}
            return bool(value) if value is not None else default

        mod.is_truthy_value = is_truthy_value
        mod.base_url_host_matches = lambda base_url, host: False

    # -- providers (model-provider registry) --------------------------------------
    if not _resolves("providers"):
        pkg = _ensure_module("providers")
        base = _ensure_module("providers.base")

        class ProviderProfile:  # noqa: N801 - mirrors the upstream dataclass surface
            def __init__(self, name: str = "", **fields):
                self.name = name
                for key, value in fields.items():
                    setattr(self, key, value)

            def __getattr__(self, item):
                # Unknown profile fields read as their neutral defaults (upstream dataclass
                # defaults), never AttributeError — plugins set only what they need.
                if item.startswith("_"):
                    raise AttributeError(item)
                return {"aliases": (), "env_vars": ()}.get(item, "")

        base.ProviderProfile = ProviderProfile
        pkg.base = base

        _PROFILES: list = []

        def register_provider(profile):
            for i, existing in enumerate(_PROFILES):
                if getattr(existing, "name", None) == profile.name:
                    _PROFILES[i] = profile  # last-writer-wins (upstream semantics)
                    return
            _PROFILES.append(profile)

        pkg.register_provider = register_provider
        pkg.ProviderProfile = ProviderProfile
        pkg._SHIM_PROFILES = _PROFILES


# ---------------------------------------------------------------------------
# Module import helpers (WP-0.3 patterns, extended)
# ---------------------------------------------------------------------------

def _exec_module_from_spec(spec, module_name: str) -> types.ModuleType:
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


_DEFAULT_TEMP_DIR = tempfile.gettempdir()


def _is_unsafe_sys_path_ancestor(path: str) -> bool:
    """Refuse adding filesystem roots, temp roots, or user/system home roots to sys.path."""
    if not path:
        return True

    real = os.path.realpath(path)
    if os.path.dirname(real) == real:
        return True  # filesystem / drive / UNC root (`/`, `C:\`, etc.)
    norm = os.path.normcase(os.path.normpath(real)).rstrip("\\/")
    if not norm:
        return True
    # Windows drive root after rstrip (e.g. `c:`)
    if len(norm) == 2 and norm[1] == ":":
        return True

    unsafe_candidates = [
        _DEFAULT_TEMP_DIR,
        os.path.expanduser("~"),
        "/tmp",
        "/var",
        "/var/tmp",
        "/private/tmp",
        "/private/var",
        "/home",
        "/Users",
        "/root",
        "/etc",
        "/usr",
    ]
    for env_name in ("TEMP", "TMP", "TMPDIR", "SystemRoot", "WINDIR", "USERPROFILE"):
        val = os.environ.get(env_name)
        if val:
            unsafe_candidates.append(val)
            parent_val = os.path.dirname(os.path.normpath(val))
            if parent_val:
                unsafe_candidates.append(parent_val)

    for cand in unsafe_candidates:
        if not cand:
            continue
        cand_norm = os.path.normcase(os.path.normpath(os.path.realpath(cand))).rstrip("\\/")
        if cand_norm and norm == cand_norm:
            return True
    return False


def _prepare_sys_path(plugin_dir: str, extra_sys_path: list[str], adapter: bool) -> None:
    """Append (never prepend) so sibling dirs can't shadow stdlib or earlier entries.

    Ancestor walk is strictly bounded to the plugin root / immediate parent of ``plugins``
    and NEVER climbs to `/`, `/tmp`, user home, or drive roots (`C:\\`).
    """
    for entry in extra_sys_path:
        if entry and os.path.isdir(entry) and entry not in sys.path:
            sys.path.append(entry)
    plugin_abs = os.path.abspath(plugin_dir)
    if adapter:
        if plugin_abs not in sys.path:
            sys.path.append(plugin_abs)
        # Walk at most up to the immediate parent of `plugins` (max 3 hops, e.g.
        # `<root>/plugins/platforms/<name>` -> `<root>/plugins` -> `<root>`), skipping
        # `platforms` itself so adapter dir names (`discord/`, `slack/`) cannot shadow PyPI
        # packages, and stopping immediately before any filesystem/temp/home root.
        current = os.path.dirname(plugin_abs)
        hops = 0
        while hops < 3 and current and not _is_unsafe_sys_path_ancestor(current):
            base = os.path.basename(current)
            if base != "platforms" and current not in sys.path:
                sys.path.append(current)
            if base.lower() == "plugins":
                pkg_root = os.path.dirname(current)
                if (
                    pkg_root
                    and pkg_root != current
                    and not _is_unsafe_sys_path_ancestor(pkg_root)
                    and pkg_root not in sys.path
                ):
                    sys.path.append(pkg_root)
                break
            # Without a `plugins/` marker in the hierarchy, only expose the immediate parent.
            parent = os.path.dirname(current)
            if parent == current or os.path.basename(current) != "platforms":
                break
            current = parent
            hops += 1
    else:
        parent_dir = os.path.dirname(plugin_abs)
        if parent_dir and not _is_unsafe_sys_path_ancestor(parent_dir) and parent_dir not in sys.path:
            sys.path.append(parent_dir)
        if plugin_abs not in sys.path:
            sys.path.append(plugin_abs)


def _import_package(plugin_dir: str, name: str) -> types.ModuleType:
    init_file = os.path.join(plugin_dir, "__init__.py")
    if not os.path.isfile(init_file):
        raise FileNotFoundError(f"no __init__.py in plugin dir: {plugin_dir}")
    module = sys.modules.get(name)
    if module is None or not getattr(module, "__file__", None):
        spec = importlib.util.spec_from_file_location(
            name, init_file, submodule_search_locations=[plugin_dir]
        )
        module = _exec_module_from_spec(spec, name)
    return module


def _import_adapter(plugin_dir: str, module_name: str) -> types.ModuleType:
    """Import the adapter file as ``_bridge_pkg_<dir>.<module>`` inside a synthetic package
    shell (the upstream plugin_loader pattern), so relative imports (`from .x import y`)
    resolve against sibling files. The underscore-prefixed package name can never shadow a
    stdlib or third-party module, and the adapter dir itself stays on sys.path for bare
    sibling imports."""
    if not module_name or os.path.isabs(module_name) or "/" in module_name or "\\" in module_name or ".." in module_name:
        raise ValueError(f"invalid adapter module name: {module_name!r}")
    file_name = module_name if module_name.endswith(".py") else f"{module_name}.py"
    real_plugin = os.path.realpath(plugin_dir)
    adapter_file = os.path.realpath(os.path.join(real_plugin, file_name))
    if os.path.commonpath([real_plugin, adapter_file]) != real_plugin:
        raise ValueError(f"adapter path escapes plugin directory: {module_name!r}")
    if not os.path.isfile(adapter_file):
        raise FileNotFoundError(f"adapter module not found: {adapter_file}")
    mod_name = file_name[:-3]
    pkg_name = "_bridge_pkg_" + os.path.basename(os.path.normpath(plugin_dir))
    if pkg_name not in sys.modules or getattr(sys.modules.get(pkg_name), "__file__", None):
        spec = importlib.machinery.ModuleSpec(pkg_name, None, is_package=True)
        spec.submodule_search_locations = [plugin_dir]
        sys.modules[pkg_name] = importlib.util.module_from_spec(spec)
    full_name = f"{pkg_name}.{mod_name}"
    cached = sys.modules.get(full_name)
    if cached is not None and getattr(cached, "__file__", None):
        return cached
    module = _exec_module_from_spec(importlib.util.spec_from_file_location(full_name, adapter_file), full_name)
    setattr(sys.modules[pkg_name], mod_name, module)  # bind like a normal import would
    STATE["_adapter_pkg"] = pkg_name  # recorded for unload cleanup
    return module


# ---------------------------------------------------------------------------
# Collector context (upstream PluginContext surface the plugins actually use)
# ---------------------------------------------------------------------------

class _CollectorContext:
    """Records every registration a plugin makes; unknown ctx methods no-op."""

    def __init__(self):
        self.hooks: dict[str, callable] = {}
        self.tools: dict[str, dict] = {}
        self.cli_commands: list[str] = []
        self.memory_provider = None
        self.context_engine = None
        self.image_gen_provider = None
        self.delegation_provider = None

    def register_hook(self, name: str, fn, **_kw) -> None:
        if not callable(fn):
            raise TypeError(f"register_hook({name!r}) expects a callable")
        self.hooks[name] = fn

    def register_tool(self, *args, **kwargs) -> None:
        # Upstream signature: (name, toolset, schema, handler, ...); tolerate the
        # decorator form register_tool(fn).
        if len(args) >= 4 and isinstance(args[0], str):
            name, _toolset, schema, handler = args[0], args[1], args[2], args[3]
        elif len(args) == 1 and callable(args[0]):
            name, schema, handler = args[0].__name__, {}, args[0]
        else:
            raise TypeError(f"register_tool: unsupported call shape {args!r}")
        if not callable(handler):
            raise TypeError("register_tool expects a callable handler")
        self.tools[name] = {"schema": _jsonable(schema), "handler": handler}

    def register_cli_command(self, *args, **kwargs) -> None:
        name = kwargs.get("name") or next((a for a in args if isinstance(a, str)), "")
        if name:
            self.cli_commands.append(name)

    def register_memory_provider(self, provider) -> None:
        self.memory_provider = provider

    def register_context_engine(self, engine):
        self.context_engine = engine

    def register_image_gen_provider(self, provider) -> None:
        self.image_gen_provider = provider

    def register_delegation_provider(self, provider) -> None:
        self.delegation_provider = provider

    def __getattr__(self, name: str):
        if name.startswith("__"):
            raise AttributeError(name)
        return lambda *args, **kwargs: None


def _find_subclass(module: types.ModuleType, base_name: str):
    """First class in the module whose MRO contains ``base_name`` (upstream fallback scan)."""
    for attr_name in dir(module):
        if attr_name.startswith("_"):
            continue
        value = getattr(module, attr_name)
        if isinstance(value, type) and base_name in {b.__name__ for b in value.__mro__}:
            return value
    return None


def _instantiate(cls):
    try:
        return cls()
    except TypeError:
        # Some providers take a config dict; the no-arg form is the upstream default.
        return cls({})


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------

def _jsonable(value):
    """Round-trip through JSON so the response is guaranteed serializable; None stays null."""
    if value is None:
        return None
    if isinstance(value, str):
        return value  # provider tool results are already JSON strings — pass verbatim
    return json.loads(json.dumps(value, default=repr))


def _profile_to_json(profile) -> dict:
    """JSON-safe projection of a ProviderProfile (scalars/lists only; callables dropped)."""
    out: dict = {}
    for key, value in sorted(vars(profile).items()):
        if key.startswith("_") or callable(value):
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
        elif isinstance(value, (list, tuple)):
            out[key] = [v for v in value if isinstance(v, (str, int, float, bool))]
    return _jsonable(out)


# ---------------------------------------------------------------------------
# load handlers per kind
# ---------------------------------------------------------------------------

def _load_general(plugin_dir: str) -> dict:
    name = os.path.basename(os.path.normpath(plugin_dir))
    module = _import_package(plugin_dir, name)
    register = getattr(module, "register", None)
    if not callable(register):
        raise AttributeError(f"plugin {name!r} does not expose a callable register(ctx)")
    ctx = _CollectorContext()
    register(ctx)
    STATE.update(hooks=ctx.hooks, tools=ctx.tools, cli_commands=ctx.cli_commands, instance=None)
    return {
        "name": name,
        "hooks": sorted(ctx.hooks),
        "tools": [{"name": n, "description": (t["schema"].get("description") or "") if isinstance(t["schema"], dict) else ""}
                  for n, t in sorted(ctx.tools.items())],
        "cli_commands": ctx.cli_commands,
    }


def _load_memory_provider(plugin_dir: str) -> dict:
    name = os.path.basename(os.path.normpath(plugin_dir))
    module = _import_package(plugin_dir, name)
    provider = None
    register = getattr(module, "register", None)
    if callable(register):
        ctx = _CollectorContext()
        try:
            register(ctx)
        except Exception as exc:  # upstream: a raise AFTER registration must not cost the provider
            if ctx.memory_provider is None:
                raise RuntimeError(f"register() failed for {name!r}: {exc}") from exc
        provider = ctx.memory_provider
    if provider is None:
        cls = _find_subclass(module, "MemoryProvider")
        if cls is None:
            raise AttributeError(
                f"plugin {name!r} exposes neither register(ctx) nor a MemoryProvider subclass")
        provider = _instantiate(cls)
    STATE.update(hooks={}, tools={}, cli_commands=[], instance=provider, profiles=[])
    return {"name": name, "provider_name": str(getattr(provider, "name", "")),
            "kind": "memory-provider", "tool_count": len(_safe_tool_schemas(provider))}


def _registry_snapshot() -> set[str]:
    """Names currently registered in the (real or shim) providers registry."""
    mod = sys.modules.get("providers")
    if mod is None:
        return set()
    registry = getattr(mod, "_REGISTRY", None)
    if isinstance(registry, dict):
        return set(registry.keys())
    return {getattr(p, "name", "") for p in getattr(mod, "_SHIM_PROFILES", [])}


def _load_model_provider(plugin_dir: str) -> dict:
    name = os.path.basename(os.path.normpath(plugin_dir))
    # Snapshot the registry before importing so we can diff what this plugin registered.
    # (The real ``providers`` package is only executed by the plugin's own import.)
    before = _registry_snapshot()
    _import_package(plugin_dir, name)

    profiles: list[dict] = []
    mod = sys.modules.get("providers")
    if mod is not None:
        registry = getattr(mod, "_REGISTRY", None)
        if isinstance(registry, dict):
            for key in set(registry.keys()) - before:
                profiles.append(_profile_to_json(registry[key]))
        else:
            for profile in getattr(mod, "_SHIM_PROFILES", []):
                if getattr(profile, "name", "") not in before:
                    profiles.append(_profile_to_json(profile))
    if not profiles:
        raise RuntimeError(
            f"model-provider plugin {name!r} registered no provider profile at import time")
    STATE.update(hooks={}, tools={}, cli_commands=[], instance=None, profiles=profiles)
    return {"name": name, "kind": "model-provider", "profiles": profiles}


def _load_provider_kind(plugin_dir: str, kind: str, base_name: str, attr: str) -> dict:
    """context-engine / image-gen / delegation: register(ctx) capture, subclass-scan fallback."""
    name = os.path.basename(os.path.normpath(plugin_dir))
    module = _import_package(plugin_dir, name)
    instance = None
    register = getattr(module, "register", None)
    if callable(register):
        ctx = _CollectorContext()
        try:
            register(ctx)
        except Exception as exc:
            if getattr(ctx, attr, None) is None:
                raise RuntimeError(f"register() failed for {name!r}: {exc}") from exc
        instance = getattr(ctx, attr)
    if instance is None:
        cls = _find_subclass(module, base_name)
        if cls is None:
            raise AttributeError(
                f"plugin {name!r} exposes neither register(ctx) nor a {base_name} subclass")
        instance = _instantiate(cls)
    STATE.update(hooks={}, tools={}, cli_commands=[], instance=instance, profiles=[])
    return {"name": name, "provider_name": str(getattr(instance, "name", "")), "kind": kind}


def _load_adapter(plugin_dir: str, module_name: str) -> dict:
    module = _import_adapter(plugin_dir, module_name)
    classes, functions = [], []
    for attr_name in dir(module):
        if attr_name.startswith("_"):
            continue
        value = getattr(module, attr_name)
        if isinstance(value, type):
            classes.append(attr_name)
        elif callable(value):
            functions.append(attr_name)
    STATE.update(hooks={}, tools={}, cli_commands=[], instance=None, profiles=[], module=module)
    return {"name": os.path.basename(os.path.normpath(plugin_dir)), "kind": "platform-adapter",
            "classes": sorted(classes), "functions": sorted(functions)}


def _handle_load(params: dict) -> dict:
    plugin_dir = params.get("plugin_dir")
    kind = params.get("kind")
    if not isinstance(plugin_dir, str) or not plugin_dir:
        raise ValueError("load.params.plugin_dir must be a path string")
    if not isinstance(kind, str) or not kind:
        raise ValueError("load.params.kind must be a non-empty string")
    plugin_dir = os.path.abspath(os.path.normpath(plugin_dir))
    if not os.path.isdir(plugin_dir):
        raise NotADirectoryError(f"plugin_dir is not a directory: {plugin_dir}")

    extra_sys_path = params.get("extra_sys_path") or []
    if not isinstance(extra_sys_path, list) or not all(isinstance(p, str) for p in extra_sys_path):
        raise ValueError("load.params.extra_sys_path must be a list of path strings")

    # Idempotent: same dir already loaded -> return the cached info (upstream loads once).
    if STATE["loaded"] and os.path.normpath(STATE["plugin_dir"]) == plugin_dir \
            and not params.get("force"):
        return STATE["info"]
    _handle_unload({})  # drop any previous plugin first

    adapter = kind == "platform-adapter"
    _prepare_sys_path(plugin_dir, extra_sys_path, adapter)
    _install_contract_fallbacks()
    module_name = params.get("module_name") or "adapter"
    if kind == "general":
        info = _load_general(plugin_dir)
    elif kind == "memory-provider":
        info = _load_memory_provider(plugin_dir)
    elif kind == "model-provider":
        info = _load_model_provider(plugin_dir)
    elif kind in ("context-engine", "image-gen", "delegation"):
        base, attr = {
            "context-engine": ("ContextEngine", "context_engine"),
            "image-gen": ("ImageGenProvider", "image_gen_provider"),
            "delegation": ("DelegationProvider", "delegation_provider"),
        }[kind]
        info = _load_provider_kind(plugin_dir, kind, base, attr)
    elif kind == "platform-adapter":
        if not isinstance(module_name, str) or not module_name:
            raise ValueError("load.params.module_name must be a non-empty string")
        info = _load_adapter(plugin_dir, module_name)
    else:
        raise ValueError(f"unknown load kind {kind!r} (expected one of the six upstream families)")

    STATE.update(loaded=True, kind=kind, plugin_dir=plugin_dir, info=info)
    return info


# ---------------------------------------------------------------------------
# call handlers
# ---------------------------------------------------------------------------

def _safe_tool_schemas(provider):
    try:
        schemas = provider.get_tool_schemas() or []
        return [_jsonable(s) for s in schemas]
    except Exception as exc:
        _log(f"get_tool_schemas failed: {exc}")
        return []


def _handle_call_hook(params: dict):
    if not STATE["loaded"]:
        raise RuntimeError("no plugin loaded — send a load request first")
    name = params.get("name") or params.get("hook")
    payload = params.get("payload", params.get("args")) or {}
    if not isinstance(name, str) or not name:
        raise ValueError("call_hook.params.name must be a non-empty string")
    if not isinstance(payload, dict):
        raise ValueError("call_hook.params.payload must be a JSON object of keyword arguments")

    if STATE["kind"] == "general":
        fn = STATE["hooks"].get(name)
        if fn is None:
            raise KeyError(f"unknown hook {name!r} (registered: {sorted(STATE['hooks'])})")
        return _jsonable(fn(**payload))

    instance = STATE["instance"]
    if instance is None and STATE["kind"] == "model-provider":
        # No live instance for model providers; expose the registry surface instead.
        if name in ("profiles", "list_profiles"):
            return STATE["profiles"]
        raise KeyError(f"unknown method {name!r} on model provider (use 'profiles')")
    if instance is None and STATE["kind"] == "platform-adapter":
        # Platform adapters load as a module, not an instance: fall back to a module-level
        # callable of that name (e.g. a send helper) so the bridge can drive them directly.
        module = STATE.get("module")
        if module is None:
            raise RuntimeError("no adapter module loaded for this kind")
        fn = getattr(module, name)  # AttributeError -> clean error below
        if not callable(fn):
            raise TypeError(f"{name!r} on the loaded adapter module is not callable")
        return _jsonable(fn(**payload))
    if instance is None:
        raise RuntimeError("plugin has no callable instance for this kind")
    fn = getattr(instance, name)  # AttributeError -> clean error below
    if not callable(fn):
        raise TypeError(f"{name!r} on the loaded instance is not callable")
    return _jsonable(fn(**payload))


def _handle_list_tools(params: dict) -> list:
    if not STATE["loaded"]:
        raise RuntimeError("no plugin loaded — send a load request first")
    if STATE["kind"] == "general":
        return [{"name": n, "description": (t["schema"].get("description") or "") if isinstance(t["schema"], dict) else ""}
                for n, t in sorted(STATE["tools"].items())]
    if STATE["kind"] == "memory-provider" and STATE["instance"] is not None:
        return _safe_tool_schemas(STATE["instance"])
    return []


def _handle_call_tool(params: dict):
    if not STATE["loaded"]:
        raise RuntimeError("no plugin loaded — send a load request first")
    name = params.get("name") or params.get("tool")
    args = params.get("args", {}) or {}
    if not isinstance(name, str) or not name:
        raise ValueError("call_tool.params.name must be a non-empty string")
    if not isinstance(args, dict):
        raise ValueError("call_tool.params.args must be a JSON object")

    kind = STATE["kind"]
    if kind == "general":
        tool = STATE["tools"].get(name)
        if tool is None:
            raise KeyError(f"unknown tool {name!r} (registered: {sorted(STATE['tools'])})")
        handler = tool["handler"]
        try:
            return _jsonable(handler(**args))
        except TypeError as exc:  # positional-style handler
            if args and "**" in str(exc):
                raise
            first = next(iter(args.values()), None)
            return _jsonable(handler(first))

    instance = STATE["instance"]
    if kind == "memory-provider":
        if instance is None:
            raise RuntimeError("no memory provider instance loaded")
        result = instance.handle_tool_call(name, args)  # ABC contract: returns a JSON string
        return result if isinstance(result, str) else _jsonable(result)

    if kind in ("image-gen", "delegation", "context-engine"):
        if instance is None:
            raise RuntimeError("no provider instance loaded")
        fn = getattr(instance, name)
        if not callable(fn):
            raise KeyError(f"unknown method {name!r} on the loaded instance")
        return _jsonable(fn(**args))

    raise ValueError(f"call_tool is not supported for kind {kind!r}")


def _handle_capabilities(params: dict) -> dict:
    return {"loaded": STATE["loaded"], "kind": STATE["kind"],
            "plugin_dir": STATE["plugin_dir"], "python": sys.version.split()[0],
            "info": STATE["info"], "sandbox": STATE.get("sandbox", {"active": False})}


def _handle_unload(params: dict) -> dict:
    if not STATE["loaded"]:
        return {"loaded": False}
    name = os.path.basename(os.path.normpath(STATE["plugin_dir"] or ""))
    # Drop the plugin's modules (package + submodules) so a re-load re-executes them.
    for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
        sys.modules.pop(module_name, None)
    # Platform adapters load under a synthetic package shell (_bridge_pkg_<dir>) — drop it too.
    pkg = STATE.get("_adapter_pkg")
    if isinstance(pkg, str) and pkg:
        for module_name in [m for m in sys.modules if m == pkg or m.startswith(pkg + ".")]:
            sys.modules.pop(module_name, None)
    STATE.update(loaded=False, kind=None, plugin_dir=None, info={}, hooks={}, tools={},
                 cli_commands=[], instance=None, profiles=[], module=None, _adapter_pkg=None)
    return {"loaded": False}


# ---------------------------------------------------------------------------
# main loop
# ---------------------------------------------------------------------------

def _respond(request_id, ok: bool, payload) -> None:
    message = {"id": request_id, "ok": ok}
    if ok:
        message["result"] = payload
    else:
        message["error"] = str(payload[1]) if isinstance(payload, tuple) else str(payload)
        error_type = payload[0] if isinstance(payload, tuple) else type(payload).__name__
        message["error_type"] = error_type
    sys.stdout.write(json.dumps(message, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass
    _install_sandbox_audit_hook()
    _install_stub_finder()
    _log(f"bridge shim ready (python {sys.version.split()[0]})")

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
            handlers = {
                "load": _handle_load,
                "call_hook": _handle_call_hook,
                "list_tools": _handle_list_tools,
                "call_tool": _handle_call_tool,
                "capabilities": _handle_capabilities,
                "unload": _handle_unload,
                "ping": lambda p: "pong",
            }
            handler = handlers.get(method)
            if handler is None:
                raise ValueError(f"unknown method {method!r} (expected load | call_hook | list_tools | "
                                  f"call_tool | capabilities | unload | ping)")
            _respond(request_id, True, handler(params))
        except Exception as exc:  # per-request isolation: keep serving after any failure
            traceback.print_exc(file=sys.stderr)
            _respond(request_id, False, (type(exc).__name__, f"{type(exc).__name__}: {exc}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
