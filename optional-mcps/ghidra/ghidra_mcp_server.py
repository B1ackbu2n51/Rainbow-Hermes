"""
ghidra_mcp_server.py

MCP Server & REST Bridge for Ghidra 12.2 Software Reverse Engineering (SRE).
Provides:
  - ghidra_analyze_binary: Metadata, compiler, architecture, functions, symbols
  - ghidra_decompile_function: Pseudo-C decompilation for a function or address
  - ghidra_decompile_all: Pseudo-C decompilation for all major functions
  - ghidra_list_strings: Extract defined ASCII/Unicode strings and locations

Modes:
  - Default (stdio): Used by Hermes Agent via MCP stdio protocol.
  - HTTP mode (--http): Used by Blacky-Chat / Docker via REST facade at http://host.docker.internal:8125/run/<tool>.
"""

import argparse
import asyncio
import json
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, List

# MCP Compat for 1.x and 2.x
try:
    from mcp.server.lowlevel.server import Server as _LowLevelServer
    from mcp.types import (
        CallToolRequestParams,
        CallToolResult,
        ListToolsResult,
        PaginatedRequestParams,
        Tool,
        TextContent,
    )
    _NEUE_API = not hasattr(_LowLevelServer, "list_tools")
except ImportError:
    _NEUE_API = False

from mcp.server.stdio import stdio_server

if not _NEUE_API:
    from mcp.server import Server
    from mcp.types import Tool, TextContent
else:
    class Server(_LowLevelServer):
        def list_tools(self) -> Callable:
            def register(fn: Callable[[], Any]) -> Callable:
                async def handler(_ctx, _params) -> ListToolsResult:
                    return ListToolsResult(tools=list(await fn()))
                self.add_request_handler("tools/list", PaginatedRequestParams, handler)
                return fn
            return register

        def call_tool(self) -> Callable:
            def register(fn: Callable[[str, dict], Any]) -> Callable:
                async def handler(_ctx, params: CallToolRequestParams) -> CallToolResult:
                    inhalt: List[Any] = list(await fn(params.name, params.arguments or {}))
                    return CallToolResult(content=inhalt)
                self.add_request_handler("tools/call", CallToolRequestParams, handler)
                return fn
            return register


server = Server("ghidra")
logger = logging.getLogger("ghidra_server")

GHIDRA_DIR = os.getenv("GHIDRA_INSTALL_DIR", r"C:\AI\ghidra\ghidra_12.2_PUBLIC")
JDK_DIR = os.getenv("JAVA_HOME", r"C:\AI\jdk25\jdk-25.0.5+8")
SCRIPT_DIR = os.path.join(r"C:\AI\ghidra\scripts")
HEADLESS_BAT = os.path.join(GHIDRA_DIR, "support", "analyzeHeadless.bat")


def _get_ghidra_env() -> dict:
    env = os.environ.copy()
    env["JAVA_HOME"] = JDK_DIR
    env["PATH"] = os.path.join(JDK_DIR, "bin") + ";" + env.get("PATH", "")
    return env


def _run_headless_sync(binary_path: str, mode: str, target_arg: str = "") -> str:
    resolved_bin = str(Path(binary_path).resolve())
    if not os.path.isfile(resolved_bin):
        return f"Error: Binary not found at '{binary_path}'"

    if not os.path.isfile(HEADLESS_BAT):
        return f"Error: Ghidra analyzeHeadless script not found at '{HEADLESS_BAT}'"

    tmp_proj_base = r"C:\AI\ghidra\tmp_proj"
    os.makedirs(tmp_proj_base, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=tmp_proj_base) as tmp_proj_dir:
        proj_name = "ghidra_session"
        cmd = [
            HEADLESS_BAT,
            tmp_proj_dir,
            proj_name,
            "-import", resolved_bin,
            "-scriptPath", SCRIPT_DIR,
            "-postScript", "GhidraAgentAnalysis.java", mode, target_arg,
            "-deleteProject",
        ]

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_get_ghidra_env(),
                stdin=subprocess.DEVNULL,
                timeout=300,
            )
            out = res.stdout
            marker_start = "=== GHIDRA_AGENT_RESULT_START ==="
            marker_end = "=== GHIDRA_AGENT_RESULT_END ==="

            if marker_start in out and marker_end in out:
                start_idx = out.find(marker_start) + len(marker_start)
                end_idx = out.find(marker_end)
                return out[start_idx:end_idx].strip()
            elif marker_start in out:
                start_idx = out.find(marker_start) + len(marker_start)
                return out[start_idx:].strip()
            else:
                clean_err = (res.stderr or out)[-1500:]
                return f"Ghidra finished with return code {res.returncode}:\n{clean_err}"

        except subprocess.TimeoutExpired:
            return "Error: Ghidra analysis timed out after 300 seconds."
        except Exception as e:
            return f"Error executing Ghidra: {str(e)}"


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="ghidra_analyze_binary",
            description=(
                "Analyze a compiled binary (EXE, DLL, ELF, SO, Mach-O) using Ghidra Headless Analyzer. "
                "Returns executable format, architecture/language, compiler ID, image base, function count, "
                "function signatures with entry points, and imported/exported symbols."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "binary_path": {"type": "string", "description": "Absolute or relative path to the binary file to analyze"},
                },
                "required": ["binary_path"],
            },
        ),
        Tool(
            name="ghidra_decompile_function",
            description=(
                "Decompile a specific function or address in a binary into C pseudo-code using Ghidra's decompiler. "
                "Specify function_name_or_address as a function name (e.g. 'main', 'FUN_140001000') or hex address (e.g. '0x140001008')."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "binary_path": {"type": "string", "description": "Path to the binary file"},
                    "function_name_or_address": {"type": "string", "description": "Name or hex address of the function to decompile"},
                },
                "required": ["binary_path", "function_name_or_address"],
            },
        ),
        Tool(
            name="ghidra_decompile_all",
            description=(
                "Decompile all major functions in a binary into C pseudo-code using Ghidra's decompiler engine."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "binary_path": {"type": "string", "description": "Path to the binary file"},
                },
                "required": ["binary_path"],
            },
        ),
        Tool(
            name="ghidra_list_strings",
            description=(
                "Extract and list defined ASCII/Unicode strings found in the binary along with their memory addresses."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "binary_path": {"type": "string", "description": "Path to the binary file"},
                    "min_length": {"type": "integer", "description": "Minimum length of strings to report (default: 4)"},
                },
                "required": ["binary_path"],
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    binary_path = arguments.get("binary_path", "")
    if not binary_path:
        return [TextContent(type="text", text="Error: 'binary_path' argument is required")]

    if name == "ghidra_analyze_binary":
        res = await asyncio.to_thread(_run_headless_sync, binary_path, "summary")
        return [TextContent(type="text", text=res)]

    elif name == "ghidra_decompile_function":
        target = arguments.get("function_name_or_address", "")
        if not target:
            return [TextContent(type="text", text="Error: 'function_name_or_address' argument is required")]
        res = await asyncio.to_thread(_run_headless_sync, binary_path, "decompile", target)
        return [TextContent(type="text", text=res)]

    elif name == "ghidra_decompile_all":
        res = await asyncio.to_thread(_run_headless_sync, binary_path, "decompile_all")
        return [TextContent(type="text", text=res)]

    elif name == "ghidra_list_strings":
        min_len = str(arguments.get("min_length", 4))
        res = await asyncio.to_thread(_run_headless_sync, binary_path, "strings", min_len)
        return [TextContent(type="text", text=res)]

    return [TextContent(type="text", text=f"Unknown tool: {name}")]


# ── HTTP REST Server for Blacky-Chat / Docker / Network access ───────────

async def start_http_server(port: int = 8125):
    from aiohttp import web

    routes = web.RouteTableDef()

    @routes.get("/health")
    async def health_check(request):
        return web.json_response({"status": "ok", "service": "ghidra_mcp_bridge", "version": "12.2"})

    @routes.post("/run/{tool_name}")
    async def run_tool_http(request):
        tool_name = request.match_info["tool_name"]
        try:
            body = await request.json() if request.can_read_body else {}
        except Exception:
            body = {}
        
        contents = await call_tool(tool_name, body)
        response_text = "\n".join(c.text for c in contents if hasattr(c, "text"))
        return web.json_response({"output": response_text})

    app = web.Application()
    app.add_routes(routes)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port)
    print(f"Ghidra HTTP Bridge running on http://0.0.0.0:{port}")
    await site.start()
    while True:
        await asyncio.sleep(3600)


def main():
    parser = argparse.ArgumentParser(description="Ghidra MCP and HTTP Server")
    parser.add_argument("--http", action="store_true", help="Start HTTP REST server")
    parser.add_argument("--port", type=int, default=8125, help="Port for HTTP server (default 8125)")
    args = parser.parse_args()

    if args.http:
        asyncio.run(start_http_server(args.port))
    else:
        async def run_stdio():
            async with stdio_server() as (read_stream, write_stream):
                await server.run(read_stream, write_stream, server.create_initialization_options())
        asyncio.run(run_stdio())


if __name__ == "__main__":
    main()
