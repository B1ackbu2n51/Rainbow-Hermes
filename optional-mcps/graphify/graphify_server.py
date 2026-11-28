"""
graphify_server.py

MCP server exposing Graphify codebase knowledge graph intelligence:
Deterministic AST parsing (Tree-sitter), community clustering,
graph traversal (BFS/DFS), shortest call paths, and Obsidian export.
"""

import asyncio
import json
import logging
import subprocess
import sys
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

server = Server("graphify")
logger = logging.getLogger("graphify_server")


def _run_graphify_cmd(args: list[str], cwd: str | None = None) -> tuple[int, str, str]:
    """Execute a graphify CLI command synchronously in a subprocess."""
    cmd = [sys.executable, "-m", "graphify"] + args
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd or ".",
            capture_output=True,
            text=True,
            timeout=300,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as e:
        return 1, "", str(e)


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="graphify_build",
            description=(
                "Parse an entire codebase with Tree-sitter AST, extract functions, classes, calls, "
                "and build a persistent knowledge graph with community detection. "
                "Creates graphify-out/graph.json and GRAPH_REPORT.md."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Root directory of the codebase to analyze (default: '.')"},
                    "update": {"type": "boolean", "description": "If true, only incrementally updates changed files (fast)"},
                },
            },
        ),
        Tool(
            name="graphify_query",
            description=(
                "Query the codebase knowledge graph using BFS graph traversal. Returns exact callers, "
                "callees, implementations, and architectural relationships without hallucination or token waste."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "question": {"type": "string", "description": "The architectural or code question to ask the graph"},
                    "path": {"type": "string", "description": "Root directory containing graphify-out/ (default: '.')"},
                    "depth": {"type": "integer", "description": "Graph traversal search depth (default: 3, max: 6)"},
                },
                "required": ["question"],
            },
        ),
        Tool(
            name="graphify_inspect_node",
            description=(
                "Look up a specific symbol (class, function, file, or module) in the codebase knowledge graph "
                "to see where it is declared/defined and all incoming/outgoing connections."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "symbol": {"type": "string", "description": "Name or identifier of the class, function, or file to inspect"},
                    "path": {"type": "string", "description": "Root directory containing graphify-out/ (default: '.')"},
                },
                "required": ["symbol"],
            },
        ),
        Tool(
            name="graphify_shortest_path",
            description=(
                "Find the shortest dependency or call path between two concepts/symbols in the knowledge graph. "
                "Traces caller-to-callee chain across files."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "source": {"type": "string", "description": "Source symbol or function name"},
                    "target": {"type": "string", "description": "Target symbol or function name"},
                    "path": {"type": "string", "description": "Root directory containing graphify-out/ (default: '.')"},
                    "undirected": {"type": "boolean", "description": "Whether to ignore edge direction (default: false)"},
                },
                "required": ["source", "target"],
            },
        ),
        Tool(
            name="graphify_god_nodes",
            description=(
                "List the central hub components ('God Nodes') in the codebase with the highest degree of connectivity."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Root directory containing graphify-out/ (default: '.')"},
                    "top_n": {"type": "integer", "description": "Number of top central hubs to return (default: 10)"},
                },
            },
        ),
        Tool(
            name="graphify_export_obsidian",
            description=(
                "Export the entire codebase knowledge graph as linked Markdown notes and Obsidian Canvas "
                "into an Obsidian vault directory."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "vault_dir": {"type": "string", "description": "Destination Obsidian vault directory path"},
                    "path": {"type": "string", "description": "Root directory containing graphify-out/ (default: '.')"},
                },
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    target_path = arguments.get("path") or "."
    resolved_dir = str(Path(target_path).resolve())

    if name == "graphify_build":
        is_update = bool(arguments.get("update", False))
        cmd_args = ["update", resolved_dir] if is_update else [resolved_dir]
        code, out, err = await asyncio.to_thread(_run_graphify_cmd, cmd_args, cwd=resolved_dir)
        if code != 0:
            return [TextContent(type="text", text=f"Error running graphify build: {err or out}")]

        out_summary = f"Graphify build completed for '{resolved_dir}':\n{out}\n"
        report_file = Path(resolved_dir) / "graphify-out" / "GRAPH_REPORT.md"
        if report_file.exists():
            out_summary += f"\n--- Summary from {report_file.name} ---\n{report_file.read_text(encoding='utf-8')[:1500]}..."
        return [TextContent(type="text", text=out_summary)]

    elif name == "graphify_query":
        question = arguments.get("question") or arguments.get("query") or ""
        if not question:
            return [TextContent(type="text", text="Error: 'question' argument is required")]
        cmd_args = ["query", question]
        if arguments.get("dfs"):
            cmd_args.append("--dfs")
        if arguments.get("budget"):
            cmd_args.extend(["--budget", str(int(arguments["budget"]))])
        code, out, err = await asyncio.to_thread(_run_graphify_cmd, cmd_args, cwd=resolved_dir)
        if code != 0:
            return [TextContent(type="text", text=f"Error querying graphify: {err or out}")]
        return [TextContent(type="text", text=out or "No matching nodes found in knowledge graph.")]

    elif name == "graphify_inspect_node":
        symbol = arguments.get("symbol") or arguments.get("node") or ""
        if not symbol:
            return [TextContent(type="text", text="Error: 'symbol' argument is required")]
        cmd_args = ["explain", symbol]
        code, out, err = await asyncio.to_thread(_run_graphify_cmd, cmd_args, cwd=resolved_dir)
        if code != 0:
            return [TextContent(type="text", text=f"Error inspecting node: {err or out}")]
        return [TextContent(type="text", text=out or f"No symbol matching '{symbol}' found.")]

    elif name == "graphify_shortest_path":
        source = arguments.get("source", "")
        target = arguments.get("target", "")
        if not source or not target:
            return [TextContent(type="text", text="Error: 'source' and 'target' are required")]
        cmd_args = ["path", source, target]
        if arguments.get("undirected"):
            cmd_args.append("--undirected")
        code, out, err = await asyncio.to_thread(_run_graphify_cmd, cmd_args, cwd=resolved_dir)
        if code != 0:
            return [TextContent(type="text", text=f"Error finding path: {err or out}")]
        return [TextContent(type="text", text=out or f"No path found between '{source}' and '{target}'.")]

    elif name == "graphify_god_nodes":
        top_n = int(arguments.get("top_n") or arguments.get("limit") or 10)
        graph_file = Path(resolved_dir) / "graphify-out" / "graph.json"
        if not graph_file.exists():
            return [TextContent(type="text", text=f"Error: No graph found at {graph_file}. Run graphify_build first.")]
        try:
            data = json.loads(graph_file.read_text(encoding="utf-8"))
            nodes = data.get("nodes", [])
            links = data.get("links", data.get("edges", []))
            
            # Count degrees
            deg = {}
            for l in links:
                s = l.get("source") or l.get("_src")
                t = l.get("target") or l.get("_tgt")
                if s: deg[s] = deg.get(s, 0) + 1
                if t: deg[t] = deg.get(t, 0) + 1
            
            sorted_nodes = sorted(deg.items(), key=lambda x: -x[1])[:top_n]
            node_map = {n.get("id"): n for n in nodes}

            res = f"Top {len(sorted_nodes)} Central Architectural Components (God Nodes):\n"
            for nid, dcount in sorted_nodes:
                ndata = node_map.get(nid, {})
                label = ndata.get("label", nid)
                source_file = ndata.get("source_file", "")
                res += f"  - {label} ({source_file}) — {dcount} connections\n"
            return [TextContent(type="text", text=res)]
        except Exception as e:
            return [TextContent(type="text", text=f"Error computing god nodes: {e}")]

    elif name == "graphify_export_obsidian":
        vault_dir = arguments.get("vault_dir")
        if not vault_dir:
            vault_dir = str(Path(resolved_dir) / "graphify-out" / "obsidian")
        cmd_args = ["export", "obsidian", "--dir", vault_dir]
        code, out, err = await asyncio.to_thread(_run_graphify_cmd, cmd_args, cwd=resolved_dir)
        if code != 0:
            return [TextContent(type="text", text=f"Error exporting to Obsidian: {err or out}")]
        return [TextContent(type="text", text=f"Knowledge graph successfully exported to Obsidian vault at '{vault_dir}':\n{out}")]

    return [TextContent(type="text", text=f"Unknown tool: {name}")]


async def run():
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(run())
