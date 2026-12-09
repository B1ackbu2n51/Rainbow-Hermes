# AGENTS.md — Global Agent Mandates

## graphify (Token-Efficient Navigation & Impact Analysis)

This project and workspace supports Graphify knowledge graphs at `graphify-out/` with AST-extracted symbols, god nodes, community structure, and cross-file relationships.

### Exploring & Reading Code (Token Discipline)
- When `graphify-out/graph.json` exists, run `graphify query "<question>"` (or use graphify MCP tools `query_graph`, `get_node`, `shortest_path`, `god_nodes`) **before** running your first grep, search, or source-file read.
- **No Full-File Dumps:** Slice only the located line range (~30–60 lines; see `SOUL.md §4`).
- Use `graphify path "<A>" "<B>"` / `shortest_path` for cross-file call flows and `graphify explain "<concept>"` / `get_node` for focused symbol explanations.
- Dirty `graphify-out/` files are expected after updates; do not skip graphify because of them.
- Use `graphify-out/wiki/index.md` (if present) for broad navigation; read `graphify-out/GRAPH_REPORT.md` only for broad architecture review.

### Graphify-First Pre-Edit Check
- Follow the shared-symbol protection and Minimal-Diff rules in `SOUL.md §3`: when `graphify-out/graph.json` exists, inspect inbound references via `get_node` / `graphify explain` and check `god_nodes` instead of grepping raw files first (fallback without graphify: `rg -n` or a read-only Sub-Agent).
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no LLM cost).

## Dependency-Aktualität & CVE-Hygiene

- **Kein blindes Versions-Raten:** Stabile/Active-LTS-Versionen vor neuen Projekten oder Pins live prüfen; keine EOL-Runtimes oder ungeprüften Vendor-Dateien empfehlen.
- **Kein automatisches Patchen:** Bestehende Pakete, Lockfiles oder Runtimes **niemals ungefragt** ändern — bei CVEs/veralteten Versionen stets transparent hinweisen (Ist-/Zielversion, CVE-IDs vs. `unmaintained`), Konsequenzen & Risiken abwägen und ausdrücklich nachfragen. Details im Skill `dependency-security-hygiene`.
