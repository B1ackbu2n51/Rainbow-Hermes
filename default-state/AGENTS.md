# AGENTS.md — Global Agent Mandates

## graphify (Token-Efficient Navigation & Impact Analysis)

This project and workspace supports Graphify knowledge graphs at `graphify-out/` with AST-extracted symbols, god nodes, community structure, and cross-file relationships.

- **Offline Features Only:** Use **exclusively offline/local Graphify features** (e.g., local AST extraction, `graphify update .`, local queries, and MCP tools). Never invoke cloud-based or external LLM-dependent Graphify features.

### Graph Initialization & Threshold
- **Threshold (> 1,000 lines):** For codebases exceeding 1,000 lines of code, check first whether `graphify-out/graph.json` already exists.
- **Missing Graph:** If no graph exists, do not generate one unprompted—ask the user whether a graph should be created (using offline/AST-only mode).
- **Orientation:** Actively use the existing graph for navigation, dependency analysis, and orientation before manually reading large parts of the codebase.

### Exploring & Reading Code (Token Discipline)
- When `graphify-out/graph.json` exists, run `graphify query "<question>"` (or use graphify MCP tools `query_graph`, `get_node`, `shortest_path`, `god_nodes`) **before** running your first grep, search, or source-file read.
- **No Full-File Dumps:** Read raw files **only** for the specific line ranges (`offset`/`limit` or `sed -n`, ~30–60 lines) that the graph or an earlier read already located. Never read entire files >80 lines by default.
- Use `graphify path "<A>" "<B>"` / `shortest_path` for tracing call flows and cross-file relationships.
- Use `graphify explain "<concept>"` / `get_node` for focused symbol explanations instead of reading full implementations.
- Dirty `graphify-out/` files are expected after updates; dirty graph files are not a reason to skip graphify.
- If `graphify-out/wiki/index.md` exists, use it for broad navigation instead of raw source browsing.
- Read `graphify-out/GRAPH_REPORT.md` only for broad architecture review or when queries do not surface enough context.

### Graphify-First Pre-Edit Check & Post-Edit Sync
- Follow the shared-symbol protection and Minimal-Diff rules in `SOUL.md §3`: when `graphify-out/graph.json` exists, inspect inbound references via `get_node` / `graphify explain` and check `god_nodes` instead of grepping raw files first.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, offline, no LLM cost).
- **Obsidian Export:** Always run `graphify --obsidian` at the end whenever creating or updating a graph.

---

## Rule Formation & Decision Scope

- **No Overgeneralization:** Do not derive general, permanent behavioral rules from project-specific or situational one-off decisions made by the user.
- **Explicit Confirmation:** Adopt behavioral changes as general rules only when the user explicitly defines them as such.

---

## Maintenance of Skills & Instructions

- **Skill Error Correction:** If errors, inaccuracies, or misunderstandings occur while executing a skill, update the affected skill specifically to prevent the issue in the future.
- **Path Hygiene:** **Never** use absolute paths in instructions or skills (use relative paths or placeholders such as `<REPO_ROOT>` instead). Absolute paths are permitted **exclusively in Memory**.

---

## Dependency-Aktualität & CVE-Hygiene

- **Kein blindes Versions-Raten:** Stabile/Active-LTS-Versionen vor neuen Projekten oder Pins live prüfen; keine EOL-Runtimes oder ungeprüften Vendor-Dateien empfehlen.
- **Kein automatisches Patchen:** Bestehende Pakete, Lockfiles oder Runtimes **niemals ungefragt** ändern — bei CVEs/veralteten Versionen stets transparent hinweisen (Ist-/Zielversion, CVE-IDs vs. `unmaintained`), Konsequenzen & Risiken abwägen und ausdrücklich nachfragen. Details im Skill `dependency-security-hygiene`.
