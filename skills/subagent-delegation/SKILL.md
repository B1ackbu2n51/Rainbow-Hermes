---
name: subagent-delegation
description: Use when delegating work to subagents via delegate_task.
---

# Subagent Delegation (this host)

## Briefing rules
- **No `<...>` sequences in goal text.** delegate_task rejects them as unexpanded template markers — even for literal XML manifest lines or file names like `app-<variant>.apk`. Rephrase to plain text before dispatch.
- **State verified API surface, not assumed platform facts.** Check stubs/sources first (e.g. `javap -classpath android.jar <class>`). A wrong assumption in a briefing costs hours of child investigation (observed: ~3h wasted on non-existent StorageManager APIs).
- Include exact build commands with env vars, sequential-execution rules, and "do NOT pipe compiler output through tail/head" so the child sees full `e:` diagnostics.

## Task sizing (local model)
- Local qwen subagents degenerate into repetition loops on long multi-part tasks (observed: 3h run, 4 API calls, interrupted mid-investigation). One focused feature/file set per delegation completes reliably (~20 min / ~27 API calls).
- Split compound work into sequential single-feature delegations; verify between them.
- **At most one subagent at a time on this host unless the user explicitly asks for parallelism.** The user has stated that parallel agents make things slower here; local CPU/IO contention makes N parallel children slower overall than sequential. Batch independent work into ONE child's brief instead of spawning siblings.
- **Every entry in `tasks` spawns a real running child** — an accidental extra task (even a placeholder) becomes live work you must then stop via action='stop'. Pass exactly the tasks you intend; when in doubt, one task per call.

## Verifying child results (never trust self-report)
- Re-run tests with `--rerun` (Gradle): UP-TO-DATE is not fresh evidence of green tests.
- Parse test XMLs for real counts — use `python`, NOT `python3` (missing on this host).
- Scope check: `find <dir> -newermt "<dispatch time>"` to confirm the child touched only briefed files; grep for TESTPROBE_ leftovers on disk.
