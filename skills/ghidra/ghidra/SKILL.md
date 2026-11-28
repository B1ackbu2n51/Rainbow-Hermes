---
name: ghidra
description: "Decompile and analyze compiled binaries (EXE, DLL, ELF, SO, Mach-O) using Ghidra 12.2. Provides function disassembly, C pseudo-code decompilation, imported/exported symbols, and string extraction."
---

# Ghidra 12.2 Binary Analysis & Decompilation

Use this skill whenever you need to inspect, analyze, or decompile a compiled executable or library (`.exe`, `.dll`, `.so`, `.bin`, ELF, Mach-O).

## Available Tools

The `ghidra` MCP server provides the following tools:

- `ghidra_analyze_binary(binary_path)`:
  Initial triage of a binary. Returns format (PE/ELF/Mach-O), architecture/language (e.g. `x86:LE:64:default`), compiler ID, image base, function count, function list with entry point addresses and prototypes, and imported/exported symbols.

- `ghidra_decompile_function(binary_path, function_name_or_address)`:
  Decompiles a specific function into readable C pseudo-code. Specify either the function symbol name (e.g. `main`, `init`, `FUN_140001000`) or entry point address (e.g. `0x140001008`).

- `ghidra_decompile_all(binary_path)`:
  Decompiles all major non-thunk functions across the binary into C pseudo-code.

- `ghidra_list_strings(binary_path, min_length=4)`:
  Extracts and lists all defined ASCII and Unicode strings found in the binary with their virtual memory addresses.

## Recommended Workflow

1. **Step 1 - Triage:**
   Call `ghidra_analyze_binary` to see the program architecture and locate the main entry point or relevant functions.
2. **Step 2 - String Reference Check:**
   Call `ghidra_list_strings` if looking for URLs, error messages, configuration keys, or file paths.
3. **Step 3 - Targeted Decompilation:**
   Call `ghidra_decompile_function` on key functions (e.g. `main` or specific handlers) to analyze the underlying logic in C pseudo-code.
