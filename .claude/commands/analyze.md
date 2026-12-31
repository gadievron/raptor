---
description: Analyze existing SARIF findings with LLM
dispatch: python3 raptor.py analyze
---

# /analyze - RAPTOR LLM Analysis

Analyzes existing SARIF files with LLM (for findings from previous scans).

Execute: `python3 raptor.py analyze --repo <path> --sarif <sarif-file>`

**`--help` / `-h`:** If the user passes only `--help` or `-h`, run `python3 raptor.py analyze --help` and present its output. That command is side-effect-free (no run, lifecycle, output directory, or LLM dispatcher) and is the complete, authoritative flag list — do NOT start analysis or hand-summarise flags from this doc.

Use when you already have SARIF findings and want LLM analysis.

If findings have no verdict, the end of the output says how many, why, and what
to do. Pass that on to the user; never call these findings safe or not
exploitable. The command exits with status 1 if there were findings and none was
analysed, and with 0 if only some are missing.

## Multi-model support

The same `--model`, `--consensus`, `--judge`, and `--aggregate` flags from `/agentic`
work here. When any role flag is provided, `/analyze` preps findings
then dispatches them through the parallel orchestrator:

```
# Analyze with a specific model
python3 raptor.py analyze --repo /path --sarif findings.sarif --model gemini-2.5-pro

# Add consensus + judge
python3 raptor.py analyze --repo /path --sarif findings.sarif \
  --model gemini-2.5-pro --consensus claude-opus-4-6 --judge gpt-5.4

# Multi-model analysis + final aggregation
python3 raptor.py analyze --repo /path --sarif findings.sarif \
  --model claude-opus-4-6 --model gpt-5.4 --aggregate claude-sonnet-4-6
```

Without role flags, `/analyze` runs the sequential single-model path as before.
Add `--sequential` to run it with the model named with `--model`.

---
