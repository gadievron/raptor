---
description: List all available RAPTOR commands
dispatch: skill
exclude_from_listing: true
---

# RAPTOR Command Reference

Output "RAPTOR commands:" then list all available RAPTOR slash commands grouped by workflow stage. Use the groups below as `**bold headers**`, each followed by a bullet list of commands in alphabetical order. Format: `- /command <args> — Description`. Derive the command list from the available skills — do not use a hardcoded list.

**Discover**
Find vulnerabilities: agentic, codeql, fuzz, openant, scan, sca, web.

**Analyse**
Go deeper: analyze, audit, binary, crash-analysis, describe, frida, ghidra, oss-forensics, threat-model, understand, validate.

**Exploit & fix**
Act on findings: cve-diff, cve-env, exploit, patch.

**Report**
Present results: annotate, diagram, review, scorecard.

**Project**
Manage work: ask, project, sage, tune, version.

After the groups, on a separate line: `- /create-skill — Save approaches as reusable skills (alpha)`

Omit commands flagged as "unavailable" in the most recent startup warnings. Commands flagged as "limited" should still be shown with a note (e.g., `(limited — rr not found)`).

Exclude non-RAPTOR commands (e.g., /help) and internal/duplicate commands (`/commands` itself, `raptor`, `raptor-scan`, `raptor-fuzz`, `raptor-web`, `raptor-frida`, `raptor-sca`).

End with: "Commands with missing dependencies are omitted. Check the startup warnings for details."
