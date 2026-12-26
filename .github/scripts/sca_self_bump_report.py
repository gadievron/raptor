#!/usr/bin/env python3
"""Assemble the self-bump Markdown report from its existing phase artifacts.

RUNNER_TEMP, HARDEN_REPORT and HARDEN_PATCH_APPLIED are supplied by the
workflow. Missing inputs fail before output; this script runs no SCA or Git.
"""

import os
from pathlib import Path
import re


def main():
    temporary = Path(os.environ["RUNNER_TEMP"])
    hardening = Path(os.environ["HARDEN_REPORT"]).read_text(encoding="utf-8")
    proposals = (temporary / "bump-proposals.md").read_text(encoding="utf-8")
    applied = (temporary / "sca-applied.patch").read_text(encoding="utf-8")
    excluded = (temporary / "excluded-workflows.txt").read_text(encoding="utf-8")

    def literal(text):
        fence = "`" * max(3, max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
        return fence + "\n" + text.rstrip() + "\n" + fence

    harden_status = (
        "The Phase 1 hardening patch was applied before Phase 2. The final diff below "
        "is authoritative after later edits and workflow-file exclusions."
        if os.environ["HARDEN_PATCH_APPLIED"] == "true" else
        "No Phase 1 hardening patch was applied. The following is analysis only."
    )
    sections = [
        "# SCA self-bump proposal",
        "## Manifest hardening (Phase 1)", harden_status, hardening,
        "## Non-manifest proposals (Phase 2)",
        "This is proposal analysis, not a list of changes in this PR. `--apply` writes "
        "only Clean-verdict proposals; Review and Block proposals are not applied. "
        "Even a Clean proposal may be excluded. Consult the final diff below.",
        proposals,
        "## Changes remaining in this PR",
        literal(applied) if applied.strip() else "No changes remain after exclusions.",
        "## Skipped and excluded surfaces",
        "Both passes exclude `**/tests/**`, `**/test/**`, `**/fixtures/**`, "
        "`**/testdata/**` and `core/sandbox/scripts/feature-matrix/images/**` from writes. "
        "The phase reports retain their skipped, unsupported and lookup-failure details.",
        "Workflow-file edits reverted before publication (the default token cannot push them):\n\n"
        + literal(excluded) if excluded.strip() else "No workflow-file edits were reverted.",
        "## Validation scope",
        "Both passes use `--no-llm`. The hardening self-test repeats the mechanical "
        "analysis on the patched worktree and checks that no actionable candidates remain "
        "under the same policy. It does not establish functional or native compatibility, "
        "nor prove that every SCA signal was available or passed. Skipped/excluded surfaces "
        "remain unverified. This SCA job does not attest the status of PR checks: "
        "inspect and pass the separate required CI checks, then review the final PR diff "
        "before merging. Proposal counts do not define the changes.",
    ]
    (temporary / "pr-body.md").write_text("\n\n".join(sections) + "\n", encoding="utf-8")


if __name__ == '__main__':
    main()
