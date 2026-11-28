"""Pin lint for the LLVM apt-bootstrap script installs.

``llvm.sh`` is executed as root on the runner, but ``apt.llvm.org``
serves it mutable — an upstream (or on-path) change to the script
would run unreviewed with full privileges. The toolchain installs
therefore fetch the same file from its source repository
(opencollab/llvm-jenkins.debian.net) at a pinned commit and verify a
sha256 digest before executing — the CodeQL CLI install's pin pattern.

This lint closes the re-entry path: any workflow that pulls the
mutable copy fails, and every pinned site must carry a well-formed,
mutually consistent commit/sha pair (the two values are refreshed
together) plus the digest check in the same step.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.y*ml"))

_COMMIT_RE = re.compile(r"^\s*LLVM_SH_COMMIT:\s*([0-9a-f]{40})\s*$",
                        re.MULTILINE)
_SHA256_RE = re.compile(r"^\s*LLVM_SH_SHA256:\s*([0-9a-f]{64})\s*$",
                        re.MULTILINE)
_PINNED_FETCH = (
    "https://raw.githubusercontent.com/opencollab/llvm-jenkins.debian.net/"
    "${LLVM_SH_COMMIT}/llvm.sh"
)


def _sites() -> dict[str, str]:
    return {
        wf.name: wf.read_text(encoding="utf-8")
        for wf in WORKFLOWS
        if "llvm.sh" in wf.read_text(encoding="utf-8")
    }


def test_workflows_exist():
    assert WORKFLOWS, "workflow dir went missing — census is vacuous"


def test_no_mutable_llvm_sh_fetch():
    offenders = [
        name for name, text in _sites().items()
        if "apt.llvm.org/llvm.sh" in text
    ]
    assert not offenders, (
        f"{offenders} fetch llvm.sh from apt.llvm.org, which serves it "
        "mutable — fetch the source-repo copy at a pinned commit and "
        "verify LLVM_SH_SHA256 before running it as root"
    )


def test_every_llvm_sh_site_is_commit_and_digest_pinned():
    sites = _sites()
    assert sites, (
        "no workflow installs llvm.sh any more — if the LLVM toolchain "
        "installs were removed on purpose, retire this lint with them"
    )
    pairs: set[tuple[str, str]] = set()
    for name, text in sorted(sites.items()):
        commit = _COMMIT_RE.search(text)
        sha = _SHA256_RE.search(text)
        assert commit and sha, (
            f"{name}: llvm.sh install lacks the LLVM_SH_COMMIT / "
            "LLVM_SH_SHA256 env pair"
        )
        assert _PINNED_FETCH in text, (
            f"{name}: llvm.sh must be fetched from the source repo at "
            "${LLVM_SH_COMMIT}"
        )
        assert "sha256sum --check" in text, (
            f"{name}: llvm.sh install lacks the digest verification"
        )
        pairs.add((commit.group(1), sha.group(1)))
    assert len(pairs) == 1, (
        f"llvm.sh pin pairs diverged across workflows: {sorted(pairs)} — "
        "the commit and digest are refreshed together, everywhere"
    )
