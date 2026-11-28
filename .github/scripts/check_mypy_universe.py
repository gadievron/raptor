"""Full-runtime-universe mypy gate with an adoption-debt baseline.

The nightly type check once covered ``core/`` and ``packages/`` only,
while the runtime universe (``runtime_universe.RUNTIME_ROOTS``) also
carries ``engine/``, ``plugins/``, ``libexec/`` and the repo-root
entry modules — those roots were never type-checked anywhere. This
gate derives its targets from :mod:`runtime_universe` so a new root
or entry module is covered the day it appears, and compares the
result against an adoption baseline so the pre-existing error debt in
the newly covered roots is visible and frozen (it may shrink, never
grow) instead of either hiding the debt or leaving the lane
permanently red.

Target derivation (why not pass the universe files verbatim):

* roots whose universe members include ``*.py`` files are passed as
  DIRECTORIES — explicit file arguments bypass the pyproject
  ``[tool.mypy]`` ``exclude`` adjudication (e.g. the dash-named
  ``packages/static-analysis/`` corpus, which mypy cannot even model
  as a package and hard-errors on). Directory targets check a
  superset of the universe's ``.py`` members (subsystem ``scripts/``
  dirs, ``core/testing/``); checking more is safe, the universe pins
  the floor.
* repo-root entry modules (``raptor.py`` and siblings) and the
  extensionless python-shebang launchers (``libexec/``, plugin hook
  scripts) are passed explicitly — no directory covers them.
  ``--scripts-are-modules`` makes mypy accept the launchers' dashed
  file names; ``--explicit-package-bases`` resolves ``engine/``'s
  ``__init__``-less package dirs (duplicate-module error otherwise).

Baseline semantics (cf. ``check_skip_budget.py``; keys are
``<relpath>::<mypy error code>`` so a fixed error cannot mask a newly
introduced one elsewhere in the tree, only an identically coded error
in the same file):

* observed count for a key ABOVE the recorded count, or any observed
  key with no record — fail. The clean surface is zero-tolerance.
* recorded count above the observed one (including no longer
  observed) — warn that the recorded debt is stale; exit 0 so paying
  debt never reddens the lane.
* an ABSENT baseline treats every error as unrecorded (pre-adoption);
  a present but unreadable or misshapen one exits 2 — falling open to
  "nothing recorded" would disable enforcement behind one corrupt
  commit.

Exit codes: 0 clean / stale-debt warning, 1 growth or unrecorded
errors, 2 infrastructure failure (mypy crash, unparseable summary,
corrupt baseline, vacuous run).

Usage:
    python3 .github/scripts/check_mypy_universe.py \
        [--write-baseline] [--baseline <path>] [--repo <path>]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from runtime_universe import repo_root, runtime_file_universe

DEFAULT_BASELINE = Path(__file__).resolve().parent / "mypy_universe_baseline.json"

#: Checked-file-count slack below the universe size before the run is
#: declared vacuous. Too low (0) false-fails on legitimate pyproject
#: ``exclude`` adjudications (the ``static-analysis/`` corpus today,
#: future curated corpora) — those files are universe members mypy is
#: TOLD not to check. Too high (100+) stops catching a dropped
#: launcher surface (the smallest root, ``libexec``, is ~90 files; a
#: derivation bug that lost it must trip this floor). Dir-target
#: checking of extra non-universe files (``scripts/``, ``core/testing``)
#: only pushes the count UP, so the slack needs to absorb excludes only.
_VACUITY_SLACK = 50

_ERROR_LINE_RE = re.compile(
    r"^(?P<path>[^:\n]+):\d+(?::\d+)?: error: .*\[(?P<code>[\w-]+)\]$"
)
_SUMMARY_RE = re.compile(
    r"^(?:Found \d+ errors? in \d+ files? \(checked (?P<checked>\d+) source files?\)"
    r"|Success: no issues found in (?P<clean>\d+) source files?)$"
)


def mypy_targets(repo: Path) -> list[str]:
    """Repo-relative mypy targets derived from the runtime universe."""
    universe = runtime_file_universe(repo)
    if not universe:
        raise ValueError(f"runtime file universe at {repo} is empty")
    dir_roots: set[str] = set()
    explicit: list[str] = []
    for p in universe:
        rel = p.relative_to(repo)
        if rel.parent == Path("."):
            explicit.append(str(rel))  # repo-root entry module
        elif p.suffix != ".py":
            explicit.append(str(rel))  # extensionless launcher
        else:
            dir_roots.add(rel.parts[0])
    return sorted(dir_roots) + sorted(explicit)


def parse_report(stdout: str) -> tuple[Counter[str], int]:
    """``(<relpath>::<code> counts, checked-file count)`` from mypy
    output. A missing or unparseable summary line raises — a gate
    that cannot see how much was checked must not report a verdict.
    """
    errors: Counter[str] = Counter()
    checked: int | None = None
    for raw in stdout.splitlines():
        line = raw.strip()
        m = _ERROR_LINE_RE.match(line)
        if m:
            errors[f"{m.group('path')}::{m.group('code')}"] += 1
            continue
        s = _SUMMARY_RE.match(line)
        if s:
            checked = int(s.group("checked") or s.group("clean"))
    if checked is None:
        raise ValueError("no mypy summary line found — cannot verify the "
                         "run checked anything")
    return errors, checked


def load_baseline(path: Path) -> tuple[Counter[str], dict]:
    """``(recorded error counts, full document)``. ABSENT means
    pre-adoption (empty); present-but-corrupt raises (fail closed —
    an empty fallback would demote every recorded key to the failing
    unrecorded path, or worse, a shape that skips comparison).
    """
    if not path.exists():
        return Counter(), {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read baseline at {path}: {exc}") from exc
    errors = doc.get("errors") if isinstance(doc, dict) else None
    if not isinstance(errors, dict) or any(
        not isinstance(k, str) or type(v) is not int or v < 0
        for k, v in errors.items()
    ):
        raise ValueError(
            f"baseline at {path} must be an object with an 'errors' map of "
            f"non-negative integer counts — fix or remove it"
        )
    return Counter({k: v for k, v in errors.items() if v}), doc


def write_baseline(path: Path, observed: Counter[str]) -> None:
    """Record the observed counts, round-tripping the document's
    non-``errors`` fields (the provenance ``note``). A corrupt
    existing baseline refuses the rewrite rather than erasing it.
    """
    try:
        _, doc = load_baseline(path)
    except ValueError as exc:
        print(f"[mypy-universe] refusing --write-baseline: {exc}; "
              "fix or remove the existing baseline first", file=sys.stderr)
        raise SystemExit(2) from exc
    doc = {k: v for k, v in doc.items() if k != "errors"}
    doc["errors"] = dict(sorted(observed.items()))
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def compare(observed: Counter[str], recorded: Counter[str],
            baseline_name: str) -> int:
    grew = sorted(k for k in observed if observed[k] > recorded.get(k, 0))
    if grew:
        print("[mypy-universe] type errors above the recorded adoption "
              "debt:")
        for k in grew:
            print(f"  {k}: observed {observed[k]} > recorded "
                  f"{recorded.get(k, 0)}")
        print("Fix the new errors (mypy output above names them); only an "
              "intentionally adopted debt change refreshes with "
              f"--write-baseline and commits {baseline_name}.")
        return 1
    stale = sorted(k for k in recorded if observed[k] < recorded[k])
    if stale:
        print(f"[mypy-universe] WARN: {len(stale)} recorded key(s) above "
              f"the observed count — debt was paid; refresh with "
              f"--write-baseline and commit {baseline_name} so the "
              f"headroom cannot be silently re-spent.")
    total = sum(observed.values())
    print(f"[mypy-universe] {total} error(s) across {len(observed)} "
          f"file/code key(s), within the recorded adoption debt.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--repo", type=Path, default=None,
                    help="repository root (defaults to this checkout)")
    ap.add_argument("--write-baseline", action="store_true",
                    help="record the observed error counts")
    args = ap.parse_args()
    repo = (args.repo or repo_root()).resolve()

    try:
        targets = mypy_targets(repo)
    except ValueError as exc:
        print(f"[mypy-universe] {exc}", file=sys.stderr)
        return 2
    universe_size = len(runtime_file_universe(repo))

    proc = subprocess.run(
        [sys.executable, "-m", "mypy", "--config-file", "pyproject.toml",
         "--explicit-package-bases", "--scripts-are-modules", *targets],
        cwd=repo, capture_output=True, text=True,
    )
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    if proc.returncode not in (0, 1):
        print(f"[mypy-universe] mypy exited {proc.returncode} — "
              "infrastructure failure, not a type verdict", file=sys.stderr)
        return 2

    try:
        observed, checked = parse_report(proc.stdout)
    except ValueError as exc:
        print(f"[mypy-universe] {exc}", file=sys.stderr)
        return 2
    if checked < universe_size - _VACUITY_SLACK:
        print(f"[mypy-universe] vacuous run: mypy checked {checked} files "
              f"but the runtime universe holds {universe_size} — the "
              "target derivation or config lost a root", file=sys.stderr)
        return 2

    if args.write_baseline:
        write_baseline(args.baseline, observed)
        print(f"[mypy-universe] recorded {sum(observed.values())} error(s) "
              f"in {args.baseline}")
        return 0

    try:
        recorded, _ = load_baseline(args.baseline)
    except ValueError as exc:
        print(f"[mypy-universe] {exc}", file=sys.stderr)
        return 2
    return compare(observed, recorded, args.baseline.name)


if __name__ == "__main__":
    sys.exit(main())
