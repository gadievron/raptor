"""Reporting-flag closure: new leaf commands must register the shared
report flags.

Self-contained, stdlib-only. ``reporting_command_census.py`` (same
directory) inventories every argparse leaf-command declaration across
the runtime command surface and traces — bounded, source-only —
whether the shared report flags (``--report-format`` /
``--report-output`` / ``--no-report``) are registered on it, directly
or through imported helpers and parser parents. Until this gate the
census ran only on planted unit-test trees: no workflow or test
executed it against the real repository, so the "every leaf command
registers the report flags" property was unenforced and a new command
could ship without the shared reporting surface, silently.

This gate runs the census on the real tree and compares the rows whose
status is ``domain interface retained`` (registration NOT proven)
against the committed baseline next to this script — the frozen
adoption debt, keyed ``<source>::<scope>::<leaf declaration>`` with an
occurrence count. A new or grown key fails: register the shared flags
on the new command (or route it through a traced helper that does); if
the command deliberately keeps a domain-specific interface, record it
with ``--write-baseline`` and commit the adjudication. Keys that
disappear warn as stale so paid-down debt gets harvested from the
baseline on a calm cadence.

An empty census is an infrastructure failure, not a pass — the command
surface cannot have vanished, so a zero-row walk means the census's
source discovery broke.

Exit codes: 0 clean / stale-warning, 1 new or grown unregistered
command, 2 infrastructure failure (empty census, corrupt baseline).

Usage:
    python3 .github/scripts/check_reporting_commands.py \
        [--root <repo>] [--baseline <path>] [--write-baseline]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from reporting_command_census import census

DEFAULT_BASELINE = (
    Path(__file__).resolve().parent / "reporting_commands_baseline.json"
)

_RETAINED = "domain interface retained"


def retained_counts(repo: Path) -> Counter[str]:
    """Occurrence counts of census rows whose flag registration is not
    proven, keyed ``source::scope::leaf declaration`` (line numbers
    would churn the baseline on every unrelated edit). Raises
    ValueError on an empty census — the command surface cannot be
    empty, so a zero-row walk is a broken discovery, not a clean tree.
    """
    rows = census(repo)
    if not rows:
        raise ValueError(
            f"reporting-command census at {repo} returned no rows — "
            "the command-surface discovery is broken"
        )
    return Counter(
        f"{row['source']}::{row['scope']}::{row['leaf_declaration']}"
        for row in rows if row["status"] == _RETAINED
    )


def load_baseline(path: Path) -> tuple[Counter[str], dict]:
    """ABSENT means pre-adoption (empty); present-but-corrupt raises —
    falling open would demote every recorded row to the failing
    unrecorded path or silently skip comparison."""
    if not path.exists():
        return Counter(), {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read baseline at {path}: {exc}") from exc
    rows = doc.get("retained") if isinstance(doc, dict) else None
    if not isinstance(rows, dict) or any(
        not isinstance(k, str) or type(v) is not int or v < 1
        for k, v in rows.items()
    ):
        raise ValueError(
            f"baseline at {path} must be an object with a 'retained' map "
            f"of positive integer counts — fix or remove it"
        )
    return Counter(rows), doc


def write_baseline(path: Path, retained: Counter[str]) -> None:
    """Record the observed counts, round-tripping the document's
    non-``retained`` fields (the provenance ``note``)."""
    try:
        _, doc = load_baseline(path)
    except ValueError as exc:
        print(f"[reporting-commands] refusing --write-baseline: {exc}; "
              "fix or remove the existing baseline first", file=sys.stderr)
        raise SystemExit(2) from exc
    doc = {k: v for k, v in doc.items() if k != "retained"}
    doc["retained"] = dict(sorted(retained.items()))
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=None,
                    help="repository root (defaults to this checkout)")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--write-baseline", action="store_true",
                    help="record the observed unregistered-command counts")
    args = ap.parse_args()
    repo = (args.root
            or Path(__file__).resolve().parents[2]).resolve()

    try:
        retained = retained_counts(repo)
    except ValueError as exc:
        print(f"[reporting-commands] {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        write_baseline(args.baseline, retained)
        print(f"[reporting-commands] recorded {sum(retained.values())} "
              f"unregistered declaration(s) in {args.baseline}")
        return 0

    try:
        recorded, _ = load_baseline(args.baseline)
    except ValueError as exc:
        print(f"[reporting-commands] {exc}", file=sys.stderr)
        return 2

    grew = sorted(k for k in retained if retained[k] > recorded.get(k, 0))
    if grew:
        print("[reporting-commands] leaf command(s) without the shared "
              "report flags (--report-format/--report-output/--no-report):")
        for k in grew:
            print(f"  {k}: observed {retained[k]} > recorded "
                  f"{recorded.get(k, 0)}")
        print("Register the shared flags on the new command (directly or "
              "via a traced helper/parent), or — for a deliberately "
              "domain-specific interface — record it with --write-baseline "
              f"and commit {args.baseline.name} with the adjudication.")
        return 1
    stale = sorted(k for k in recorded if retained[k] < recorded[k])
    if stale:
        print(f"[reporting-commands] WARN: {len(stale)} recorded row(s) "
              f"above the observed count — refresh with --write-baseline "
              f"and commit {args.baseline.name}:")
        for k in stale:
            print(f"  {k}")
    print(f"[reporting-commands] {sum(retained.values())} unregistered "
          f"declaration(s), all within the recorded adoption debt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
