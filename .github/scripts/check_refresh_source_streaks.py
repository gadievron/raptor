#!/usr/bin/env python3
"""Alarm when a named refresh source has failed too many runs in a row.

The weekly data-refresh workflows deliberately tolerate a single
upstream source failing (one drifted feed must not discard the others'
refresh), and when the surviving feeds are unchanged no PR even opens —
so a PERSISTENTLY failing source was completely invisible: its
ecosystem's detector data staled indefinitely while every run stayed
green.

This script runs after the refresh step. It parses the per-source
result lines from the refresh log, folds them into a small ledger
persisted between runs (actions/cache), and fails the run once any
single source's consecutive-failure streak reaches the threshold.
Parsing zero sources from the log is itself a failure: a log-format
drift must surface as a red run, not disarm the alarm.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Consecutive-failure alarm threshold, in runs (the callers run weekly,
# so runs ~= weeks). Not lower: the popularity and ground-truth feeds
# are community-hosted and flake for a week at a time; alarming on 1-2
# misses would red the pipeline on exactly the transient outages the
# soft per-source tolerance was designed for. Not higher: after a month
# an ecosystem's detector data is not "briefly behind", it is rotting —
# and nothing else will ever surface it, because an unchanged corpus
# opens no PR.
DEFAULT_THRESHOLD = 4

# Per-source result lines, per refresh tool.
#   typosquat:    "  pypi.json            updated"  (also unchanged /
#                 skipped / "failed: ..." / "write-failed: ...")
#   build-corpus: "raptor-sca-build-corpus: kev updated (123 records)"
#                 "raptor-sca-build-corpus: epss FAILED: <err>"
_FORMATS: dict[str, re.Pattern[str]] = {
    "typosquat": re.compile(
        r"^\s+(?P<source>\S+\.json)\s+"
        r"(?P<status>updated|unchanged|skipped|(?:write-)?failed:.*)$"
    ),
    "build-corpus": re.compile(
        r"^raptor-sca-build-corpus: (?P<source>\S+) "
        r"(?P<status>updated|unchanged|FAILED:)"
    ),
}


def parse_statuses(log_text: str, fmt: str) -> dict[str, str]:
    """Map source name -> ``ok`` / ``failed`` / ``skipped``."""
    pattern = _FORMATS[fmt]
    statuses: dict[str, str] = {}
    for line in log_text.splitlines():
        match = pattern.match(line)
        if match is None:
            continue
        status = match.group("status")
        if status in ("updated", "unchanged"):
            statuses[match.group("source")] = "ok"
        elif status == "skipped":
            statuses[match.group("source")] = "skipped"
        else:
            statuses[match.group("source")] = "failed"
    return statuses


def update_ledger(ledger: dict[str, int], statuses: dict[str, str]) -> dict[str, int]:
    """Fold this run's statuses into the consecutive-failure counts.

    ok -> reset to 0; failed -> +1; skipped (not attempted this run)
    -> carried forward unchanged, so a subset run neither heals nor
    worsens an untouched source's streak.
    """
    updated = dict(ledger)
    for source, status in statuses.items():
        if status == "ok":
            updated[source] = 0
        elif status == "failed":
            updated[source] = updated.get(source, 0) + 1
    return updated


def load_ledger(path: Path) -> dict[str, int]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        # A corrupt ledger (torn cache restore) starts the counts over —
        # degraded but loud, never a crash that disarms the refresh run.
        print(f"::warning::refresh-source ledger unreadable ({exc}); starting fresh")
        return {}
    if not isinstance(raw, dict):
        print("::warning::refresh-source ledger malformed; starting fresh")
        return {}
    return {
        str(source): count
        for source, count in raw.items()
        if isinstance(count, int) and count >= 0
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--format", choices=sorted(_FORMATS), required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD)
    args = parser.parse_args(argv)

    try:
        log_text = args.log.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"::error::refresh log unreadable: {exc}")
        return 2
    statuses = parse_statuses(log_text, args.format)
    if not statuses:
        # Anti-vacuity: zero parsed sources means the log format drifted
        # (or the log is empty). A streak alarm reading nothing is a
        # disarmed alarm pretending to be a green one.
        print(
            f"::error::no per-source result lines parsed from {args.log} "
            f"(format {args.format}) — refresh log format drift?"
        )
        return 2

    ledger = update_ledger(load_ledger(args.ledger), statuses)
    args.ledger.parent.mkdir(parents=True, exist_ok=True)
    args.ledger.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")

    for source in sorted(statuses):
        print(f"{source}: {statuses[source]} "
              f"(consecutive failures: {ledger.get(source, 0)})")
    stale = sorted(s for s, n in ledger.items() if n >= args.threshold)
    if stale:
        print(
            f"::error::refresh source(s) failing for {args.threshold}+ "
            f"consecutive runs: {', '.join(stale)} — that data is rotting "
            "silently (an unchanged corpus opens no PR); fix or retire the "
            "source."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
