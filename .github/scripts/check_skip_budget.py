"""Per-lane skip-count budget gate.

Self-contained, stdlib-only. Compares the skip count a pytest lane
just reported (its junit XML) against the count recorded for that
lane in ``skip_budget_baseline.json`` next to this script, and fails
when the count grew without a baseline update.

Lanes are the CI dispatch units that run pytest with a deterministic
collection shape: the ``_tier.yml`` tiers (keyed ``<tier>/image`` and
``<tier>/runner`` — the two execution paths run under different
provisioning, so their counts are recorded separately), the nightly
full-collection lanes (``nightly-default``, ``nightly-slow``,
``nightly-integration``), and this gate's own home suite
(``ci-lint``, explicitly informational with ``--report-only``), and the
separately owned, zero-skip ReDoS census
(``redos-census``). Finer granularity (per test file, per
matrix batch) was rejected: batch partitions are dynamic per run, so
their counts are not stable keys.

Input is the junit XML pytest already writes (``--junitxml``) — the
run's own artifact, no second collection pass and no terminal-output
parsing. A collection pass was rejected because it cannot observe
runtime ``pytest.skip()`` calls; terminal parsing because the summary
line's shape varies with verbosity and plugins.

CI semantics (baseline pattern, cf. ``check_vocab_lists.py``):

* explicit ``--report-only`` — validate XML and report the count without
  reading/writing a baseline or prompting for one. It cannot be combined
  with ``--full`` or ``--write-baseline``; default enforcing modes are unchanged.
* lane recorded, observed count ABOVE the recorded count — fail.
* lane recorded, observed count below it — with ``--full`` (the lane
  ran its complete collection: nightly lanes, force-full dispatch),
  warn that the recorded count is stale headroom; without ``--full``
  (a path-filtered run collects a subset, so a lower count is
  expected) stay silent.
* lane not recorded — print the observed count with the exact
  refresh command; never fail. This is the adoption path: counts are
  runner-environment facts, so they are seeded from a CI run's own
  output rather than hand-typed.

Note that without ``--full`` the growth check compares a subset's
count against the full-collection baseline, so growth inside a
filtered run only trips once it exceeds the whole recorded count —
the full-dispatch events (merge queue, scheduled full suite, the
nightlies) provide the exact enforcement.

Usage:
    python3 .github/scripts/check_skip_budget.py \
        --lane <name> --junit-xml <file> [--junit-xml <file> ...] \
        [--full] [--write-baseline] [--baseline <path>]
    python3 .github/scripts/check_skip_budget.py \
        --lane ci-lint --junit-xml <file> --report-only

Multiple ``--junit-xml`` files sum (a lane split across attempts or
batches). Exit codes: 0 clean / warn / unrecorded lane / explicit report, 1 growth
over the recorded count, 2 usage error — missing or unparseable
XML, and in enforcing modes a PRESENT but unreadable/misshapen baseline (an absent
baseline is the pre-adoption state; a corrupt one must not fall
open to "nothing recorded"). A gate that passes on bad input is a
hole, not a pass.
"""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import nullcontext
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_BASELINE = Path(__file__).resolve().parent / "skip_budget_baseline.json"


def _log_field(value: str) -> str:
    """Keep untrusted fields on one line and neutralise legacy runner commands."""
    escaped = ascii(value[:160])[1:-1].replace("##[", r"##\x5b")
    return escaped[:160] + ("..." if len(value) > 160 or len(escaped) > 160 else "")


def _log_path(path: Path) -> str:
    """The end of a long path, which names the report."""
    text = str(path)
    return _log_field(text) if len(ascii(text)) <= 160 else "..." + _log_field(text[-120:])


class SkipReasons:
    """Keep bounded examples while the parser releases completed elements."""

    def __init__(self):
        self.counts = Counter()
        self.examples = {}
        self.omitted = 0

    def add(self, skip: ET.Element, case: ET.Element) -> None:
        reason = (skip.get("message") or "").strip()
        if len(reason) > 1024 or (len(self.counts) >= 512 and reason not in self.counts):
            self.omitted += 1
            return
        self.counts[reason] += 1
        if reason not in self.examples:
            parts = (case.get("classname"), case.get("name"))
            self.examples[reason] = "::".join(_log_field(p) for p in parts if p)

    def report(self) -> None:
        for reason, count in self.counts.most_common(5):
            example = self.examples[reason] or "(unnamed test)"
            print(f"[skip-budget] {count} skips: {_log_field(reason) or '(no reason)'} "
                  f"(example: {example})")
        if self.omitted:
            print(f"[skip-budget] {self.omitted} skips excluded from reason ranking "
                  "(message length or distinct reason limit)")


def count_skips(junit_path: Path, reasons: SkipReasons | None = None) -> int:
    """Count detailed skip records and verify suite counters agree.

    Nested suite rollups must not count the same skip twice. Summary-only
    reports retain the historical attribute-based counting behavior.
    """
    suites = []
    active_suites = []
    elements = []
    root_tag = None
    cases = 0
    detailed_skips = 0
    try:
        with (nullcontext(junit_path) if hasattr(junit_path, 'read') else open(junit_path, 'rb')) as stream:
            for event, element in ET.iterparse(stream, events=('start', 'end')):
                if event == 'start':
                    if root_tag is None:
                        root_tag = element.tag
                    elements.append(element)
                    if element.tag == 'testsuite':
                        row = {'raw': element.get('skipped', '0'), 'observed': 0}
                        suites.append(row)
                        active_suites.append(row)
                    continue
                if element.tag == 'skipped' and len(elements) > 1 and elements[-2].tag == 'testcase':
                    detailed_skips += 1
                    if reasons is not None:
                        reasons.add(element, elements[-2])
                    for row in active_suites:
                        row['observed'] += 1
                elif element.tag == 'testcase':
                    cases += 1
                elif element.tag == 'testsuite':
                    active_suites.pop()
                elements.pop()
                element.clear()
                if elements:
                    elements[-1].remove(element)
    except (OSError, ET.ParseError) as exc:
        raise ValueError(f'cannot read junit XML at {junit_path}: {exc}') from exc
    if not suites:
        raise ValueError(f'no <testsuite> element in {junit_path}')
    selected = suites[:1] if root_tag == 'testsuite' and not cases else suites
    total = 0
    for row in selected:
        raw = row['raw']
        try:
            count = int(raw)
            if count < 0:
                raise ValueError('negative skip count')
            total += count
        except ValueError as exc:
            raise ValueError(f'invalid skipped= attribute (expected a non-negative integer) in {junit_path}: {raw!r}') from exc
        if cases and row['observed'] != count:
            raise ValueError(f'skipped= counter does not match testcase records in {junit_path}: reported {count}, observed {row["observed"]}')
    return detailed_skips if cases else total


def load_baseline(path: Path) -> dict:
    """An ABSENT baseline is empty (pre-adoption); a present but
    unreadable or misshapen one raises — falling open to {} would
    demote every recorded lane to the non-enforcing NOTICE path
    behind one corrupt commit, exactly the silent-off failure this
    gate exists to close.
    """
    if not path.exists():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        msg = f"cannot read baseline at {path}: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(loaded, dict) or any(
        not isinstance(v, dict) for v in loaded.values()
    ):
        msg = (
            f"baseline at {path} is not a JSON object of row objects "
            f"— fix or remove it"
        )
        raise ValueError(msg)
    return loaded


def write_baseline(path: Path, lane: str, skips: int) -> None:
    """Record *lane*'s observed count, ROUND-TRIPPING every other
    lane's row and this row's non-count fields (a reviewer's ``note``,
    any future schema field) — the same note-preserving refresh
    contract as ``check_vocab_lists.write_baseline``.

    A present-but-unreadable baseline REFUSES the rewrite: treating it
    as empty would erase every other lane's row in one keystroke.
    """
    try:
        entries = {k: dict(v) for k, v in load_baseline(path).items()}
    except ValueError as exc:
        print(
            f"[skip-budget] refusing --write-baseline: {exc}; "
            "fix or remove the existing baseline first",
            file=sys.stderr,
        )
        raise SystemExit(2) from exc
    row = {k: v for k, v in entries.get(lane, {}).items() if k != "skips"}
    entries[lane] = {**row, "skips": skips}
    path.write_text(
        json.dumps(entries, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lane", required=True,
                    help="baseline key for this pytest lane")
    ap.add_argument("--junit-xml", action="append", type=Path,
                    required=True, dest="junit_xml",
                    help="pytest --junitxml output (repeatable; summed)")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--full", action="store_true",
                    help="this run collected the lane's full test set — "
                         "also warn when the count fell below the "
                         "recorded one")
    ap.add_argument("--write-baseline", action="store_true",
                    help="record the observed count for this lane")
    ap.add_argument("--report-only", action="store_true",
                    help="validate/report skips without reading or enforcing a baseline")
    args = ap.parse_args()
    if args.report_only and (args.full or args.write_baseline):
        ap.error("--report-only cannot be combined with --full or --write-baseline")

    try:
        reasons = SkipReasons()
        counts = [count_skips(p, reasons) for p in args.junit_xml]
        observed = sum(counts)
    except ValueError as exc:
        print(f"[skip-budget] {exc}", file=sys.stderr)
        return 2

    if args.report_only:
        print(f"[skip-budget] {args.lane}: {observed} skip(s) "
              "(report only; no budget enforced).")
        return 0

    if args.write_baseline:
        write_baseline(args.baseline, args.lane, observed)
        print(f"[skip-budget] recorded {args.lane}: {observed} skip(s) "
              f"in {args.baseline}")
        return 0

    try:
        baseline = load_baseline(args.baseline)
    except ValueError as exc:
        print(f"[skip-budget] {exc}", file=sys.stderr)
        return 2
    entry = baseline.get(args.lane)

    if entry is not None and (
        type(entry.get("skips")) is not int or entry["skips"] < 0
    ):
        # A recorded row without an integer count is a malformed
        # baseline, not an unrecorded lane — demoting it to the
        # NOTICE path would stop enforcement behind a typo.
        print(
            f"[skip-budget] malformed baseline row for {args.lane}: "
            f"'skips' must be a non-negative integer (got "
            f"{entry.get('skips')!r}) — fix {args.baseline.name}",
            file=sys.stderr,
        )
        return 2

    if entry is None:
        print(
            f"[skip-budget] NOTICE {args.lane}: no recorded skip count "
            f"(observed {observed}). Record it with\n"
            f"  python3 .github/scripts/check_skip_budget.py "
            f"--lane {args.lane} --junit-xml <this run's junit xml> "
            f"--write-baseline\n"
            f"and commit {args.baseline.name}.",
        )
        return 0

    recorded = entry["skips"]
    if observed > recorded:
        print(
            f"[skip-budget] {args.lane}: skip count changed vs baseline "
            f"(observed {observed} > recorded {recorded}). Review the "
            f"run's skip reasons (pytest -rs); if the change is "
            f"intended, refresh with --write-baseline and commit "
            f"{args.baseline.name}.",
        )
        for path, count in zip(args.junit_xml[:10], counts):
            print(f"[skip-budget] report {_log_path(path)}: {count} skip(s)")
        if len(counts) > 10:
            print(f"[skip-budget] {len(counts) - 10} further reports included in total")
        reasons.report()
        return 1
    if observed < recorded and args.full:
        print(
            f"[skip-budget] WARN {args.lane}: skip count changed vs "
            f"baseline (observed {observed} < recorded {recorded}) — "
            f"the recorded count is stale headroom; refresh with "
            f"--write-baseline and commit {args.baseline.name}.",
        )
        return 0

    print(f"[skip-budget] {args.lane}: {observed} skip(s), within the "
          f"recorded count ({recorded}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
