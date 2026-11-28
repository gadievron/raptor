"""Hardcoded function-name vocabulary guardrail (daily CI scan).

Self-contained, stdlib-only. Flags NEW large literal function-name
lists in Python source — the regression class where a project/library
API vocabulary gets baked into code instead of being learned
(DomainVocabulary / IRIS specs / study loop), shipped as a data pack,
or added to the curated central taxonomy.

What counts as a vocabulary list:

  literal    a list/tuple/set/dict-keys literal whose string elements
             are mostly identifier-like names and number more than
             MAX_SEED_NAMES (the seed-set policy: small curated seed
             sets of <= 9 names per category are fine; big lists are
             the violation)
  alternation a string constant carrying a regex/query alternation
             ("kfree|vfree|kvfree|...") with more than MAX_SEED_NAMES
             identifier-like segments (the embedded-Joern-query /
             hand-built-regex mirror class)

Paths where big name lists are LEGITIMATE are skipped entirely:
the central taxonomy (core/function_taxonomy — curation policy lives
there), data packs and datasets (any ``data`` directory), tests and
fixtures, and recorded corpora (seeds/, corpus dirs).

CI semantics (baseline pattern, cf. ``check_miswiring.py``): findings
are keyed WITHOUT line numbers (relative file + enclosing symbol) and
compared against ``vocab_baseline.json`` next to this script. A key
not in the baseline fails the run — route the vocabulary through the
learned seams or a data pack, or (deliberately, with a note) add the
key to the baseline. Baselined lists that GROW past their recorded
size warn — unless the growth exceeds the per-key magnitude budget
(more than GROWTH_FAIL_FACTOR x the recorded count, or more than
GROWTH_FAIL_ABSOLUTE names over it), which fails: a growth that size
needs a fresh review, not the note written for a far smaller list.
Lists that SHRINK below the recorded count warn too (a stale high
count is silent growth headroom); baseline entries that no longer
fire warn as stale.

Usage:
    python3 .github/scripts/check_vocab_lists.py            # CI mode
    python3 .github/scripts/check_vocab_lists.py --root <tree>
    python3 .github/scripts/check_vocab_lists.py --write-baseline
    python3 .github/scripts/check_vocab_lists.py --json out.json

Exit codes: 0 clean (stale/growth/shrink warnings only), 1 new
findings, 2 usage error.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ast_census import CensusVisitor  # noqa: E402
from runtime_universe import runtime_file_universe  # noqa: E402

# Seed-set policy: census/operator guidance allows curated seed sets
# of up to ~9 names per category. Lists strictly larger are flagged.
MAX_SEED_NAMES = 9

# Per-key growth MAGNITUDE budget. The accumulated-drift budget in
# main() counts how many KEYS grew, never how far — one list absorbing
# a sink-catalogue-sized block of unreviewed names stayed a single
# warn-only row, vouched for by a note written when the list was a
# fraction of the size. A baselined key whose observed count exceeds
# EITHER bound fails the run outright. Threshold trade-off, both
# directions: tighter (failing small growths) re-arms the refresh-churn
# treadmill the warn-only grown lane exists to avoid — routine one-off
# additions would demand an immediate baseline commit; looser lets a
# vocabulary double, or absorb a block bigger than the entire seed-set
# policy allows for a NEW list, under a stale review note. The factor
# bound catches proportional runaway on small lists (a 10-name list
# quietly becoming 25); the absolute bound caps large lists where the
# factor alone would allow a huge influx (a 200-name list gaining 150).
GROWTH_FAIL_FACTOR = 2
GROWTH_FAIL_ABSOLUTE = 25

# Universe: the shared runtime-source derivation (see
# runtime_universe.py for roots and standing exclusions — its
# root-anchored walk is what keeps runtime packages like core/build
# from being dropped by a bare artifact-dir name). Only this gate's
# LEGITIMATE HOMES for big name lists stay declared here.
LEGITIMATE_LIST_HOMES = (
    "data",       # data packs / packaged datasets
    "seeds",
    "corpus",
    "binary_oracle_corpora",
)

# Files/dirs where large curated name lists are the DESIGN, not a
# regression (relative-path prefixes).
ALLOWED_PREFIXES = (
    "core/function_taxonomy/",   # central catalog w/ curation policy
)

# Identifier-like: C/Python/JS function names, dotted paths
# (os.system), Rust paths (Command::new), leading underscores.
_NAME_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_$][A-Za-z0-9_$]*)*",
)

# Fraction of a literal's string elements that must look like names
# before the literal is treated as a name vocabulary.
_NAME_FRACTION = 0.8

_ALTERNATION_STRIP_RE = re.compile(r"\\[bBsSwWdD]|\(\?:|[()^$?*+\[\]{}\\]")


def _is_name(s: str) -> bool:
    return bool(_NAME_RE.fullmatch(s))


def _alternation_names(s: str) -> list[str]:
    """Identifier segments of a pipe-alternation string constant."""
    if s.count("|") < MAX_SEED_NAMES:
        return []
    names = []
    for seg in s.split("|"):
        seg = _ALTERNATION_STRIP_RE.sub("", seg).strip()
        if seg and _is_name(seg):
            names.append(seg)
        else:
            # A non-name segment (prose, character class remnants)
            # disqualifies the string — natural language and complex
            # regexes both contain pipes.
            return []
    return names


class _Finding:
    def __init__(self, file: str, symbol: str, kind: str,
                 count: int, sample: list[str], line: int) -> None:
        self.file = file
        self.symbol = symbol
        self.kind = kind          # "literal" | "alternation"
        self.count = count
        self.sample = sample
        self.line = line

    @property
    def key(self) -> str:
        return f"{self.file}::{self.symbol}"

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "kind": self.kind,
            "count": self.count,
            "line": self.line,
            "sample": self.sample[:6],
        }


def _literal_names(node: ast.AST) -> list[str]:
    """String elements of a list/tuple/set literal or dict keys."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        elts = node.elts
    elif isinstance(node, ast.Dict):
        elts = [k for k in node.keys if k is not None]
    else:
        return []
    strings = [
        e.value for e in elts
        if isinstance(e, ast.Constant) and isinstance(e.value, str)
    ]
    if len(strings) <= MAX_SEED_NAMES:
        return []
    names = [s for s in strings if _is_name(s)]
    if len(names) <= MAX_SEED_NAMES:
        return []
    if len(names) / len(strings) < _NAME_FRACTION:
        return []
    return names


class _Scanner(CensusVisitor):
    def __init__(self, rel: str) -> None:
        self.rel = rel
        self.scope: list[str] = []
        self.assign: list[str] = []
        self.findings: list[_Finding] = []
        super().__init__()

    def _walk_scoped(self, node, label) -> None:
        self.scope.append(label)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node) -> None:
        self._walk_scoped(node, node.name)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node) -> None:
        self._walk_scoped(node, node.name)

    def visit_Assign(self, node) -> None:
        target = ""
        for tgt in node.targets:
            if isinstance(tgt, ast.Name):
                target = tgt.id
                break
            if isinstance(tgt, ast.Attribute):
                target = tgt.attr
                break
        if target == "__all__":
            # Export lists are module metadata, not name vocabulary.
            return
        self.assign.append(target)
        self.generic_visit(node)
        self.assign.pop()

    def visit_AnnAssign(self, node) -> None:
        target = node.target.id if isinstance(node.target, ast.Name) else ""
        self.assign.append(target)
        self.generic_visit(node)
        self.assign.pop()

    # -- detection -----------------------------------------------------
    def _symbol(self) -> str:
        for a in reversed(self.assign):
            if a:
                return a
        if self.scope:
            return self.scope[-1]
        return "<module>"

    def _record(self, kind, names, line) -> None:
        self.findings.append(_Finding(
            self.rel, self._symbol(), kind, len(names),
            sorted(names)[:6], line,
        ))

    def visit_List(self, node) -> None:
        names = _literal_names(node)
        if names:
            self._record("literal", names, node.lineno)
            # Every descendant was already suppressed by policy. Stop
            # here rather than walking once to mark it and again to skip it.
            return
        self.generic_visit(node)

    visit_Tuple = visit_List
    visit_Set = visit_List
    visit_Dict = visit_List

    def visit_Constant(self, node) -> None:
        if isinstance(node.value, str):
            names = _alternation_names(node.value)
            if len(names) > MAX_SEED_NAMES:
                self._record("alternation", names, node.lineno)


def iter_python_files(root: Path):
    # Shared runtime-source derivation (roots, entry modules, libexec
    # shebang detection, test exclusions). Dev scripts/ dirs stay in
    # this gate's universe — a curated vocabulary in a verification
    # harness steers the same reviewers.
    yield from runtime_file_universe(
        root,
        include_dev_scripts=True,
        extra_excluded_parts=LEGITIMATE_LIST_HOMES,
    )


def scan_tree(root: Path) -> list[_Finding]:
    findings: list[_Finding] = []
    for p in iter_python_files(root):
        rel = p.relative_to(root).as_posix()
        if rel.startswith(ALLOWED_PREFIXES):
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8",
                                         errors="replace"))
        except SyntaxError as exc:
            # Fail closed (check_transcript_seam's posture): a runtime
            # file that stops parsing would otherwise exit this census
            # silently, taking its vocabularies with it. main() maps
            # this to the infrastructure exit (2).
            msg = f"cannot parse runtime file {rel}: {exc}"
            raise ValueError(msg) from exc
        scanner = _Scanner(rel)
        scanner.visit(tree)
        findings.extend(scanner.findings)
    return findings


DEFAULT_BASELINE = Path(__file__).resolve().parent / "vocab_baseline.json"


def load_baseline(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_baseline(path: Path, findings: list[_Finding]) -> None:
    """Write the current findings as the new baseline, ROUND-TRIPPING
    the existing rows' review provenance: for every key that survives
    the refresh, each field other than the regenerated ``kind`` and
    ``count`` — the ``note`` a reviewer attached, and any field a
    future schema adds — is carried over from the existing baseline.
    The baseline doctrine admits entries only WITH a review note, so
    a count refresh that rewrote rows bare erased every note in one
    keystroke behind a diff that read as churn. Keys that no longer
    fire drop; new keys start bare, awaiting their note.

    A present-but-unreadable baseline REFUSES the rewrite: treating
    it as empty would be the same one-keystroke erasure.
    """
    old_entries: dict[str, dict] = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(
                f"[vocab] refusing --write-baseline: cannot parse the "
                f"existing baseline at {path} ({exc}); fix or remove it "
                f"first — overwriting would erase every review note",
                file=sys.stderr,
            )
            raise SystemExit(2) from exc
        if isinstance(loaded, dict):
            old_entries = {
                k: v for k, v in loaded.items() if isinstance(v, dict)
            }
    entries: dict[str, dict] = {}
    for f in findings:
        carried = {
            k: v for k, v in old_entries.get(f.key, {}).items()
            if k not in ("kind", "count")
        }
        entries[f.key] = {**carried, "kind": f.kind, "count": f.count}
    path.write_text(
        json.dumps(entries, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path,
                    default=Path(__file__).resolve().parents[2])
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--write-baseline", action="store_true",
                    help="write the current findings as the new baseline")
    ap.add_argument("--json", type=Path, help="dump findings as JSON")
    args = ap.parse_args()

    if not args.root.is_dir():
        print(f"[vocab] bad --root: {args.root}", file=sys.stderr)
        return 2

    try:
        findings = scan_tree(args.root)
    except ValueError as exc:
        print(f"[vocab] {exc}", file=sys.stderr)
        return 2
    by_key = {f.key: f for f in findings}

    if args.json:
        args.json.write_text(
            json.dumps([f.to_dict() for f in findings], indent=2) + "\n",
            encoding="utf-8",
        )

    if args.write_baseline:
        write_baseline(args.baseline, findings)
        print(f"[vocab] wrote baseline with {len(by_key)} entries "
              f"to {args.baseline}")
        return 0

    baseline = load_baseline(args.baseline)

    new = [f for k, f in sorted(by_key.items()) if k not in baseline]
    grown = [
        (f, baseline[k].get("count", 0))
        for k, f in sorted(by_key.items())
        if k in baseline and f.count > baseline[k].get("count", 0)
    ]
    # Shrunk lane, symmetric to grown: a baseline count above the
    # measured count is silent headroom — the list can grow back to
    # the recorded count with no tripwire firing anywhere, so the
    # count-accurate-baseline rule warns on ANY shrink. Threshold
    # trade-off, both directions: warning only past a slack margin
    # would re-open exactly the headroom this lane exists to close
    # (a census found one row sitting at 3.2x for months, silently);
    # any-shrink stays noise-free because shrinks are rare (that
    # census: 1 row of 646) and each warn is retired by one
    # note-preserving --write-baseline refresh.
    shrunk = [
        (f, baseline[k].get("count", 0))
        for k, f in sorted(by_key.items())
        if k in baseline and f.count < baseline[k].get("count", 0)
    ]
    stale = sorted(set(baseline) - set(by_key))

    for f, old_count in grown:
        print(f"[vocab] WARN grown: {f.key} ({old_count} -> {f.count} "
              f"names) — route additions through DomainVocabulary/IRIS "
              f"or a data pack")
    for f, old_count in shrunk:
        print(f"[vocab] WARN shrunk: {f.key} ({old_count} -> {f.count} "
              f"names) — the recorded count is silent growth headroom; "
              f"run --write-baseline (review notes are preserved) and "
              f"commit the refresh")
    for k in stale:
        print(f"[vocab] WARN stale baseline entry (no longer fires): {k}")

    # Per-key magnitude budget (constants + trade-off rationale at
    # GROWTH_FAIL_FACTOR / GROWTH_FAIL_ABSOLUTE above): warn-only
    # growth is for increments a note can still plausibly cover, not
    # for a list that doubled or absorbed a block of names.
    runaway = [
        (f, old_count) for f, old_count in grown
        if f.count > old_count * GROWTH_FAIL_FACTOR
        or f.count - old_count > GROWTH_FAIL_ABSOLUTE
    ]
    if runaway:
        print(
            f"[vocab] {len(runaway)} baselined list(s) grew past the "
            f"per-key magnitude budget (>{GROWTH_FAIL_FACTOR}x or "
            f"+{GROWTH_FAIL_ABSOLUTE} names over the recorded count):",
        )
        for f, old_count in runaway:
            print(f"  {f.key}: {old_count} -> {f.count} names")
        print(
            "[vocab] A growth this size needs a fresh review, not the "
            "old note: route the additions through DomainVocabulary/"
            "IRIS or a data pack, or re-review the list and refresh "
            "with --write-baseline (review notes are preserved).",
        )
        return 1

    # Grown-count drift budget. INDIVIDUAL growth stays warn-only by
    # design (a baselined list may legitimately grow ahead of its
    # next reviewed refresh), but ACCUMULATED drift makes the
    # recorded counts meaningless — at ~10% drift a hostile or
    # careless addition to an already-baselined list was
    # indistinguishable from noise. Threshold trade-off, both
    # directions: lower re-arms a refresh-churn treadmill where every
    # routine growth demands an immediate baseline commit; higher
    # lets unreviewed additions pool under baselined keys whose notes
    # vouch for a review they never had. 5% of the baseline (floor 10
    # so small baselines are not gated on a couple of growths) forces
    # a reviewed refresh (--write-baseline round-trips notes) once
    # per accumulation cycle.
    max_grown = max(10, len(baseline) // 20)
    if len(grown) > max_grown:
        print(
            f"[vocab] {len(grown)} baselined list(s) exceed their "
            f"recorded counts — over the drift budget of {max_grown}. "
            f"Run --write-baseline (review notes are preserved), "
            f"review the count-only diff, and commit it.",
        )
        return 1

    if new:
        print(f"[vocab] {len(new)} NEW literal function-name list(s) "
              f"(> {MAX_SEED_NAMES} names) outside the allowed paths:")
        for f in new:
            print(f"  {f.key}  [{f.kind}] {f.count} names at line "
                  f"{f.line}; e.g. {', '.join(f.sample[:4])}")
        print(
            "[vocab] Name vocabularies must be learned (DomainVocabulary, "
            "IRIS specs, study loop), shipped as a data pack, or added to "
            "the central taxonomy. Seed sets of <= "
            f"{MAX_SEED_NAMES} names are fine. If this list is genuinely "
            "one of those, add its key to "
            ".github/scripts/vocab_baseline.json with a review note.",
        )
        return 1

    print(f"[vocab] clean: {len(by_key)} baselined vocabulary lists, "
          f"no new ones ({len(stale)} stale, {len(grown)} grown, "
          f"{len(shrunk)} shrunk).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
