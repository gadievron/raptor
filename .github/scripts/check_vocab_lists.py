"""On-demand review hints for large literal identifier vocabularies.

This stdlib-only scanner finds identifier-like collections and regex
alternations larger than nine names outside data packs, tests and the
central taxonomy. It cannot distinguish an API vocabulary from a closed
schema or language table. Findings are advisory, not a correctness verdict
or a PR gate; no count baseline or exception refresh is required.

Usage:
    python3 .github/scripts/check_vocab_lists.py --root <tree>
    python3 .github/scripts/check_vocab_lists.py --json out.json

Exit codes: 0 completed (including candidates), 2 invalid input or I/O error.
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

# Review threshold only: lists larger than nine names are candidates,
# not proof of a policy violation or an incorrect program.
MAX_SEED_NAMES = 9

# Universe: the shared runtime-source derivation (see
# runtime_universe.py for roots and standing exclusions — its
# root-anchored walk is what keeps runtime packages like core/build
# from being dropped by a bare artifact-dir name). Only this scanner's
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
        except SyntaxError:
            continue
        scanner = _Scanner(rel)
        scanner.visit(tree)
        findings.extend(scanner.findings)
    return findings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path,
                    default=Path(__file__).resolve().parents[2])
    ap.add_argument("--json", type=Path, help="dump review candidates as JSON")
    args = ap.parse_args(argv)

    if not args.root.is_dir():
        print(f"[vocab] bad --root: {args.root}", file=sys.stderr)
        return 2
    try:
        findings = scan_tree(args.root)
        if args.json:
            args.json.write_text(
                json.dumps([f.to_dict() for f in findings], indent=2) + "\n",
                encoding="utf-8",
            )
    except (OSError, ValueError) as exc:
        print(f"[vocab] cannot complete advisory scan: {exc}", file=sys.stderr)
        return 2

    print(f"[vocab] advisory: {len(findings)} large identifier-list candidate(s); "
          "schemas and language tables can match the same heuristic")
    for finding in findings:
        print(f"  {finding.key} [{finding.kind}] {finding.count} names "
              f"at line {finding.line}; e.g. {', '.join(finding.sample[:4])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
