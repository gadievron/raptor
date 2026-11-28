"""Dev-tools isolation closure: runtime code never reaches into
subsystem ``scripts/`` dirs.

Self-contained, stdlib-only. The runtime-universe censuses (canonical
JSON, run-dir reads, vocabulary lists, ...) exclude subsystem
``scripts/`` dirs on the strength of the dev-tools placement doctrine:
``scripts/`` holds dev-time verification harnesses, never runtime
code. Until this gate, that doctrine was an honor-system assumption —
a runtime module importing or shelling out to a ``scripts/`` helper
would quietly pull un-censused code into the runtime surface, and
every census that should have caught the helper's contents skipped
the file.

Two arms over the runtime file universe (``runtime_universe``,
dev-scripts excluded — the files the doctrine protects):

* **imports** — any ``import``/``from ... import`` whose dotted module
  path contains a ``scripts`` component. Zero-tolerance, no baseline:
  the tree has none today and a new one is exactly the doctrine
  violation this gate exists to stop.
* **path literals** — non-docstring string constants carrying a
  ``scripts/`` path under a runtime root (``core/.../scripts/...``),
  the shell-out form. Compared against the baseline next to this
  script: today's hits are operator-facing hint text naming a dev
  tool (migration hints, probe instructions), which is display, not
  dispatch. New or grown keys fail; shrunk keys warn stale.

Out of scope, documented: bare ``"scripts"`` string components (the
``base / "scripts"`` construction form) — the token is npm/composer
manifest vocabulary throughout ``packages/sca`` and build detection,
so censusing it would adjudicate domain data forever; and
``.github/scripts/`` (CI tooling, a different placement contract).
The AST census's usual indirection residual applies.

A file that stops parsing fails the gate (cf. ``check_transcript_seam``)
— a silently skipped file is a hole, not a pass.

Exit codes: 0 clean / stale-warning, 1 violation or baseline growth,
2 infrastructure failure (unparseable file, corrupt baseline, empty
universe).

Usage:
    python3 .github/scripts/check_scripts_isolation.py \
        [--root <repo>] [--baseline <path>] [--write-baseline]
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections import Counter
from pathlib import Path

from runtime_universe import RUNTIME_ROOTS, repo_root, runtime_file_universe

DEFAULT_BASELINE = (
    Path(__file__).resolve().parent / "scripts_isolation_baseline.json"
)

#: A path literal reaching into a subsystem scripts/ dir: a runtime
#: root, any (possibly empty) descent, then a scripts/ component.
_SCRIPTS_PATH_RE = re.compile(
    r"(?:^|[^\w/])(?:%s)/(?:[\w.-]+/)*scripts/" % "|".join(RUNTIME_ROOTS)
)


def _docstring_ids(tree: ast.Module) -> set[int]:
    out: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef,
                             ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                out.add(id(body[0].value))
    return out


def census(repo: Path) -> tuple[list[str], Counter[str]]:
    """``(import violations, literal counts per file)`` over the
    runtime universe. Raises ValueError on an empty universe or an
    unparseable member (fail closed — a skipped file is uncensused).
    """
    universe = runtime_file_universe(repo)
    if not universe:
        raise ValueError(f"runtime file universe at {repo} is empty")
    imports: list[str] = []
    literals: Counter[str] = Counter()
    for path in universe:
        rel = str(path.relative_to(repo))
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"cannot parse {rel}: {exc}") from exc
        doc_ids = _docstring_ids(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if "scripts" in alias.name.split("."):
                        imports.append(
                            f"{rel}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if "scripts" in module.split("."):
                    imports.append(
                        f"{rel}:{node.lineno}: from {module} import ...")
            elif (isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and id(node) not in doc_ids
                    and _SCRIPTS_PATH_RE.search(node.value)):
                literals[rel] += 1
    return imports, literals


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
    rows = doc.get("literals") if isinstance(doc, dict) else None
    if not isinstance(rows, dict) or any(
        not isinstance(k, str) or type(v) is not int or v < 1
        for k, v in rows.items()
    ):
        raise ValueError(
            f"baseline at {path} must be an object with a 'literals' map "
            f"of positive integer counts — fix or remove it"
        )
    return Counter(rows), doc


def write_baseline(path: Path, literals: Counter[str]) -> None:
    """Record the observed literal counts, round-tripping the
    document's non-``literals`` fields (the provenance ``note``)."""
    try:
        _, doc = load_baseline(path)
    except ValueError as exc:
        print(f"[scripts-isolation] refusing --write-baseline: {exc}; "
              "fix or remove the existing baseline first", file=sys.stderr)
        raise SystemExit(2) from exc
    doc = {k: v for k, v in doc.items() if k != "literals"}
    doc["literals"] = dict(sorted(literals.items()))
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=None,
                    help="repository root (defaults to this checkout)")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--write-baseline", action="store_true",
                    help="record the observed literal counts")
    args = ap.parse_args()
    repo = (args.root or repo_root()).resolve()

    try:
        imports, literals = census(repo)
    except ValueError as exc:
        print(f"[scripts-isolation] {exc}", file=sys.stderr)
        return 2

    if imports:
        print("[scripts-isolation] runtime code imports from a subsystem "
              "scripts/ dir — dev harnesses are not runtime modules "
              "(dev-tools placement doctrine); move the shared logic into "
              "the subsystem package proper:")
        for line in imports:
            print(f"  {line}")
        return 1

    if args.write_baseline:
        write_baseline(args.baseline, literals)
        print(f"[scripts-isolation] recorded {sum(literals.values())} "
              f"literal(s) in {args.baseline}")
        return 0

    try:
        recorded, _ = load_baseline(args.baseline)
    except ValueError as exc:
        print(f"[scripts-isolation] {exc}", file=sys.stderr)
        return 2

    grew = sorted(k for k in literals if literals[k] > recorded.get(k, 0))
    if grew:
        print("[scripts-isolation] new scripts/-path literal(s) in runtime "
              "code:")
        for k in grew:
            print(f"  {k}: observed {literals[k]} > recorded "
                  f"{recorded.get(k, 0)}")
        print("If the literal dispatches a dev tool, move the logic into "
              "runtime code; if it is operator-facing hint TEXT, record it "
              f"with --write-baseline and commit {args.baseline.name} with "
              "an adjudication note.")
        return 1
    stale = sorted(k for k in recorded if literals[k] < recorded[k])
    if stale:
        print(f"[scripts-isolation] WARN: {len(stale)} recorded row(s) "
              f"above the observed count ({', '.join(stale)}) — refresh "
              f"with --write-baseline and commit {args.baseline.name}.")
    print(f"[scripts-isolation] 0 scripts/-dir imports; "
          f"{sum(literals.values())} adjudicated display literal(s) within "
          f"the recorded counts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
