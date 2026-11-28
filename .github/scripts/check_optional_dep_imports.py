#!/usr/bin/env python3
"""Optional-dependency import lint for test files (daily CI scan).

Bare CI runs the default ``uv sync``; dependencies in non-default groups
(the anthropic SDK, botocore, and other capability-specific packages) are
ABSENT there. A test
file that imports one of them unguarded therefore passes on developer
hosts and fails collection or execution on CI — the environment-parity
defect class behind the 2026-08 91-failure sweep.

Self-contained, stdlib-only. The optional-module list is DERIVED from
``pyproject.toml``: distributions in non-default dependency groups minus
the project and recursively included ``dev`` dependencies, then minus
distributions guaranteed transitively (see ``TRANSITIVE_PRESENT``), mapped
to import names via ``DIST_TO_MODULES``.

A test file importing an optional module — statically, or dynamically
via ``importlib.import_module("mod")`` / ``__import__("mod")`` with a
literal name — is a finding UNLESS the file shows guard evidence for
that module:

  * the import sits inside ``try/except ImportError`` (availability
    probe / needs_x-mark pattern);
  * ``pytest.importorskip("mod")`` anywhere in the file;
  * a ``sys.modules`` stub for the module (hermetic stub-module
    pattern, cf. core/llm/tests/test_cc_adapter.py);
  * a ``skipif`` whose CONDITION names the module — and only for
    imports inside function bodies. A module-level import fails at
    collection before any skipif mark is evaluated, so skipif can
    never guard it; and a module name appearing only in a
    ``reason=`` string guards nothing anywhere.

Evidence is per (file, module): once a file demonstrates it handles
the module's absence, its other imports of the same module are
accepted (they are reachable only past the guard).

CI semantics (baseline pattern, cf. ``check_miswiring.py``): findings
are keyed ``<path>::<module>`` and compared against
``optional_dep_imports_baseline.json`` next to this script. A finding
not in the baseline fails the run — guard the import, or
(deliberately, with a note) baseline it. The baseline target is EMPTY.

Usage:
    python3 .github/scripts/check_optional_dep_imports.py            # CI mode
    python3 .github/scripts/check_optional_dep_imports.py --root <tree>
    python3 .github/scripts/check_optional_dep_imports.py --write-baseline
    python3 .github/scripts/check_optional_dep_imports.py --list-modules

Exit codes: 0 clean (stale-only is clean), 1 new findings, 2 usage error.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import tomllib
import unicodedata
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
BASELINE_PATH = SCRIPT_DIR / "optional_dep_imports_baseline.json"

# engine/ is a code root like the others: its rule-engine suites
# (spatch/semgrep subprocess tests) run on the same CI deps image,
# which installs requirements-dev only — an unguarded optional
# import in an engine test fails the tier with this lint green.
# .github/ holds the repo-invariant and gate-script test suites,
# which run in the same bare environment.
PY_ROOTS = ["core", "packages", "plugins", "engine", ".github"]
SKIP_DIR_NAMES = {
    ".git", "__pycache__", "node_modules", "out", ".out", ".tox",
    ".venv", "venv", "build", "dist", "fixtures", "data",
}

# Distribution name -> import name(s). Anything not listed maps by the
# usual dash-to-underscore rule.
DIST_TO_MODULES = {
    "google-genai": ("google.genai",),
    "z3-solver": ("z3",),
    "beautifulsoup4": ("bs4",),
    "sage-agent-sdk": ("sage_sdk", "sage_agent_sdk"),
}

# Optional-group packages guaranteed present in the default environment
# anyway, so an unguarded test import cannot fail there:
#   openai — hard requirement of the pinned ``instructor``;
#   httpx  — hard requirement of the openai SDK.
TRANSITIVE_PRESENT = {"openai", "httpx"}

_DIST_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def _group_distributions(groups: dict, name: str, seen=None) -> set[str]:
    seen = set() if seen is None else seen
    if name in seen:
        return set()
    seen.add(name)
    distributions = set()
    for entry in groups.get(name, []):
        if isinstance(entry, dict) and "include-group" in entry:
            distributions |= _group_distributions(
                groups, entry["include-group"], seen,
            )
        elif isinstance(entry, str) and (match := _DIST_RE.match(entry)):
            distributions.add(match.group(1).lower())
    return distributions


def optional_modules(root: Path) -> set[str]:
    """Import names absent from the default uv development environment."""
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    groups = data.get("dependency-groups", {})
    active = {
        match.group(1).lower()
        for item in data.get("project", {}).get("dependencies", [])
        if (match := _DIST_RE.match(item))
    }
    active |= _group_distributions(groups, "dev")
    all_declared = set().union(*(
        _group_distributions(groups, name) for name in groups
    ))
    for extras in data.get("project", {}).get("optional-dependencies", {}).values():
        for item in extras:
            if isinstance(item, str) and (match := _DIST_RE.match(item)):
                all_declared.add(match.group(1).lower())
    optional = all_declared - active
    mods: set[str] = set()
    for dist in sorted(optional):
        if dist in TRANSITIVE_PRESENT:
            continue
        for mod in DIST_TO_MODULES.get(dist, (dist.replace("-", "_"),)):
            if mod in TRANSITIVE_PRESENT:
                continue
            mods.add(mod)
    return mods


def is_test_file(path: Path) -> bool:
    if path.suffix != ".py":
        return False
    if "tests" in path.parts:
        return True
    return path.name.startswith("test_") or path.name == "conftest.py"


def iter_test_files(root: Path):
    for sub in PY_ROOTS:
        base = root / sub
        if not base.is_dir():
            continue
        files = []
        for directory, dirs, names in base.walk():
            # Exclusions describe repository paths, never checkout ancestors.
            # Prune them before descent instead of walking fixture/build trees.
            dirs[:] = [name for name in dirs if name not in SKIP_DIR_NAMES]
            for name in names:
                if not name.endswith(".py"):
                    continue
                path = directory / name
                if is_test_file(path.relative_to(root)):
                    files.append(path)
        yield from sorted(files)


def _module_matches(imported: str, optional: str) -> bool:
    """``imported`` is ``optional`` itself or a submodule of it."""
    return imported == optional or imported.startswith(optional + ".")


def _handler_catches_import_error(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True  # bare except
    names = []
    t = handler.type
    for node in ast.walk(t):
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
    return any(
        n in ("ImportError", "ModuleNotFoundError", "Exception",
              "BaseException")
        for n in names
    )


class _ImportScan(ast.NodeVisitor):
    """Imports of optional modules, split guarded / unguarded."""

    def __init__(self, mods: set[str]) -> None:
        self.mods = mods
        self._visitor_methods = {}
        self._try_guard_depth = 0
        self._func_depth = 0
        self.guarded: set[str] = set()
        # module -> (first lineno, any unguarded import at module scope)
        self.unguarded: dict[str, tuple[int, bool]] = {}

    def visit(self, node: ast.AST) -> None:
        kind = type(node)
        method = self._visitor_methods.get(kind)
        if method is None:
            method = getattr(type(self), "visit_" + kind.__name__, type(self).generic_visit)
            self._visitor_methods[kind] = method
        method(self, node)

    def visit_Name(self, node: ast.Name) -> None:
        # Imports are statements; identifiers and constants contain none.
        pass

    def visit_Constant(self, node: ast.Constant) -> None:
        pass

    def _record(self, imported: str, lineno: int) -> None:
        for opt in self.mods:
            if _module_matches(imported, opt):
                if self._try_guard_depth:
                    self.guarded.add(opt)
                    continue
                module_scope = self._func_depth == 0
                prev = self.unguarded.get(opt)
                if prev is None:
                    self.unguarded[opt] = (lineno, module_scope)
                elif module_scope and not prev[1]:
                    # Keep the first lineno, but remember that at
                    # least one unguarded import runs at module scope
                    # (collection time) — skipif can never guard that.
                    self.unguarded[opt] = (prev[0], True)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Imports inside a function body run at call time, where a
        # skipif mark can genuinely prevent execution; imports at
        # module or class scope run at collection.
        self._func_depth += 1
        self.generic_visit(node)
        self._func_depth -= 1

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Try(self, node: ast.Try) -> None:
        catches = any(
            _handler_catches_import_error(h) for h in node.handlers
        )
        if catches:
            self._try_guard_depth += 1
        for child in node.body:
            self.visit(child)
        if catches:
            self._try_guard_depth -= 1
        for handler in node.handlers:
            self.visit(handler)
        for part in (node.orelse, node.finalbody):
            for child in part:
                self.visit(child)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._record(alias.name, node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level == 0 and node.module:
            self._record(node.module, node.lineno)

    def visit_Call(self, node: ast.Call) -> None:
        # Dynamic imports execute like static ones:
        # importlib.import_module("mod") / import_module("mod") /
        # __import__("mod"). Only literal names are decidable here;
        # computed names stay out of scope.
        func = node.func
        name = (func.attr if isinstance(func, ast.Attribute)
                else func.id if isinstance(func, ast.Name) else "")
        if (name in ("import_module", "__import__")
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)):
            self._record(node.args[0].value, node.lineno)
        self.generic_visit(node)


def _text_evidence(text: str, module: str) -> bool:
    """Non-AST guard evidence for *module* in the file's source."""
    tok = re.escape(module)
    patterns = (
        # pytest.importorskip("module") / importorskip("module.sub")
        rf"importorskip\(\s*['\"]{tok}[.'\"]",
        # sys.modules stubs: monkeypatch.setitem(sys.modules, "module",
        # ...) and sys.modules["module"] = ...
        rf"sys\.modules\s*,\s*['\"]{tok}[.'\"]",
        rf"sys\.modules\[\s*['\"]{tok}[.'\"]",
    )
    return any(re.search(p, text) for p in patterns)


def _skipif_condition_sources(tree: ast.AST) -> list[str]:
    """Source text of every ``skipif(...)`` CONDITION in the module:
    positional arguments plus keywords other than ``reason``. The
    reason string is deliberately excluded — a module name mentioned
    only in prose guards nothing (the import still executes), yet a
    whole-file text window used to accept it as evidence."""
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = (func.attr if isinstance(func, ast.Attribute)
                else func.id if isinstance(func, ast.Name) else "")
        if name != "skipif":
            continue
        out.extend(ast.unparse(arg) for arg in node.args)
        out.extend(
            ast.unparse(kw.value) for kw in node.keywords
            if kw.arg != "reason"
        )
    return out


def _skipif_condition_evidence(conditions: list[str], module: str) -> bool:
    """True when a skipif condition names *module* (availability probe
    such as ``find_spec("module") is None``). Callers must apply this
    only to function-scope imports: a module-level import fails at
    collection before any skipif mark runs, so skipif can never
    guard it."""
    tok = re.escape(module)
    return any(
        re.search(rf"(?<!\w){tok}(?!\w)", cond) for cond in conditions
    )


def scan(root: Path) -> tuple[dict[str, int], set[str]]:
    """Return ({finding_key: lineno}, optional_module_set)."""
    mods = optional_modules(root)
    findings: dict[str, int] = {}
    if not mods:
        return findings, mods
    roots = {module.split(".", 1)[0] for module in mods}
    root_pattern = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(roots))) + r")\b")
    for path in iter_test_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            # Every static optional import must spell its top-level root.
            # Use roots so dotted/continued imports stay visible, and NFKC
            # so the filter agrees with Python's identifier normalisation.
            if not root_pattern.search(unicodedata.normalize("NFKC", text)):
                continue
            tree = ast.parse(text)
        except OSError:
            continue
        except SyntaxError as exc:
            # Fail closed (check_transcript_seam's posture): a test
            # file that stops parsing would otherwise exit this census
            # silently, taking its optional imports with it. main()
            # maps this to the infrastructure exit (2).
            rel = path.relative_to(root).as_posix()
            msg = f"cannot parse test file {rel}: {exc}"
            raise ValueError(msg) from exc
        visitor = _ImportScan(mods)
        visitor.visit(tree)
        skipif_conditions: list[str] | None = None
        for module, (lineno, module_scope) in sorted(visitor.unguarded.items()):
            if module in visitor.guarded:
                continue  # file demonstrated absence handling
            if _text_evidence(text, module):
                continue
            if not module_scope:
                if skipif_conditions is None:
                    skipif_conditions = _skipif_condition_sources(tree)
                if _skipif_condition_evidence(skipif_conditions, module):
                    continue
            rel = path.relative_to(root).as_posix()
            findings[f"{rel}::{module}"] = lineno
    return findings, mods


def load_baseline() -> set[str]:
    if not BASELINE_PATH.is_file():
        return set()
    data = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    return set(data.get("findings", []))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=SCRIPT_DIR.parents[1])
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--list-modules", action="store_true",
                    help="print the derived optional-module list")
    args = ap.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        print(f"error: root {root} is not a directory", file=sys.stderr)
        return 2

    try:
        findings, mods = scan(root)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.list_modules:
        for m in sorted(mods):
            print(m)
        return 0

    if args.write_baseline:
        BASELINE_PATH.write_text(json.dumps({
            "_comment": (
                "Deliberate unguarded optional-dependency imports in "
                "test files. Target: keep this EMPTY — guard with "
                "importorskip / try-except ImportError / a sys.modules "
                "stub instead of baselining."
            ),
            "findings": sorted(findings),
        }, indent=2) + "\n", encoding="utf-8")
        print(f"baseline written: {len(findings)} finding(s)")
        return 0

    baseline = load_baseline()
    new = {k: v for k, v in findings.items() if k not in baseline}
    stale = baseline - set(findings)

    print(
        f"optional-dep import lint: {len(mods)} optional module(s) "
        f"derived from requirements pins; {len(findings)} finding(s), "
        f"{len(new)} new, {len(stale)} stale-baselined",
    )
    for key in sorted(stale):
        print(f"  stale baseline entry (no longer fires): {key}")
    if new:
        print(
            "\nNEW unguarded optional-dependency imports in test "
            "files (these FAIL on bare CI where the dependency is "
            "not installed):",
            file=sys.stderr,
        )
        for key, lineno in sorted(new.items()):
            path, module = key.rsplit("::", 1)
            print(
                f"  {path}:{lineno}: imports optional module "
                f"'{module}' without importorskip / try-except "
                f"ImportError / sys.modules stub / skipif condition "
                f"(skipif guards function-scope imports only)",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
