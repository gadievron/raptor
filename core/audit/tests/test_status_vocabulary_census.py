"""The audit status vocabulary is single-homed in ``core.schema_constants``.

Contract under test: ``AuditStatus`` plus the derived frozensets
(``AUDIT_STATUSES`` / ``READY_STATUSES`` /
``POSITIVE_STATUSES`` / ``BENIGN_STATUSES`` /
``ASSESSMENT_STATUSES``) are the only place runtime code may
re-declare the per-function audit status vocabulary. Before
consolidation the vocabulary was spelled inline in 20+ files with
drifting membership — some copies missed ``dormant``, others missed
``dark``, and the positive pair ``{"finding", "suspicious"}`` existed
under five different constant names.

Two tripwires:

* an AST census over named constant assignments whose value is a
  ``set`` / ``frozenset`` / ``tuple`` / ``list`` literal of vocabulary
  strings — the named-constant re-declaration idiom;
* a regex census over the inline positive-pair membership test
  (``in ("finding", "suspicious")`` and its spelling variants) — the
  idiom the consolidation swept out of 20+ call sites.

Single-member sets (``{"clean"}``, ``{"finding"}``) and literals that
mix in non-vocabulary strings stay legal: a named constant only counts
as a vocabulary re-declaration when it is entirely vocabulary strings
AND carries at least two of the drift-prone members
(``suspicious`` / ``finding`` / ``dormant`` / ``dark``) — that is what
distinguishes the audit vocabulary from generic status words. Like
every literal-shape census this is a dev-time tripwire, not a security
boundary.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

#: Runtime trees swept. Tests are excluded (fixtures legitimately pin
#: status strings to assert behavior); docs are not code.
_SWEPT_TREES = ("core", "packages", "libexec", "plugins", "engine")

#: The one module allowed to spell the vocabulary.
_VOCAB_AUTHORITY = "core/schema_constants/__init__.py"

#: Deliberate re-declarations (none today). Entries are
#: ``"<relpath>:<constant-name>"``.
_ALLOWLIST: frozenset[str] = frozenset()

#: The canonical vocabulary (mirrors AuditStatus — asserted below).
_VOCAB = frozenset({
    "clean", "suspicious", "finding", "dormant", "dark", "error",
})

#: Drift-prone members: a literal carrying >= 2 of these is the audit
#: vocabulary, not a coincidental set of generic words. Two (not one,
#: which would flag unrelated single-status constants like
#: ``{"finding"}``; not three, which would miss the positive pair that
#: drifted under five names) is the lowest bound that still catches
#: every pre-consolidation duplicate.
_MARKERS = frozenset({"suspicious", "finding", "dormant", "dark"})

#: Inline positive-pair membership test, both member orders, single or
#: double quotes, tuple or set display.
_INLINE_PAIR_RE = re.compile(
    r"""in\s+[({]\s*
        ['"](?:finding|suspicious)['"]\s*,\s*
        ['"](?:finding|suspicious)['"]\s*,?\s*[)}]""",
    re.VERBOSE,
)


def _literal_strings(node: ast.expr) -> list[str] | None:
    """String members of a set/tuple/list literal (possibly wrapped in
    a ``set(...)`` / ``frozenset(...)`` call), or None if the node is
    not such a literal or has any non-string member."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("set", "frozenset")
        and len(node.args) == 1
        and not node.keywords
    ):
        node = node.args[0]
    if not isinstance(node, (ast.Set, ast.Tuple, ast.List)):
        return None
    out: list[str] = []
    for elt in node.elts:
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
            return None
        out.append(elt.value)
    return out


def _assignment_violations(tree: ast.AST, rel: str) -> list[str]:
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            value = node.value
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            value = node.value
            names = [node.target.id] if isinstance(node.target, ast.Name) else []
        else:
            continue
        members = _literal_strings(value)
        if not members:
            continue
        member_set = set(members)
        if not member_set <= _VOCAB:
            continue
        if len(member_set & _MARKERS) < 2:
            continue
        name = names[0] if names else "<unnamed>"
        if f"{rel}:{name}" in _ALLOWLIST:
            continue
        violations.append(f"{rel}:{node.lineno}: {name} = {sorted(member_set)}")
    return violations


def _is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    return (
        "tests" in parts
        or ".github" in parts
        or parts[-1].startswith("test_")
        or parts[-1].startswith("conftest")
    )


def _swept_files() -> list[Path]:
    files: list[Path] = []
    for tree in _SWEPT_TREES:
        root = REPO_ROOT / tree
        if not root.is_dir():
            continue
        if tree == "libexec":
            # libexec shims are extensionless Python/bash launchers;
            # non-Python ones fail to parse and are skipped below.
            files.extend(p for p in root.iterdir() if p.is_file())
        else:
            files.extend(root.rglob("*.py"))
    return files


# This full-tree AST census runs in the nightly tier; focused controls stay fast.
@pytest.mark.slow
def test_no_runtime_module_redeclares_the_vocabulary() -> None:
    violations: list[str] = []
    for path in _swept_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel == _VOCAB_AUTHORITY or _is_test_path(rel):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue  # bash libexec shim
        violations.extend(_assignment_violations(tree, rel))
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _INLINE_PAIR_RE.search(line):
                violations.append(f"{rel}:{lineno}: {line.strip()}")
    assert not violations, (
        "audit status vocabulary must come from core.schema_constants "
        "(AuditStatus / AUDIT_*_STATUSES), not inline literals:\n"
        + "\n".join(violations)
    )


def test_census_detectors_are_not_vacuous() -> None:
    """The detectors must still recognise the idioms they guard."""
    flagged = _assignment_violations(
        ast.parse('_POSITIVE = frozenset({"finding", "suspicious"})'), "x.py"
    )
    assert flagged
    flagged = _assignment_violations(
        ast.parse('STATUSES: tuple = ("clean", "suspicious", "finding", "dormant")'),
        "x.py",
    )
    assert flagged
    # Single-member and mixed-vocabulary literals stay legal.
    assert not _assignment_violations(
        ast.parse('_NEG = frozenset({"clean"})'), "x.py"
    )
    assert not _assignment_violations(
        ast.parse('_V = frozenset({"finding", "suspicious", "malicious"})'),
        "x.py",
    )
    # Derivations from the canonical enum never trip the census.
    assert not _assignment_violations(
        ast.parse(
            "_B = frozenset({AuditStatus.CLEAN.value, "
            "AuditStatus.SUSPICIOUS.value})"
        ),
        "x.py",
    )
    assert _INLINE_PAIR_RE.search('if status in ("finding", "suspicious"):')
    assert _INLINE_PAIR_RE.search("x in {'suspicious', 'finding'}")
    assert not _INLINE_PAIR_RE.search('status in ("clean", "dormant")')


def test_vocab_mirror_matches_authority() -> None:
    """This census's private vocabulary mirror must track the enum."""
    from core.schema_constants import AUDIT_STATUSES

    assert _VOCAB == AUDIT_STATUSES


def test_derived_sets_are_consistent() -> None:
    from core.schema_constants import (
        ASSESSMENT_STATUSES,
        BENIGN_STATUSES,
        POSITIVE_STATUSES,
        READY_STATUSES,
        AUDIT_STATUSES,
        AuditStatus,
    )

    assert POSITIVE_STATUSES < READY_STATUSES | {"dormant"}
    assert POSITIVE_STATUSES == {"suspicious", "finding"}
    assert READY_STATUSES == {"clean", "suspicious", "finding"}
    assert BENIGN_STATUSES == {"clean", "dormant"}
    assert ASSESSMENT_STATUSES == AUDIT_STATUSES - {"error"}
    # str-mixin round-trip: members compare equal to their strings.
    assert AuditStatus.FINDING == "finding"
    assert AuditStatus("dark") is AuditStatus.DARK
