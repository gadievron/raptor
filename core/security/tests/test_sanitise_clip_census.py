"""Drift census: no silent clipping of escaped untrusted text.

The ``escape_nonprintable(x)[:N]`` idiom escapes hostile bytes but
then truncates SILENTLY — the reader cannot tell a short value from a
clipped one, and a crafted over-long value can push its tail (the part
that would reveal it) past the cap with no trace. The consolidated
spelling is :func:`core.security.log_sanitisation.sanitise_for_terminal`
(escape, then clip with an explicit elision marker; ``marker=`` pins
compact artifact styles).

Shape covered: an ``ast.Subscript`` whose value is a direct call to
``escape_nonprintable`` (any import spelling). Deliberate non-members:

* argument-side slices ``escape_nonprintable(x[:N])`` — the slice
  bounds the INPUT before escaping (escaping never contracts, so the
  output stays bounded); several sites pair this with an explicit
  marker or a downstream bound of their own;
* subscripts over OTHER calls (e.g. a tag-forgery neutraliser wrapping
  the escape) — different pipeline, reviewed individually;
* item-count slices (``values[:8]``) feeding the escape — bounding a
  list, not clipping escaped text.
"""

import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]

_RUNTIME_TREES = ("core", "packages", "libexec", "plugins", "engine")


def _iter_runtime_modules():
    for tree in _RUNTIME_TREES:
        root = REPO / tree
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.py")):
            rel = path.relative_to(REPO).as_posix()
            if "/tests/" in f"/{rel}" or path.name.startswith("test_"):
                continue
            yield path, rel


def _is_escape_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    name = (func.id if isinstance(func, ast.Name)
            else func.attr if isinstance(func, ast.Attribute) else "")
    return name == "escape_nonprintable"


# This full-tree AST census runs in the nightly tier; focused controls stay fast.
@pytest.mark.slow
def test_no_silent_clip_of_escaped_text_in_runtime_trees() -> None:
    offenders: list[str] = []
    scanned = 0
    for path, rel in _iter_runtime_modules():
        scanned += 1
        try:
            mod = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(mod):
            if isinstance(node, ast.Subscript) and _is_escape_call(node.value):
                offenders.append(f"{rel}:{node.lineno}")
    assert not offenders, (
        "silent clip of escaped untrusted text — use "
        "core.security.log_sanitisation.sanitise_for_terminal(x, "
        f"max_len=N) so elision stays explicit: {offenders}"
    )
    # Non-vacuity: the walk must actually cover the runtime trees.
    assert scanned > 200, f"census walked only {scanned} modules"


def test_detector_still_matches_the_pattern() -> None:
    # The census is only as good as its matcher: prove it still fires
    # on both import spellings of the offending shape.
    for src in (
        "from core.security.log_sanitisation import escape_nonprintable\n"
        "d = escape_nonprintable(str(e))[:200]\n",
        "from core.security import log_sanitisation\n"
        "d = log_sanitisation.escape_nonprintable(x)[:50]\n",
    ):
        mod = ast.parse(src)
        hits = [
            node for node in ast.walk(mod)
            if isinstance(node, ast.Subscript) and _is_escape_call(node.value)
        ]
        assert hits, f"census matcher no longer detects the shape:\n{src}"
    # ...and does NOT fire on the sanctioned spellings.
    for src in (
        "d = sanitise_for_terminal(str(e), max_len=200)\n",
        "d = escape_nonprintable(x[:200])\n",
    ):
        mod = ast.parse(src)
        hits = [
            node for node in ast.walk(mod)
            if isinstance(node, ast.Subscript) and _is_escape_call(node.value)
        ]
        assert not hits, f"census matcher over-matches:\n{src}"
