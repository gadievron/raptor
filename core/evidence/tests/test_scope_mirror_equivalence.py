"""Pin the evidence scope-normalisation mirror to the gaps authority.

``core.evidence._normalise_scope`` / ``_path_in_scope`` are a
hand-maintained mirror of the scope handling inside
``core.audit.gaps.compute_gaps`` (the documented authority). A silent
divergence makes the evidence index and the gap list disagree about
which files a scoped run covers. This table drives BOTH
implementations over the same scope spellings and asserts they admit
the same files, so any one-sided change goes red here.

Root-alias handling is pinned too: both sides drop an entry spelling
the target root's basename only when the tree PROVES it is an alias
(the root has no real child of that name) — a real pkg/pkg/ nested
subdirectory keeps its scope entry on both sides.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.audit.gaps import compute_gaps
from core.evidence import _normalise_scope, _path_in_scope

_FILES = ("ipc/a.c", "ipcz/b.c", "src/sub/c.c", "top.c", "ipc.c")

_SOURCE = """\
int f(void) {
    return 0;
}
"""


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    for rel in _FILES:
        p = target / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_SOURCE, encoding="utf-8")
    return target


def _checklist(target: Path) -> dict:
    return {
        "target_path": str(target),
        "files": [
            {
                "path": rel,
                "language": "c",
                "items": [{
                    "name": "f", "kind": "function",
                    "line_start": 1, "line_end": 3,
                }],
            }
            for rel in _FILES
        ],
    }


def _gaps_side(tmp_path: Path, scope: object) -> set[str]:
    target = _target(tmp_path)
    gaps = compute_gaps(_checklist(target), [], scope=scope)
    return {g["file"] for g in gaps}


def _evidence_side(tmp_path: Path, scope: object) -> set[str]:
    target = tmp_path / "target"
    scope_list = _normalise_scope(scope, str(target))
    if scope_list is None:
        return set(_FILES)
    return {f for f in _FILES if _path_in_scope(f, scope_list)}


# scope spelling → the files it must admit (documented expectation so a
# LOCKSTEP drift of both sides also fails, not just one-sided drift).
_CASES: list[tuple[object, set[str]]] = [
    (None, set(_FILES)),
    ("", set(_FILES)),
    (".", set(_FILES)),
    ("./", set(_FILES)),
    # Separator-aware: "ipc" admits ipc/ and the file ipc.c, never ipcz/.
    ("ipc", {"ipc/a.c", "ipc.c"}),
    ("./ipc", {"ipc/a.c", "ipc.c"}),
    ("././ipc", {"ipc/a.c", "ipc.c"}),
    ("ipc/", {"ipc/a.c", "ipc.c"}),
    (["ipc", "src"], {"ipc/a.c", "ipc.c", "src/sub/c.c"}),
    ("src/sub", {"src/sub/c.c"}),
    # Single entry naming the target root's basename (no real child
    # spells it, so the alias is PROVEN) degrades to whole-tree on
    # both sides.
    ("target", set(_FILES)),
    # Proven root alias among other entries: dropped, the rest scope.
    (["target", "ipc"], {"ipc/a.c", "ipc.c"}),
]


@pytest.mark.parametrize(
    "scope,expected", _CASES,
    ids=[repr(c[0]) for c in _CASES],
)
def test_mirror_admits_the_same_files(
    tmp_path: Path, scope: object, expected: set[str],
) -> None:
    gaps_files = _gaps_side(tmp_path, scope)
    evidence_files = _evidence_side(tmp_path, scope)
    assert gaps_files == evidence_files == expected


def test_root_basename_naming_real_subdir_scopes_it_on_both_sides(
    tmp_path: Path,
) -> None:
    """A scope entry spelling the root's basename but naming a REAL
    subdirectory (pkg/pkg/ nesting) scopes that subdirectory on both
    sides — dropping it as a root alias would silently exclude the
    subdirectory's gaps and evidence whenever other entries remain."""
    files = ("target/d.c", "src/b.c")
    target = tmp_path / "target"
    for rel in files:
        p = target / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_SOURCE, encoding="utf-8")
    checklist = {
        "target_path": str(target),
        "files": [
            {
                "path": rel,
                "language": "c",
                "items": [{
                    "name": "f", "kind": "function",
                    "line_start": 1, "line_end": 3,
                }],
            }
            for rel in files
        ],
    }
    for scope, expected in (
        (["target", "src"], {"target/d.c", "src/b.c"}),
        ("target", {"target/d.c"}),
    ):
        gaps_files = {
            g["file"] for g in compute_gaps(checklist, [], scope=scope)
        }
        scope_list = _normalise_scope(scope, str(target))
        assert scope_list is not None, scope
        evidence_files = {
            f for f in files if _path_in_scope(f, scope_list)
        }
        assert gaps_files == evidence_files == expected, scope


def test_unverifiable_root_alias_keeps_the_entry_on_both_sides(
    tmp_path: Path,
) -> None:
    """When the target root cannot be inspected, the alias is not
    proven and both sides keep the entry (fail toward scoping less
    out, never more)."""
    from core.audit.gaps import _proven_root_alias as gaps_proven
    from core.evidence import _proven_root_alias as evidence_proven
    missing = tmp_path / "missing-root"
    assert gaps_proven(missing, "pkg") is False
    assert evidence_proven(missing, "pkg") is False


def test_absolute_scope_under_target_rebases_on_both_sides(
    tmp_path: Path,
) -> None:
    target = _target(tmp_path)
    abs_scope = str(target / "ipc")
    gaps_files = {
        g["file"] for g in compute_gaps(_checklist(target), [],
                                        scope=abs_scope)
    }
    scope_list = _normalise_scope(abs_scope, str(target))
    assert scope_list is not None
    evidence_files = {f for f in _FILES if _path_in_scope(f, scope_list)}
    assert gaps_files == evidence_files == {"ipc/a.c", "ipc.c"}


def test_absolute_scope_naming_target_root_means_whole_tree(
    tmp_path: Path,
) -> None:
    target = _target(tmp_path)
    abs_scope = str(target)
    gaps_files = {
        g["file"] for g in compute_gaps(_checklist(target), [],
                                        scope=abs_scope)
    }
    assert _normalise_scope(abs_scope, str(target)) is None
    assert gaps_files == set(_FILES)


def test_absolute_scope_outside_target_refused_on_both_sides(
    tmp_path: Path,
) -> None:
    target = _target(tmp_path)
    outside = str(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="outside the target"):
        compute_gaps(_checklist(target), [], scope=outside)
    with pytest.raises(ValueError, match="outside the target"):
        _normalise_scope(outside, str(target))
