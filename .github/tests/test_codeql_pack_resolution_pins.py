"""CodeQL pack resolution must never be steered by the target repo.

Why this test exists
--------------------
The codeql trust gate (core/security/codeql_trust.py) is
defense-in-depth: verified against CLI 2.26.3, ``database create``
under RAPTOR's invocation does not consume repo-tree pack config at
all, and the analyze-side pack sources are RAPTOR-controlled (the
``~/.codeql`` vendored cache, run-out_dir-staged packs, operator dev
CLI values). That safety is structural — it holds because no
target-repo-derived path ever reaches ``--search-path``,
``--additional-packs``, or ``--codescanning-config``.

This pin freezes the dispatch surface: every QUOTED occurrence of
those flag spellings (string literals — the lines that can actually
put the flag on a command) in the shared runtime Python universe (including dev scripts)
is enumerated below with its value provenance. Python comments
and docstrings are excluded when syntax is understood; unknown syntax
retains the original quoted-line scan. New or changed quoted code fails, forcing the author to confirm the value cannot
be target-repo-derived before extending the registry — the moment one
is, the trust gate's accepted walk boundaries (symlinked dirs, dotted
dirs) stop being moot and need a matching lane first.
"""

from __future__ import annotations

import ast
import io
import sys
from pathlib import Path
import tokenize

import pytest

_REPO = Path(__file__).resolve().parents[2]
_original_sys_path = sys.path
try:
    sys.path = [str(_REPO / ".github/scripts"), *_original_sys_path]
    import runtime_universe as _runtime_universe

    _expected_runtime = (_REPO / ".github/scripts/runtime_universe.py").resolve()
    if (_runtime_universe.__file__ is None
            or Path(_runtime_universe.__file__).resolve() != _expected_runtime):
        raise ImportError("runtime_universe resolved outside the repository")
    if (_runtime_universe.__spec__ is None or _runtime_universe.__spec__.origin is None
            or Path(_runtime_universe.__spec__.origin).resolve() != _expected_runtime):
        raise ImportError("runtime_universe has a foreign import origin")
finally:
    sys.path = _original_sys_path

_FLAGS = ("--additional-packs", "--search-path", "--codescanning-config")
# A quoted occurrence: the flag spelling immediately preceded by a
# quote character (plain or f-string literal) — the dispatch surface.
_QUOTED = tuple(q + f for f in _FLAGS for q in ('"', "'"))

# (path relative to repo, stripped code line with comments/docstrings elided) — the allowed
# set, each with verified value provenance:
#   - query_runner search_dir: agent-staged model packs under the
#     run's out_dir (agent.py additional_model_packs staging)
#   - query_runner / iris vendored roots: ~/.codeql package cache
#     or the selected CLI's sibling CodeQL workspace. Target metadata may
#     gate use of these roots but never supplies any path value
#     (_local_dependency_roots / vendored_stdlib_roots)
#   - codeql_augmented_run extension_pack: write_extension_pack output
#     staged under the run's out_dir, _require_data_only_pack-validated
#   - barrier_synth / cvefix_bridge: operator dev-lane CLI arguments
#     (argparse definitions and their pass-through), never target-tree
_PINNED = {
    ("packages/codeql/query_runner.py",
     '"--additional-packs", str(search_dir),'),
    ("packages/codeql/query_runner.py",
     '*(f"--additional-packs={root}" for root in'),
    ("packages/codeql/query_runner.py",
     'extra_analyze_args = tuple(f"--additional-packs={root}" for root in roots)'),
    # _analysis_scope only inspects the already constructed argv to derive
    # sandbox read grants; it neither adds flags nor changes their values.
    # The values come from the model-pack/vendored-root producers pinned
    # above, not from target repository configuration.
    ("packages/codeql/query_runner.py",
     'if str(arg) == "--additional-packs" and index + 1 < len(command):'),
    ("packages/codeql/query_runner.py",
     'elif str(arg).startswith("--additional-packs="):'),
    ("core/iris/codeql_runner.py",
     'f"--additional-packs={root}" for root in vendored'),
    ("core/dataflow/codeql_augmented_run.py",
     '"--additional-packs", str(extension_pack),'),
    ("core/dataflow/barrier_synth.py",
     'extra = ["--additional-packs", search_path] if search_path else []'),
    ("core/dataflow/barrier_synth.py",
     'p.add_argument("--search-path", help="codeql query-pack search path'
     ' (--additional-packs)")'),
    ("core/dataflow/cvefix_bridge.py",
     'ap.add_argument("--search-path", default=None,'),
}


def _runtime_sources() -> list[Path]:
    """Use shared runtime membership, retaining dev scripts and link refusal."""
    return [path for path in _runtime_universe.runtime_file_universe(
        _REPO, include_dev_scripts=True) if not path.is_symlink()]


def _quoted_flag_lines(text: str) -> set[str]:
    """Keep the quoted-line contract, excluding Python comments/docstrings."""
    legacy = {line.strip() for line in text.splitlines() if any(q in line for q in _QUOTED)}
    if not legacy:
        return set()
    try:
        tree = ast.parse(text)
        comments = [token for token in tokenize.generate_tokens(io.StringIO(text).readline)
                    if token.type == tokenize.COMMENT]
    except (SyntaxError, tokenize.TokenError):
        # Unknown syntax must not hide a flag the original census would find.
        return legacy
    lines = text.split('\n')
    masked = [bytearray(line.encode('utf-8')) for line in lines]

    def erase(start, end):
        # AST columns count UTF-8 bytes. NUL is absent from valid Python source;
        # marking first and deleting last keeps overlapping spans stable.
        for row in range(start[0] - 1, end[0]):
            left = start[1] if row == start[0] - 1 else 0
            right = end[1] if row == end[0] - 1 else len(masked[row])
            masked[row][left:right] = b'\0' * (right - left)

    for token in comments:
        start = (token.start[0], len(lines[token.start[0] - 1][:token.start[1]].encode('utf-8')))
        end = (token.end[0], len(lines[token.end[0] - 1][:token.end[1]].encode('utf-8')))
        erase(start, end)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                value = first.value
                erase((value.lineno, value.col_offset), (value.end_lineno, value.end_col_offset))
    code = '\n'.join(line.replace(b'\0', b'').decode('utf-8') for line in masked)
    return {line.strip() for line in code.splitlines() if any(q in line for q in _QUOTED)}


def test_quoted_pack_resolution_flag_sites_are_pinned():
    found = set()
    for path in _runtime_sources():
        rel = str(path.relative_to(_REPO))
        text = path.read_text(encoding="utf-8", errors="replace")
        found.update((rel, line) for line in _quoted_flag_lines(text))
    new = found - _PINNED
    gone = _PINNED - found
    assert not new and not gone, (
        "codeql pack-resolution dispatch surface drifted. New sites "
        "must prove their value is NOT target-repo-derived (then "
        "extend the registry with the provenance note); repo-derived "
        "values reopen the trust gate's accepted walk boundaries as "
        "real bypasses. A changed code line or file location needs "
        "re-pinning.\n"
        + (f"new/moved: {sorted(new)}\n" if new else "")
        + (f"missing:   {sorted(gone)}\n" if gone else "")
    )


@pytest.fixture
def owned_census(tmp_path, monkeypatch):
    root = tmp_path / 'repo'
    (root / 'core').mkdir(parents=True)
    source = root / 'core/owned.py'
    monkeypatch.setitem(globals(), '_REPO', root)

    def check(text, pinned=()):
        source.write_text(text)
        monkeypatch.setitem(globals(), '_PINNED', {('core/owned.py', line) for line in pinned})
        test_quoted_pack_resolution_flag_sites_are_pinned()

    return check


@pytest.mark.parametrize('text', [
    '# Explain "--additional-packs" without constructing an argument.\n',
    '\'\'\'Use "--search-path" as documentation.\'\'\'\n',
    'def f():\n    """Use \"--codescanning-config\" in prose."""\n    return []\n',
    'class C:\n    """Use \"--search-path\" in prose."""\n    value = 1\n',
    'async def f():\n    """Use \"--additional-packs\" in prose."""\n    return []\n',
    '(\'\'\'Use "--search-path".\'\'\' " More documentation.")\n',
])
def test_prose_does_not_require_a_pack_flag_registry_entry(owned_census, text):
    owned_census(text)


@pytest.mark.parametrize('name', ['argv', 'δ'])
def test_inline_comment_does_not_change_reviewed_pack_flag_code(owned_census, name):
    code = name + ' = ["--search-path", "cache#fragment"]'
    owned_census(code + ' # Explain "--additional-packs" here.\n', [code])


@pytest.mark.parametrize('text', [
    'argv = ["--additional-packs", root]\n',
    'argv = [b"--search-path", root]\n',
    'argv = [f"--codescanning-config={root}"]\n',
    'script = \'\'\'--search-path\nowned\'\'\'\n',
    'def f(): "Documentation"; return ["--search-path", root]\n',
    'script = \'\'\'# "--codescanning-config"\nowned\'\'\'\n',
])
def test_runtime_data_flag_strings_still_require_review(owned_census, text):
    with pytest.raises(AssertionError):
        owned_census(text)


def test_changed_pack_flag_value_code_still_requires_review(owned_census):
    code = 'argv = ["--search-path", reviewed_root]'
    owned_census(code + '\n', [code])
    with pytest.raises(AssertionError):
        owned_census(code.replace('reviewed_root', 'target_repo') + '\n', [code])


def test_removed_reviewed_pack_flag_site_still_fails(owned_census):
    with pytest.raises(AssertionError):
        owned_census('value = 1\n', ['argv = ["--search-path", reviewed_root]'])


def test_unparseable_source_keeps_legacy_quoted_flag_detection(owned_census):
    with pytest.raises(AssertionError):
        owned_census('argv = ["--search-path", root\n')


@pytest.mark.parametrize('doc', ['Use "--additional-packs".', 'π: longer documentation about "--codescanning-config".'])
def test_unicode_inline_docstring_does_not_change_reviewed_runtime_code(owned_census, doc):
    code = 'def δ(): ; return ["--search-path", root]'
    owned_census(f'def δ(): {doc!r}; return ["--search-path", root]\n', [code])


def test_existing_reviewed_public_producer_lines_are_preserved():
    # Deliberately only already-enumerated public modules, not a local corpus walk.
    for rel in sorted({rel for rel, line in _PINNED}):
        path = _REPO / rel
        assert path.is_file() and not path.is_symlink()
        found = _quoted_flag_lines(path.read_text(encoding='utf-8', errors='replace'))
        assert found == {line for source, line in _PINNED if source == rel}, rel


@pytest.fixture
def owned_membership(tmp_path, monkeypatch):
    previous = _REPO
    declared = globals().get('_SCAN_ROOTS')
    root = tmp_path / 'repo'
    root.mkdir()
    monkeypatch.setitem(globals(), '_REPO', root)
    if declared is not None:
        monkeypatch.setitem(globals(), '_SCAN_ROOTS', tuple(root / p.relative_to(previous) for p in declared))
    monkeypatch.setitem(globals(), '_PINNED', set())

    def plant(relative, text='argv = ["--search-path", root]\n'):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    return root, plant


@pytest.mark.parametrize('relative', [
    'core/owned.py', 'packages/owned.py', 'engine/owned.py',
    'plugins/owned.py', 'libexec/owned', 'owned_entry.py',
    'core/build/owned.py', 'packages/codeql/scripts/owned.py',
])
def test_runtime_membership_cannot_hide_unreviewed_flags(owned_membership, relative):
    root, plant = owned_membership
    plant(relative, '#!/usr/bin/env python3\nargv = ["--search-path", root]\n')
    with pytest.raises(AssertionError):
        test_quoted_pack_resolution_flag_sites_are_pinned()


@pytest.mark.parametrize('relative', [
    'core/tests/owned.py', 'core/test/owned.py', 'core/fixtures/owned.py',
    'core/testing/owned.py', 'core/.cache/owned.py', 'conftest.py',
])
def test_test_side_sources_do_not_require_runtime_registry_entries(owned_membership, relative):
    root, plant = owned_membership
    plant(relative)
    test_quoted_pack_resolution_flag_sites_are_pinned()


def test_reviewed_producer_paths_remain_in_runtime_membership(tmp_path, monkeypatch):
    previous = _REPO
    declared = globals().get('_SCAN_ROOTS')
    root = tmp_path / 'repo'
    expected = {root / rel for rel, line in _PINNED}
    for path in expected:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('value = 1\n')
    monkeypatch.setitem(globals(), '_REPO', root)
    if declared is not None:
        monkeypatch.setitem(globals(), '_SCAN_ROOTS', tuple(root / p.relative_to(previous) for p in declared))
    assert expected <= set(_runtime_sources())


def test_source_file_symlinks_keep_existing_refusal(owned_membership):
    root, plant = owned_membership
    target = plant('outside/target.py')
    (root / 'core').mkdir()
    (root / 'core/linked.py').symlink_to(target)
    test_quoted_pack_resolution_flag_sites_are_pinned()
