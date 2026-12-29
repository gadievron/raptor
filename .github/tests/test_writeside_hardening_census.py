"""Closure gate: write-side symlink/FIFO hardening in the campaign
packages cannot silently regrow.

The four packages below execute or supervise attacker-built targets
and hostile harnesses whose sandbox write scope is the run/output
directory the packages' own writers also use. Inside that shared
scope, a bare write-follow open is a write-laundering primitive and a
reader-less FIFO is a writer-wedge:

* ``open(path, "w"/"a")`` and ``Path.open("w"/"a")`` (mode positional
  or keyword) follow a planted symlink and block forever on a planted
  reader-less FIFO;
* ``.write_text(`` / ``.write_bytes(`` / ``.touch(`` are the same
  open in convenience clothing;
* ``shutil.copy`` / ``copy2`` / ``copyfile`` open the DESTINATION
  with O_TRUNC and follow whatever occupies it —
  ``follow_symlinks=False`` only governs the source side;
  ``shutil.move`` shares the destination-follow when it falls back to
  copy, and ``shutil.copytree(dirs_exist_ok=True)`` merges through
  whatever occupies the existing destination tree;
* ``os.open`` carrying ``O_CREAT`` or ``O_TRUNC`` with neither
  ``O_NOFOLLOW`` nor ``O_EXCL`` is the lock-capture /
  truncate-through-symlink shape.

Accepted static gaps (undetectable without dataflow, named so the
boundary is explicit): a mode carried in a VARIABLE or default
argument (``mode=m``), opens routed through an alias or
``functools.partial``, fd-wrapping helpers (``os.fdopen`` — the fd's
own open is what this census checks), ``os.rename``/``os.replace``
(replace a symlink, never follow it), and ``tempfile`` constructors
(O_EXCL by construction). A site reachable only through those shapes
still needs reviewer eyes — this gate is the fence, not the proof.

Flagger blind spots — write spellings the census does NOT scan
(none present in the covered packages today; each is pinned unflagged
AND documented by ``test_flagger_blind_spots_documented``, so a
flagger upgrade that learns one must promote it out of that table):
module-routed opens whose mode rides at builtin position (``io.open``
/ ``codecs.open`` / ``gzip.open`` with a ``"w"``/``"wt"`` mode — the
method-style arm reads args[0] as the mode), bare
``os.open(p, os.O_WRONLY)`` (write-to-existing follows a planted
symlink; only O_CREAT/O_TRUNC carriers are checked), update modes
(``"r+"`` opens for writing without a ``w``/``a`` prefix), archive
writers (``zipfile.ZipFile(p, "w")`` / ``tarfile.open(p, "w")``
open their destination like a bare ``open``), and
``logging.FileHandler`` (an append open in constructor clothing).

Hardened routes that vanish from this census: ``core.atomic_fs``
(``write_text_atomically`` / ``write_bytes_atomically`` — os.replace
never follows a symlink; ``open_exclusive_artifact`` /
``write_new_bytes`` / ``write_new_text`` — O_EXCL|O_NOFOLLOW;
``open_hardened_append``), ``core.json.save_json`` /
``append_jsonl``, and kept-fd writes through a ``mkstemp`` fd.

Every remaining site must be adjudicated in ``_ALLOWLIST`` below,
keyed by (relpath, reviewed source line) with the reason it is
safe as written. Complete lines match code tokens, ignoring only non-code
whitespace/comments; unsupported fragments retain exact matching. Both directions are enforced: an unlisted site fails
(the class regrew), and a stale entry fails (the site changed or
moved — re-adjudicate it). Tests, fixtures, conftest and subsystem
``scripts/`` dirs are outside the runtime universe and exempt by
construction.

The boundary, named: writers into freshly created process-private
dirs (``mkdtemp`` / ``TemporaryDirectory``, or an rmtree'd+re-mkdir'd
staging dir with no hostile child live) and operator-argument
destinations are safe as written — those are exactly the allowlisted
shapes. Sites in other packages are out of this census's scope; the
shared wrappers they route through are hardened at the source.
"""

from __future__ import annotations

import ast
import hashlib
import io
import sys
import tokenize
import unicodedata
from collections import Counter
from pathlib import Path

from contextlib import nullcontext as _path_nullcontext
from unittest.mock import patch as _path_patch
import pytest as _path_pytest

with (_path_patch.object(sys, "path", sys.path.copy())
      if __name__ != "__main__" else _path_nullcontext()):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

    from runtime_universe import repo_root, runtime_file_universe  # noqa: E402
    from ast_census import iter_calls  # noqa: E402

    _PACKAGES = (
        "packages/fuzzing/",
        "packages/binary_analysis/",
        "packages/ghidra/",
        "packages/web/",
    )

    # (relpath, exact stripped first source line of the call) -> reason
    # the site is safe as written. Keep entries tight: every one is an
    # adjudication record, not an exemption of convenience.
    _ALLOWLIST: dict[tuple[str, str], str] = {
        ('packages/binary_analysis/graph_store.py', 'with dest.open("wb") as out:'): 'snapshot copy destination inside a fresh process-private mkdtemp verify dir created two lines above the call; the hazardous side (the source db) is opened O_NOFOLLOW with an fstat regular-file check',
        (
            "packages/binary_analysis/corpus_profile.py",
            "obj_path.write_bytes(_wrap_bpf_object(code))",
        ): (
            "candidate object written into a fresh process-private "
            "TemporaryDirectory created in the enclosing with-block"
        ),
        (
            "packages/fuzzing/afl_runner.py",
            "shutil.copy2(entry, staged / entry.name)",
        ): (
            "staging runs pre-campaign into a dir rmtree'd + freshly "
            "mkdir'd two lines above — no hostile child is live and no "
            "planted entry can pre-occupy the fresh destination names"
        ),
        (
            "packages/fuzzing/afl_runner.py",
            "shutil.copy2(source, staged / source.name)",
        ): (
            "same fresh pre-campaign staging dir as the dir-copy branch "
            "above"
        ),
        (
            "packages/fuzzing/capability.py",
            'with open(src_path, "w") as src:',
        ): (
            "probe source written into a fresh process-private "
            "TemporaryDirectory created in the enclosing with-block"
        ),
        (
            "packages/fuzzing/capability.py",
            '(seeds / "seed").write_bytes(b"seed\\n")',
        ): (
            "probe seed written into a fresh process-private "
            "TemporaryDirectory created in the enclosing with-block"
        ),
        (
            "packages/ghidra/ebpf_probe.py",
            'src.write_text(probe.asm, encoding="utf-8")',
        ): (
            "probe assembly written into a src dir the probe itself "
            "creates under its work dir — a fresh process-private "
            "TemporaryDirectory by default, or the operator-supplied "
            "--work-dir argument"
        ),
        (
            "packages/ghidra/ebpf_probe.py",
            '(script_dir / "EbpfProbeDump.java").write_text(',
        ): (
            "dump script written into a script dir the probe itself "
            "creates under the same process-private-or-operator-owned "
            "work dir as the assembly sources above"
        ),
        (
            "packages/ghidra/headless.py",
            '(script_dir / "ExportRaptor.java").write_text(EXPORT_SCRIPT_JAVA, encoding="utf-8")',
        ): (
            "script dir freshly mkdir'd inside a process-private "
            "TemporaryDirectory work dir"
        ),
        (
            "packages/ghidra/headless.py",
            'script_path.write_text(IMPORT_SCRIPT_JAVA, encoding="utf-8")',
        ): (
            "script written into a fresh process-private "
            "TemporaryDirectory created in the enclosing with-block"
        ),
        (
            "packages/ghidra/match_precision.py",
            "src.write_text(_CORPUS_C)",
        ): (
            "corpus source written into a fresh process-private "
            "TemporaryDirectory work dir"
        ),
        (
            "packages/ghidra/match_precision.py",
            "shutil.copy2(v2, v2s)",
        ): (
            "copy between two fresh names inside the same process-"
            "private TemporaryDirectory work dir"
        ),
        (
            "packages/web/benchmark.py",
            'args.out.write_text(rendered + "\\n", encoding="utf-8")',
        ): (
            "destination is an operator-supplied CLI argument, not a "
            "predictable name inside a target-writable run dir"
        ),
    }

    _WRITE_MODE_PREFIXES = ("w", "a")




@_path_pytest.fixture(autouse=True)
def _scoped_helper_import_path(monkeypatch):
    """Keep lazy helper imports available without modifying borrowed path lists."""
    monkeypatch.setattr(sys, "path", sys.path.copy())
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))


def _mode_of(call: ast.Call, positional_index: int) -> str | None:
    """The literal mode string of an open()-family call, if present.

    ``positional_index`` is where the mode rides positionally: 1 for
    builtin ``open(path, mode)``, 0 for method-style ``p.open(mode)``
    — the most common ``Path.open("w")`` spelling puts the mode
    FIRST, and reading only args[1] let it pass the census silently.
    """
    for kw in call.keywords:
        if (
            kw.arg == "mode"
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            return kw.value.value
    if len(call.args) > positional_index:
        mode = call.args[positional_index]
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
            return mode.value
    return None


def _names_in(node: ast.AST) -> set[str]:
    """Flag-constant spellings in a flags expression: ``os.O_X``
    attributes, bare names, and the ``getattr(os, "O_X", 0)``
    degrade-gracefully idiom (string constants)."""
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute):
            names.add(sub.attr)
        elif isinstance(sub, ast.Name):
            names.add(sub.id)
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            names.add(sub.value)
    return names


def _flag(call: ast.Call) -> str | None:
    """Why this call is a write-side hazard, or None."""
    fn = call.func
    if isinstance(fn, ast.Name) and fn.id == "open":
        mode = _mode_of(call, positional_index=1)
        if mode and mode[0] in _WRITE_MODE_PREFIXES:
            return f"builtin open mode={mode!r}"
        return None
    if not isinstance(fn, ast.Attribute):
        return None
    if fn.attr == "open":
        if isinstance(fn.value, ast.Name) and fn.value.id == "os":
            if len(call.args) >= 2:
                names = _names_in(call.args[1])
                unhardened = (
                    "O_NOFOLLOW" not in names and "O_EXCL" not in names
                )
                if "O_CREAT" in names and unhardened:
                    return "os.open with O_CREAT but no O_NOFOLLOW/O_EXCL"
                if "O_TRUNC" in names and unhardened:
                    return "os.open with O_TRUNC but no O_NOFOLLOW/O_EXCL"
            return None
        # Method-style open: the mode rides FIRST positionally
        # (Path.open("w")) or as mode=.
        mode = _mode_of(call, positional_index=0)
        if mode and mode[0] in _WRITE_MODE_PREFIXES:
            return f".open mode={mode!r}"
        return None
    if fn.attr in ("write_text", "write_bytes"):
        return f".{fn.attr}()"
    if fn.attr == "touch":
        return ".touch() (creates through a planted symlink)"
    if isinstance(fn.value, ast.Name) and fn.value.id == "shutil":
        if fn.attr in ("copy", "copy2", "copyfile"):
            return f"shutil.{fn.attr}() (destination-side follow)"
        if fn.attr == "move":
            return "shutil.move() (destination-side follow on copy fallback)"
        if fn.attr == "copytree" and any(
            kw.arg == "dirs_exist_ok"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in call.keywords
        ):
            return "shutil.copytree(dirs_exist_ok=True) merges into occupied names"
    return None


_WRITE_CALLEES = frozenset({
    "open", "write_text", "write_bytes", "touch", "copy", "copy2",
    "copyfile", "move", "copytree",
})


def _flagged_calls(text: str) -> list[tuple[ast.Call, str]]:
    # Only candidate selection is textual; _flag still judges parsed calls.
    # Flagger self-checks use this same path so a new callee needs both its
    # detection rule and its prescreen entry. Include Unicode identifiers.
    normalized = unicodedata.normalize("NFKC", text)
    if not any(name in normalized for name in _WRITE_CALLEES):
        return []
    return [
        (node, why)
        for node in iter_calls(ast.parse(text))
        if (why := _flag(node)) is not None
    ]


# One adjudicated custom-opener call. The complete producer AST and hardened
# dependency bytes are pinned: a renamed/misbound opener, changed lambda, extra
# unreviewed call, or helper modification must return to the hazard census.
# Builtin open owns descriptor cleanup if text wrapping fails; the delegating
# opener supplies core.atomic_fs nofollow/nonblock/regular-file admission.
_TELEMETRY_APPEND_MODULE_AST = "e2cc943a68f8322ca70036f8501bc335bacdda2f521ae2eb163b55f743c1dcea"
# Keep the call independent of the producer. Compare the entire reviewed
# expression, including keyword order and the opener's argument binding.
_TELEMETRY_APPEND_AST = ast.dump(
    ast.parse(
        'open(str(self.events_path), "a", buffering=1, encoding="utf-8", '
        'closefd=True, opener=lambda path, _flags: open_hardened_append(path))',
        mode="eval",
    ).body,
    include_attributes=False,
)
_TELEMETRY_APPEND_DEPENDENCY = "9c6741c79bba0c53e4aaa9c691516509e10a39c224482283bfe4e9eeeb169bc9"


def _reviewed_hardened_append(rel, source, node, root):
    if rel != "packages/fuzzing/telemetry.py":
        return False
    try:
        # Parse bytes to honor Python encoding declarations. Keep all module
        # bindings/literals/docstrings; only source positions/spelling disappear.
        producer_ast = ast.dump(ast.parse(source.encode()), include_attributes=False)
    except SyntaxError:
        return False
    return (
        hashlib.sha256(producer_ast.encode()).hexdigest() == _TELEMETRY_APPEND_MODULE_AST
        and ast.dump(node, include_attributes=False) == _TELEMETRY_APPEND_AST
        and hashlib.sha256((root / "core/atomic_fs/__init__.py").read_bytes()).hexdigest()
            == _TELEMETRY_APPEND_DEPENDENCY
    )


def _census() -> tuple[list[tuple[str, str, int, str]], Counter]:
    """All flagged sites: (relpath, stripped line, lineno, why)."""
    root = repo_root()
    found: list[tuple[str, str, int, str]] = []
    keys: Counter = Counter()
    for path in sorted(runtime_file_universe()):
        rel = path.relative_to(root).as_posix()
        if not rel.startswith(_PACKAGES):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            calls = _flagged_calls(text)
        except SyntaxError:
            continue
        lines = text.splitlines()
        for node, why in calls:
            if _reviewed_hardened_append(rel, text, node, root):
                continue
            line = (
                lines[node.lineno - 1].strip()
                if node.lineno <= len(lines) else ""
            )
            found.append((rel, line, node.lineno, why))
            keys[(rel, line)] += 1
    return found, keys


@_path_pytest.fixture(scope="module")
def write_census():
    # The source tree is fixed during a test run. Share only this snapshot;
    # planted-source mechanics continue to execute their own extraction.
    return _census()


def _review_line_code(line):
    """Compare full statements by AST; keep the existing token/raw fallback."""
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(line).readline))
    except (tokenize.TokenError, IndentationError):
        return ('raw', line)
    if any(token.type == tokenize.ERRORTOKEN for token in tokens):
        return ('raw', line)
    ignored = {tokenize.ENDMARKER, tokenize.NEWLINE, tokenize.NL,
               tokenize.INDENT, tokenize.DEDENT, tokenize.COMMENT, tokenize.ENCODING}
    code = tuple((token.type, token.string) for token in tokens if token.type not in ignored)
    if not code:
        return ('raw', line)
    try:
        statement = ast.parse(line.lstrip())
    except (SyntaxError, ValueError):
        # Context-only headers and ordinary parse refusals retain the old
        # token key; no new literal-spelling equivalence is guessed.
        return ('code', code)
    return ('ast', ast.dump(statement, include_attributes=False))


def _review_site_counts(keys):
    """Keep the raw census API; count code-equivalent spellings together."""
    counts = Counter()
    for (rel, line), count in keys.items():
        counts[(rel, _review_line_code(line))] += count
    return counts


def test_no_unadjudicated_write_side_sites(write_census) -> None:
    found, _keys = write_census
    reviewed = {(rel, _review_line_code(line)) for rel, line in _ALLOWLIST}
    unlisted = [
        f"{rel}:{lineno}: [{why}] {line}"
        for rel, line, lineno, why in found
        if (rel, _review_line_code(line)) not in reviewed
    ]
    assert not unlisted, (
        "write-side symlink/FIFO hazard(s) outside the adjudicated "
        "allowlist — route through core.atomic_fs "
        "(write_*_atomically / write_new_* / open_exclusive_artifact "
        "/ open_hardened_append), core.json.save_json/append_jsonl, "
        "or a kept mkstemp fd; only a genuinely process-private or "
        "operator-owned destination earns an allowlist entry:\n"
        + "\n".join(sorted(unlisted))
    )


def _flags_of(snippet: str) -> list[str]:
    """Self-test helper: every _flag verdict in a parsed snippet."""
    return [why for _node, why in _flagged_calls(snippet)]


def test_custom_append_adjudication_is_source_ast_and_dependency_bound(tmp_path):
    root = repo_root()
    rel = "packages/fuzzing/telemetry.py"
    source = (root / rel).read_text()
    node = next(node for node, _why in _flagged_calls(source)
                if ast.dump(node, include_attributes=False) == _TELEMETRY_APPEND_AST)
    assert _reviewed_hardened_append(rel, source, node, root)
    assert not _reviewed_hardened_append("packages/fuzzing/other.py", source, node, root)
    for changed in (
        source.replace("opener=lambda path, _flags: open_hardened_append(path)", "opener=None"),
        source.replace("open_hardened_append(path)", "open_hardened_append(other_path)"),
        source.replace("from core.atomic_fs import open_hardened_append",
                       "from unsafe_module import open_hardened_append"),
        source.replace("open_hardened_append(path)", "unsafe_append(path)"),
        source.replace('str(self.events_path), "a"', 'str(self.events_path), "w"'),
    ):
        assert changed != source
        hazards = _flagged_calls(changed)
        assert hazards
        assert all(not _reviewed_hardened_append(rel, changed, call, root)
                   for call, _why in hazards)
    helper = tmp_path / "core/atomic_fs/__init__.py"
    helper.parent.mkdir(parents=True)
    helper.write_text("# altered hardened dependency\n")
    assert not _reviewed_hardened_append(rel, source, node, tmp_path)
    assert _flags_of('open(path, "a")')


def test_flagger_catches_bypass_spellings() -> None:
    """Self-test: the shapes that once passed (or would pass) the
    census silently must flag. Guards the flagger itself against
    regressions — the tree census only proves the tree is clean
    AGAINST the current flagger."""
    # Path.open with the mode FIRST POSITIONAL — the most common
    # spelling; reading only args[1] let it through.
    assert _flags_of('p.open("w")')
    assert _flags_of('p.open("ab")')
    assert _flags_of('p.open(mode="w")')
    assert _flags_of('open(p, "wb")')
    # os.open truncate-through-symlink without O_CREAT.
    assert _flags_of("os.open(p, os.O_WRONLY | os.O_TRUNC)")
    assert _flags_of(
        'os.open(p, os.O_WRONLY | os.O_CREAT | getattr(os, "O_LARGEFILE", 0))'
    )
    # Destination-follow copy family.
    assert _flags_of("shutil.move(src, dst)")
    assert _flags_of("shutil.copytree(src, dst, dirs_exist_ok=True)")
    assert _flags_of("p.touch()")
    assert _flags_of("p.write_text(x)")


def test_candidate_selection_keeps_copy_and_unicode_writers():
    for source in (
        "shutil.copy(src, dst)", "shutil.copy2(src, dst)",
        "shutil.copyfile(src, dst)", "p.write_bytes(data)",
        "p.ｗｒｉｔｅ_ｔｅｘｔ(data)", "ｏｐｅｎ(p, 'w')",
    ):
        assert _flags_of(source), source


def test_census_preserves_duplicate_hazard_counts(tmp_path, monkeypatch):
    path = tmp_path / "packages/web/plant.py"
    path.parent.mkdir(parents=True)
    path.write_text("p.write_text(data)\np.write_text(data)\n", encoding="utf-8")
    monkeypatch.setitem(globals(), "repo_root", lambda: tmp_path)
    monkeypatch.setitem(globals(), "runtime_file_universe", lambda: [path])
    found, keys = _census()
    assert [row[2] for row in found] == [1, 2]
    assert keys[("packages/web/plant.py", "p.write_text(data)")] == 2


# Spelling the flagger does not scan -> the docstring token that
# names it in the "Flagger blind spots" paragraph above.
_DOCUMENTED_BLIND_SPOTS: dict[str, str] = {
    'io.open(p, "w")': "io.open",
    'codecs.open(p, "w", "utf-8")': "codecs.open",
    'gzip.open(p, "wt")': "gzip.open",
    "os.open(p, os.O_WRONLY)": "os.open(p, os.O_WRONLY)",
    'open(p, "r+")': '"r+"',
    'zipfile.ZipFile(p, "w")': 'zipfile.ZipFile(p, "w")',
    'tarfile.open(p, "w")': 'tarfile.open(p, "w")',
    "logging.FileHandler(p)": "logging.FileHandler",
}


def test_flagger_blind_spots_documented() -> None:
    """The census's honesty contract: every known-unscanned write
    spelling is named in the module docstring, where the accepted
    gaps are promised. Each entry is pinned in BOTH directions — it
    must not flag (a flagger upgrade that learns the shape moves it
    to ``test_flagger_catches_bypass_spellings`` and out of the
    docstring paragraph) and it must stay documented (the boundary
    stays explicit while the shape stays unscanned)."""
    for snippet, token in _DOCUMENTED_BLIND_SPOTS.items():
        assert not _flags_of(snippet), (
            f"{snippet!r} now flags — the flagger learned this shape; "
            "promote it to test_flagger_catches_bypass_spellings and "
            "drop it from the blind-spot table + docstring paragraph"
        )
        assert __doc__ is not None and token in __doc__, (
            f"blind-spot spelling {snippet!r} is not named in the "
            f"module docstring (expected token {token!r}) — the "
            "census promises its unscanned shapes are documented"
        )


def test_flagger_ignores_hardened_and_read_shapes() -> None:
    assert not _flags_of('p.open("rb")')
    assert not _flags_of('open(p, "r")')
    assert not _flags_of("p.open()")  # default mode is read
    assert not _flags_of(
        "os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW)"
    )
    assert not _flags_of(
        'os.open(p, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0))'
    )
    assert not _flags_of("shutil.copytree(src, dst)")  # fresh dest only
    assert not _flags_of("shutil.copyfileobj(a, b)")  # file objects


def test_allowlist_entries_still_live(write_census) -> None:
    """A stale entry means the site changed or moved — re-adjudicate
    rather than carry a dead exemption."""
    _found, keys = write_census
    counts = _review_site_counts(keys)
    stale = [
        f"{rel}: {line}"
        for (rel, line) in _ALLOWLIST
        if counts[(rel, _review_line_code(line))] == 0
    ]
    assert not stale, (
        "allowlist entries no longer match any flagged site "
        "(fixed or drifted — remove or re-key them):\n"
        + "\n".join(sorted(stale))
    )


def test_allowlist_entries_match_exactly_one_site(write_census) -> None:
    """An allowlist entry is the adjudication record of ONE site. The
    (relpath, stripped-line) key is not injective: a SECOND hazard
    with code-equivalent source text in the same file would ride the
    existing entry straight past the unlisted check with no
    adjudication of its own. Refuse multiplicity — the >1 direction
    that ``test_allowlist_entries_still_live``'s ==0 staleness check
    does not cover — so every new site earns its own entry (rework
    the duplicate line, or route it through a hardened helper)."""
    _found, keys = write_census
    counts = _review_site_counts(keys)
    multi = [
        f"{rel}: {line} (matches {counts[(rel, _review_line_code(line))]} flagged sites)"
        for (rel, line) in _ALLOWLIST
        if counts[(rel, _review_line_code(line))] > 1
    ]
    assert not multi, (
        "allowlist entries matching more than one flagged site — a "
        "site added after the entry was minted is riding another "
        "site's adjudication:\n" + "\n".join(sorted(multi))
    )



def _pinned_telemetry_source_and_node():
    root = repo_root()
    rel = 'packages/fuzzing/telemetry.py'
    source = (root / rel).read_text()
    node = next(node for node, _why in _flagged_calls(source)
                if ast.dump(node, include_attributes=False) == _TELEMETRY_APPEND_AST)
    return root, rel, source, node


@_path_pytest.mark.parametrize('formatting', ['leading-comment', 'blank-lines', 'parentheses'])
def test_adjudicated_append_does_not_need_refresh_for_identical_module_ast(formatting):
    root, rel, source, _node = _pinned_telemetry_source_and_node()
    if formatting == 'leading-comment':
        changed = '# Owned harmless source comment\n' + source
    elif formatting == 'blank-lines':
        changed = source.replace('from core.atomic_fs import open_hardened_append',
                                 '\n\nfrom core.atomic_fs import open_hardened_append')
    else:
        changed = source.replace('open_hardened_append(path),', '(open_hardened_append(path)),')
    assert changed != source
    # Bytes honor the Python encoding declaration; positions are not binding evidence.
    assert ast.dump(ast.parse(changed.encode()), include_attributes=False) == ast.dump(ast.parse(source.encode()), include_attributes=False)
    node = next(node for node, _why in _flagged_calls(changed)
                if ast.dump(node, include_attributes=False) == _TELEMETRY_APPEND_AST)
    assert _reviewed_hardened_append(rel, changed, node, root)


@_path_pytest.mark.parametrize('suffix', [
    '\nopen_hardened_append = unsafe_append\n', '\nopen = unsafe_open\n',
    '\nopen("owned-extra", "a")\n', '\nEXTRA_BEHAVIOR = 1\n',
])
def test_whole_producer_binding_and_additional_code_still_need_review(suffix):
    root, rel, source, node = _pinned_telemetry_source_and_node()
    assert not _reviewed_hardened_append(rel, source + suffix, node, root)


def test_append_site_dependency_and_encoding_boundaries_remain_strict(tmp_path):
    root, rel, source, node = _pinned_telemetry_source_and_node()
    wrong_node = ast.parse('open("owned", "a")').body[0].value
    assert not _reviewed_hardened_append(rel, source, wrong_node, root)
    assert not _reviewed_hardened_append(rel, '# coding: utf-16\n' + source, node, root)
    assert not _reviewed_hardened_append(rel, source + '\ninvalid = (', node, root)
    helper = tmp_path / 'core/atomic_fs/__init__.py'
    helper.parent.mkdir(parents=True)
    helper.write_bytes((root / 'core/atomic_fs/__init__.py').read_bytes() + b'\n# Opaque dependency changed\n')
    assert not _reviewed_hardened_append(rel, source, node, tmp_path)



def test_append_producer_docstring_data_still_requires_review():
    root, rel, source, node = _pinned_telemetry_source_and_node()
    changed = source.replace('"""', '"""Owned changed data\n', 1)
    assert changed != source
    assert not _reviewed_hardened_append(rel, changed, node, root)


@_path_pytest.mark.parametrize('stage', ['parse', 'dependency-read'])
def test_protected_append_adjudication_stops_propagate(monkeypatch, stage):
    root, rel, source, node = _pinned_telemetry_source_and_node()
    def stop(*args, **kwargs):
        raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        if stage == 'parse':
            patch.setattr(ast, 'parse', stop)
        else:
            original = Path.read_bytes
            def read(path):
                if path == root / 'core/atomic_fs/__init__.py':
                    raise KeyboardInterrupt
                return original(path)
            patch.setattr(Path, 'read_bytes', read)
        with _path_pytest.raises(KeyboardInterrupt):
            _reviewed_hardened_append(rel, source, node, root)



def _owned_reviewed_write_snapshot(tmp_path, monkeypatch, source, reviewed):
    path = tmp_path / 'packages/web/owned.py'
    path.parent.mkdir(parents=True)
    path.write_text(source)
    monkeypatch.setitem(globals(), 'repo_root', lambda: tmp_path)
    monkeypatch.setitem(globals(), 'runtime_file_universe', lambda: [path])
    monkeypatch.setitem(globals(), '_ALLOWLIST', {('packages/web/owned.py', reviewed): 'Owned source-census fixture only'})
    return _census()


@_path_pytest.mark.parametrize('source', [
    'p.write_text( data )\n', 'p.write_text(data)  # owned explanation\n',
    'p.write_text(\tdata\t)\n',
])
def test_reviewed_complete_line_ignores_only_noncode_formatting(tmp_path, monkeypatch, source):
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch, source, 'p.write_text(data)')
    test_no_unadjudicated_write_side_sites(snapshot)
    test_allowlist_entries_still_live(snapshot)
    test_allowlist_entries_match_exactly_one_site(snapshot)


@_path_pytest.mark.parametrize('source,reviewed', [
    ('target = open(path, "a")\n', 'stream = open(path, "a")'),
    ('p.write_text("changed")\n', 'p.write_text("original")'),
    ('p.write_text("#changed")\n', 'p.write_text("#original")'),
    ('other.write_text(data)\n', 'p.write_text(data)'),
    ('p.write_text(data); extra()\n', 'p.write_text(data)'),
    ('p .write_text(\n    data\n)\n', 'p.write_text('),
])
def test_reviewed_line_keeps_code_data_targets_and_unknown_fragments_strict(tmp_path, monkeypatch, source, reviewed):
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch, source, reviewed)
    with _path_pytest.raises(AssertionError):
        test_no_unadjudicated_write_side_sites(snapshot)


def test_formatted_duplicate_writer_can_never_pass_the_combined_census(tmp_path, monkeypatch):
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch,
        'p.write_text(data)\np.write_text( data ) # another site\n', 'p.write_text(data)')
    # Before normalization the unreviewed spelling fails; after normalization
    # multiplicity must still fail. This is not a new writer-safety exemption.
    with _path_pytest.raises(AssertionError):
        test_no_unadjudicated_write_side_sites(snapshot)
        test_allowlist_entries_match_exactly_one_site(snapshot)



def test_review_records_have_distinct_code_keys():
    keys = [(rel, _review_line_code(line)) for rel, line in _ALLOWLIST]
    assert len(keys) == len(set(keys)), 'ambiguous code-equivalent review records'


def test_formatted_duplicate_is_seen_by_the_multiplicity_guard(tmp_path, monkeypatch):
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch,
        'p.write_text(data)\np.write_text( data ) # another site\n', 'p.write_text(data)')
    test_no_unadjudicated_write_side_sites(snapshot)
    test_allowlist_entries_still_live(snapshot)
    with _path_pytest.raises(AssertionError, match='matches 2'):
        test_allowlist_entries_match_exactly_one_site(snapshot)


def test_protected_review_tokenizer_stop_propagates(monkeypatch):
    def stop(*args, **kwargs):
        raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        patch.setattr(tokenize, 'generate_tokens', stop)
        with _path_pytest.raises(KeyboardInterrupt):
            _review_line_code('p.write_text(data)')


@_path_pytest.mark.parametrize("source,reviewed", [("p.write_text('owned')\n", 'p.write_text("owned")'), ('p.write_text(r"owned")\n', 'p.write_text("owned")'), ('p.write_text(("owned"))\n', 'p.write_text("owned")'), ('p.write_text("own" "ed")\n', 'p.write_text("owned")'), ('p.write_text("\\u006fwned")\n', 'p.write_text("owned")'), ('stream = open(path, "w", buffering=1_024)\n', 'stream = open(path, "w", buffering=1024)'), ('stream = open(path, "w", buffering=0x400)\n', 'stream = open(path, "w", buffering=1024)')])
def test_review_records_accept_equivalent_complete_statement_spelling(tmp_path, monkeypatch, source, reviewed):
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch, source, reviewed)
    test_no_unadjudicated_write_side_sites(snapshot)
    test_allowlist_entries_still_live(snapshot)
    test_allowlist_entries_match_exactly_one_site(snapshot)


@_path_pytest.mark.parametrize("source,reviewed", [('p.write_text(b"owned")\n', 'p.write_text("owned")'), ('p.write_text(f"owned")\n', 'p.write_text("owned")'), ('p.write_text("own" + "ed")\n', 'p.write_text("owned")'), ('stream = open(path, "w", closefd=True)\n', 'stream = open(path, "w", closefd=1)')])
def test_review_records_keep_typed_values_and_operators_distinct(tmp_path, monkeypatch, source, reviewed):
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch, source, reviewed)
    with _path_pytest.raises(AssertionError):
        test_no_unadjudicated_write_side_sites(snapshot)



def test_contextual_review_header_keeps_existing_token_matching(tmp_path, monkeypatch):
    reviewed = 'with open(path, "w") as stream:'
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch,
        'with open( path, "w" ) as stream:\n    pass\n', reviewed)
    test_no_unadjudicated_write_side_sites(snapshot)
    test_allowlist_entries_still_live(snapshot)
    test_allowlist_entries_match_exactly_one_site(snapshot)
    assert _review_line_code(reviewed)[0] == 'code'


def test_lexically_incomplete_review_fragment_remains_exact():
    original = 'p.write_text('
    assert _review_line_code(original) == ('raw', original)
    assert _review_line_code('p .write_text(') != _review_line_code(original)



def test_literal_spelling_duplicate_is_counted_as_two_review_sites(tmp_path, monkeypatch):
    snapshot = _owned_reviewed_write_snapshot(tmp_path, monkeypatch,
        "p.write_text('owned')\np.write_text(\"owned\")\n", 'p.write_text("owned")')
    test_no_unadjudicated_write_side_sites(snapshot)
    test_allowlist_entries_still_live(snapshot)
    with _path_pytest.raises(AssertionError, match='matches 2'):
        test_allowlist_entries_match_exactly_one_site(snapshot)


def test_protected_statement_parser_stop_propagates(monkeypatch):
    def stop(*args, **kwargs):
        raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        patch.setattr(ast, 'parse', stop)
        with _path_pytest.raises(KeyboardInterrupt):
            _review_line_code('p.write_text(data)')


@_path_pytest.mark.parametrize('error', [SyntaxError, ValueError, UnicodeError])
def test_ordinary_statement_parse_refusal_preserves_token_key(monkeypatch, error):
    def refuse(*args, **kwargs):
        raise error('owned parse refusal')
    with monkeypatch.context() as patch:
        patch.setattr(ast, 'parse', refuse)
        first = _review_line_code('p.write_text("owned")')
        second = _review_line_code("p.write_text('owned')")
    assert first[0] == second[0] == 'code'
    assert first != second
