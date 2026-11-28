"""Doc-lint: no shell-expandable dynamic program text in instruction files.

Why this census exists
----------------------
Skill/command markdown bodies are executed literally by the model
(SLASH-COMMAND DISPATCH rule 3: placeholders are substituted
verbatim). Any double-quoted dynamic value on a fenced shell line is
therefore a command-injection surface: the shell expands ``$(...)``
and backticks carried in the pasted value — operator arguments,
resolved target paths, or scanned-repo bytes — before the named
program ever runs. This is the CLAUDE.md SECURITY
file-path-injection rule ("never interpolate ... into shell command
strings") applied to the instruction lane.

The sanctioned patterns are argv-data invocations: a
``libexec/raptor-*`` shim taking the values as arguments, a script
file written with the Write tool and run with ``sys.argv``
arguments, or file-based flags (``--body-file notes.md``) for
free-text payloads.

Detectors (each scans only fenced shell blocks, with backslash
continuations joined into one logical line):

1. Inline interpreter programs — ``python -c``, ``perl -e``,
   ``ruby -e``, ``node -e/--eval``, ``sh/bash/zsh/dash -c``. Banned
   outright: program text on a shell line is where pasted values get
   re-expanded. Exclusion-free by design.
2. ``<placeholder>`` inside a double-quoted segment — the model
   substitutes the value verbatim into interpolating quotes.
3. Command-named placeholders (``<crashing-command>``,
   ``<detected build command>``) — a slot for an ENTIRE untrusted
   command line, executed as-is. Bare ``<command>``/``<subcommand>``
   usage-synopsis tokens name a subcommand from a closed set and are
   not matched.
4. Inline free-text flags on ``raptor-audit``/``raptor-annotate``
   invocations (``-m "..."``, ``--body "..."``,
   ``--hypothesis "..."``) — prose payloads must travel via the
   file-based variants (``--body-file`` et al.), never inline where
   the model fills the quotes with finding-derived text.

Authored command substitutions (``"$(pwd)"`` written by the doc
author) are intentional shell, not pasted values, and are out of
scope — the hazard this census patrols is a SLOT the model fills.

Allowlist doctrine: `_ALLOWED` names documented exceptions as
(relative path, literal substring) with the reason each is inert.
Entries must stay tight — a test fails on any entry that no longer
suppresses a hit. Sites pending an argv-data rewrite are NEVER
allowlisted; they stay red until rewritten.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Iterator
from unittest.mock import patch

import pytest

# parents[2] = .github/tests → .github → repo root. Anchor to this
# file, not $RAPTOR_DIR, so the test inspects its own worktree.
REPO = Path(__file__).resolve().parents[2]

# Fence info strings that mean "the model runs these lines in a shell".
_SHELL_LANGS = {"", "bash", "sh", "shell", "console", "zsh", "dash"}

# CommonMark fence: three or more backticks or tildes, optionally
# indented; the info string's first word names the language. A block
# closes only on a fence of the SAME character at least as long as
# the opener, so quadruple-backtick blocks showing fenced examples
# nest correctly.
_FENCE_RE = re.compile(r"^\s*(?P<fence>```+|~~~+)(?P<info>.*)$")

#: Inline interpreter programs. Leading option words are tolerated
#: (``python3 -u -c``, ``perl -w -e``) so flag reordering cannot
#: dodge the census. Python's arg-taking ``-X``/``-W`` options carry
#: their argument word too (``python3 -X utf8 -c``); ``-m`` stays
#: excluded deliberately — everything after ``-m mod`` is the
#: module's argv, so a later ``-c`` is not an inline program.
_INLINE_PROGRAM_RES = (
    re.compile(
        r"\bpython[\d.]*\s+(?:-[XW]\s+\S+\s+|-\w[\w.]*\s+)*-c\b"),
    re.compile(r"\bperl\s+(?:-\S+\s+)*-[eE]\b"),
    re.compile(r"\bruby\s+(?:-\S+\s+)*-e\b"),
    re.compile(r"\bnode\s+(?:-\S+\s+)*(?:-e|--eval)\b"),
    re.compile(r"\b(?:ba|da|z)?sh\s+(?:-\S+\s+)*-c\b"),
)

#: ``<placeholder>`` as the model understands it. ``(?!%)`` skips
#: ``<%ae>``-style git --format specifiers — ``%`` tokens are format
#: ESCAPES the quoted program interprets, not substitution slots.
_PLACEHOLDER_RE = re.compile(r"<(?!%)[^<>\s][^<>]*>")

#: A placeholder NAMED as a specific command: a qualifier before the
#: ``command``/``cmd`` noun (``<crashing-command>``,
#: ``<detected build command>``). Unqualified ``<command>`` /
#: ``<subcommand>`` / ``<cmd>`` are usage-synopsis tokens naming a
#: subcommand from the tool's closed set and stay unmatched.
_COMMAND_SLOT_RE = re.compile(r"<[^<>]+[ -](?:command|cmd)>")

#: Inline free-text flags on the audit/annotation recorders.
_RECORDER_RE = re.compile(r"\braptor-(?:audit|annotate)\b")
_INLINE_FREETEXT_RE = re.compile(
    r"(?<![\w-])(?:-m|--body|--hypothesis)\s+[\"']")

#: Documented exceptions: (repo-relative path, literal substring) →
#: why the quoted/placeholder text is inert. Keep tight — the
#: dead-entry test below fails on any row that suppresses nothing.
_ALLOWED: dict[tuple[str, str], str] = {
    (".claude/commands/understand.md", '--hunt "<pattern>"'):
        "operator-typed hunt pattern — an operator-authored constant "
        "passed through verbatim, not a target- or finding-derived "
        "value the model fills in",
    (".claude/commands/validate.md", "stage-<x>.json"):
        "stage letter from the pipeline's documented closed set "
        "(a/b/c/...), never free text",
    (".claude/skills/exploitability-validation/stage-e-feasibility.md",
     "<detected build command>"):
        "guidance text the model DISPLAYS to the operator (a status "
        "message fence), not a shell line it executes",
    (".claude/skills/oss-forensics/orchestration/SKILL.md",
     "for <research question>."):
        "Task-tool spawn prompts in a display fence — the quoted text "
        "is handed to the Task tool as data, never placed on a shell "
        "line",
}


def _doc_files_by_root() -> dict[str, list[Path]]:
    """Universe walk, grouped by root so a silently dropped root is
    visible (an aggregate count would hide one)."""
    groups: dict[str, list[Path]] = {}
    groups["CLAUDE.md"] = [p for p in [REPO / "CLAUDE.md"] if p.is_file()]
    claude_docs: list[Path] = []
    claude = REPO / ".claude"
    for directory, children, names in os.walk(claude):
        if Path(directory) == claude:
            # Neighboring checkouts and generated reports are not our docs.
            children[:] = [name for name in children if name != "worktrees"]
        claude_docs.extend(
            Path(directory) / name for name in names if name.endswith(".md"))
    groups[".claude"] = sorted(p for p in claude_docs if p.is_file())
    groups["tiers"] = sorted(
        p for p in (REPO / "tiers").rglob("*.md") if p.is_file())
    groups["docs"] = sorted(
        p for p in (REPO / "docs").rglob("*.md") if p.is_file())
    # Runtime-tree instruction files the model loads (PROGRESSIVE
    # LOADING table): recovery instructions and subsystem CLAUDE.md
    # bodies. Derived by glob so a NEW instruction dir joins the
    # universe automatically — and then fails the trigger-coverage
    # test until the dispatch trigger set follows.
    groups["core"] = sorted(
        {p for p in (REPO / "core").rglob("*.md")
         if p.is_file()
         and (p.name == "CLAUDE.md" or p.parent.name == "instructions")})
    return groups


def _doc_files() -> list[Path]:
    return [p for docs in _doc_files_by_root().values() for p in docs]


def _shell_logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """(first line number, logical line) for every line in a fenced
    shell block, with backslash continuations joined."""
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_shell = False
    pending: list[str] = []
    pending_start = 0
    for i, line in enumerate(text.splitlines(), 1):
        m = _FENCE_RE.match(line)
        if m:
            marker = m.group("fence")
            if (in_fence and marker[0] == fence_char
                    and len(marker) >= fence_len
                    and not m.group("info").strip()):
                if pending:  # dangling continuation at block end
                    yield pending_start, " ".join(pending)
                    pending = []
                in_fence = False
                fence_is_shell = False
                continue
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                lang = m.group("info").strip().split(" ")[0].lower()
                fence_is_shell = lang in _SHELL_LANGS
                continue
        if not (in_fence and fence_is_shell):
            continue
        if not pending:
            pending_start = i
        if line.rstrip().endswith("\\"):
            pending.append(line.rstrip()[:-1].strip())
            continue
        pending.append(line.strip())
        yield pending_start, " ".join(pending)
        pending = []
    if pending:  # unterminated fence with dangling continuation
        yield pending_start, " ".join(pending)


def _double_quoted_segments(line: str) -> list[str]:
    """Contents of each double-quoted segment, honouring single
    quotes and backslash escapes (a naive even/odd count misreads
    ``'"'`` and ``\\"``)."""
    segments: list[str] = []
    current: list[str] = []
    state = "normal"  # normal | single | double
    escaped = False
    for ch in line:
        if state == "normal":
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                state = "single"
            elif ch == '"':
                state = "double"
        elif state == "single":
            if ch == "'":
                state = "normal"
        else:  # double
            if escaped:
                current.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                segments.append("".join(current))
                current = []
                state = "normal"
            else:
                current.append(ch)
    if state == "double" and current:
        segments.append("".join(current))
    return segments


def _line_violations(logical: str) -> list[str]:
    """Reasons this logical shell line violates the census."""
    reasons: list[str] = []
    if any(r.search(logical) for r in _INLINE_PROGRAM_RES):
        reasons.append(
            "inline interpreter program — pass values as argv to a "
            "libexec shim or write the snippet to a file (Write tool) "
            "and pass sys.argv arguments")
    for segment in _double_quoted_segments(logical):
        if _PLACEHOLDER_RE.search(segment):
            reasons.append(
                f'placeholder inside double quotes ("{segment}") — the '
                "substituted value is shell-expanded; pass it as a "
                "bare argv word or via a file")
            break
    if _COMMAND_SLOT_RE.search(logical):
        reasons.append(
            "whole-command placeholder — an untrusted command line "
            "must not be pasted onto a shell line; route it through "
            "an argv-taking wrapper")
    if (_RECORDER_RE.search(logical)
            and _INLINE_FREETEXT_RE.search(logical)):
        reasons.append(
            "inline free-text flag on a recorder invocation — use the "
            "file-based variant (--body-file / --hypothesis-file / "
            "-m-file equivalent) so prose never rides the shell line")
    return reasons


def _census(
    docs: list[Path],
) -> tuple[list[str], set[tuple[str, str]]]:
    """(violation strings, allowlist keys that suppressed a hit)."""
    problems: list[str] = []
    used: set[tuple[str, str]] = set()
    for doc in docs:
        rel = doc.relative_to(REPO).as_posix()
        text = doc.read_text(encoding="utf-8", errors="replace")
        for line_no, logical in _shell_logical_lines(text):
            reasons = _line_violations(logical)
            if not reasons:
                continue
            suppressing = {
                key for key in _ALLOWED
                if key[0] == rel and key[1] in logical
            }
            if suppressing:
                used |= suppressing
                continue
            for reason in reasons:
                problems.append(f"{rel}:{line_no}: {reason}: {logical}")
    return problems, used


# ---------------------------------------------------------------- live tree

def test_every_universe_root_is_populated() -> None:
    """Sanity — no root of the doc set may silently shrink to nothing
    (an aggregate count would hide one dropped root)."""
    groups = _doc_files_by_root()
    empty = sorted(root for root, docs in groups.items() if not docs)
    assert not empty, f"universe root(s) went vacuous: {empty}"
    # Known members pin each walk's filter logic to reality.
    flat = {p.relative_to(REPO).as_posix() for p in _doc_files()}
    for sentinel in (
        "CLAUDE.md",
        ".claude/commands/agentic.md",
        "tiers/recovery.md",
        "docs/audit.md",
        "core/sandbox/instructions/wsl-recovery.md",
        "core/sage/CLAUDE.md",
    ):
        assert sentinel in flat, f"universe lost {sentinel}"


def test_no_shell_expandable_program_text_in_shell_blocks() -> None:
    problems, _ = _census(_doc_files())
    assert problems == [], (
        "instruction-file shell blocks must not carry dynamic program "
        "text — placeholder values pasted into interpolating quotes "
        "are shell-expanded before the program runs. Pass values as "
        "argv to a libexec shim, write snippets to files, and move "
        "free-text payloads to file-based flags:\n" + "\n".join(problems)
    )


def test_allowlist_carries_no_dead_entries() -> None:
    """Every allowlist row must still suppress a live hit — a stale
    row reads as a documented exception while excusing nothing (and
    would silently excuse a future regression at that path)."""
    _, used = _census(_doc_files())
    dead = sorted(key for key in _ALLOWED if key not in used)
    assert not dead, (
        f"allowlist entries suppress nothing: {dead} — delete them "
        "(or update the substring if the documented site moved)"
    )


def test_dispatch_triggers_cover_the_universe() -> None:
    """The census can only stop the NEXT violation if a change in its
    universe DISPATCHES it — assert the ci_lint tier's trigger set
    covers every file the universe walk yields (derived from the walk
    itself, so widening the universe fails here until the trigger set
    follows)."""
    scripts_dir = REPO / ".github" / "scripts"
    with patch.object(sys, "path", sys.path.copy()):
        sys.path.insert(0, str(scripts_dir))
        from test_scope import TIERS
    triggers = TIERS["ci_lint"]["extra_triggers"]
    universe = [p.relative_to(REPO).as_posix() for p in _doc_files()]
    assert universe, "universe walk went vacuous"
    uncovered = sorted(
        rel for rel in universe
        if not any(rel == t or rel.startswith(t + "/") for t in triggers)
    )
    assert not uncovered, (
        f"census universe files not claimed by any ci_lint trigger: "
        f"{uncovered} — add the covering path(s) to "
        "TIERS['ci_lint']['extra_triggers'] in test_scope.py"
    )


# ------------------------------------------------------------------ fixtures

def test_doc_scan_keeps_owned_instructions_and_excludes_other_worktrees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(globals(), "REPO", tmp_path)
    root_doc = tmp_path / "CLAUDE.md"
    root_doc.write_text("checkout instructions\n")
    own_doc = tmp_path / ".claude" / "skills" / "owned" / "SKILL.md"
    tier_doc = tmp_path / "tiers" / "owned.md"
    user_doc = tmp_path / "docs" / "owned.md"
    core_doc = tmp_path / "core" / "owned" / "instructions" / "notes.md"
    core_claude = tmp_path / "core" / "owned" / "CLAUDE.md"
    core_other = tmp_path / "core" / "owned" / "README.md"
    foreign = tmp_path / ".claude" / "worktrees" / "other" / "CLAUDE.md"
    for path in (own_doc, tier_doc, user_doc, core_doc, core_claude,
                 core_other, foreign):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("```sh\npython3 -c 'print(1)'\n```\n")
    assert set(_doc_files()) == {
        root_doc, own_doc, tier_doc, user_doc, core_doc, core_claude}


@pytest.mark.parametrize("bad", [
    'python3 -c "import json; print(json.dumps(<finding>))"',
    "python -u -c 'print(1)'",
    "python3.14 -c 'print(1)'",
    "python3 -X utf8 -c 'print(1)'",
    'python3 -W error -c "print(1)"',
    'perl -e "print <input>"',
    "ruby -e 'puts 1'",
    "node -e 'console.log(1)'",
    "node --eval 'console.log(1)'",
    'sh -c "do <thing>"',
    'bash -x -c "echo hi"',
])
def test_inline_interpreter_programs_are_flagged(bad: str) -> None:
    assert _line_violations(bad)


@pytest.mark.parametrize("good", [
    "python3 script.py --target /path arg2",
    "python -m pytest core/tests -q",
    "python3 -m somemod -c argv-data",  # -c is the module's, not python's
    "libexec/raptor-llm-ask --model gemini 'prompt'",
    "wish -c something",  # no interpreter named sh here
    "bash script.sh",
])
def test_argv_data_invocations_pass(good: str) -> None:
    assert _line_violations(good) == []


def test_placeholder_inside_double_quotes_is_flagged() -> None:
    # The pre-rewrite pattern: finding-derived values quoted inline.
    assert _line_violations('libexec/raptor-x --cwe "<finding.cwe_id>"')
    # Joined continuation keeps the hit visible.
    assert _line_violations(
        'libexec/raptor-x --file "<finding.file>" --line "<finding.line>"')


@pytest.mark.parametrize("good", [
    'libexec/raptor-x --out "$OUTPUT_DIR" --target <resolved_target>',
    'git log -1 --format="%an <%ae> (author)" <SHA>',  # format escapes
    "grep -r '<placeholder>' docs/",  # single quotes never interpolate
    'echo "plain text"',
])
def test_uninterpolating_quotes_and_bare_placeholders_pass(good: str) -> None:
    assert _line_violations(good) == []


def test_whole_command_placeholders_are_flagged() -> None:
    assert _line_violations(
        "libexec/raptor-run-sandboxed --output-dir <dir> <crashing-command>")
    assert _line_violations("run <detected build command> here")


@pytest.mark.parametrize("good", [
    "libexec/raptor-binary <command> [args]",
    "libexec/raptor-project-manager <subcommand> [args]",
    "libexec/raptor-run-lifecycle start <command> --target <path>",
])
def test_usage_synopsis_subcommand_tokens_pass(good: str) -> None:
    assert _line_violations(good) == []


def test_recorder_inline_freetext_is_flagged() -> None:
    assert _line_violations(
        'libexec/raptor-audit record --status clean --body "what was tested"')
    assert _line_violations(
        "libexec/raptor-audit record --hypothesis 'testable claim'")
    assert _line_violations(
        'libexec/raptor-annotate add src.py fn -m "reviewed: clean"')


@pytest.mark.parametrize("good", [
    "libexec/raptor-audit record --status clean --body-file notes.md",
    "libexec/raptor-audit record --hypothesis-file hyp.md",
    'libexec/raptor-annotate ls --status finding',
    'python -m pytest -m "not slow" core/tests',  # -m is pytest's, no recorder
])
def test_file_based_recorder_flags_pass(good: str) -> None:
    assert _line_violations(good) == []


def test_continuation_lines_join_into_one_logical_line() -> None:
    text = (
        "```bash\n"
        "libexec/raptor-audit record \\\n"
        '  --status clean \\\n'
        '  --body "inline prose"\n'
        "```\n"
    )
    lines = list(_shell_logical_lines(text))
    assert lines == [
        (2, 'libexec/raptor-audit record --status clean --body "inline prose"')
    ]
    assert _line_violations(lines[0][1])


def test_fence_dialects_and_nesting() -> None:
    text = (
        "~~~sh\n"
        "python3 -c 'in tilde fence'\n"
        "~~~\n"
        "````markdown\n"
        "```bash\n"
        "python3 -c 'inside a QUOTED example, not a shell block'\n"
        "```\n"
        "````\n"
        "```python\n"
        "print('source the model writes to a file')\n"
        "```\n"
        "```console\n"
        "perl -e 'console blocks are shell'\n"
        "```\n"
    )
    hits = [line for _, line in _shell_logical_lines(text)]
    assert hits == [
        "python3 -c 'in tilde fence'",
        "perl -e 'console blocks are shell'",
    ]


def test_double_quote_scanner_tracks_quote_state() -> None:
    assert _double_quoted_segments('a "one" b "two"') == ["one", "two"]
    # Single-quoted double quotes must not open a segment.
    assert _double_quoted_segments("echo '\"' \"real\"") == ["real"]
    # Escaped double quote stays inside its segment.
    assert _double_quoted_segments('echo "a \\" b"') == ['a " b']
    # Unterminated trailing segment still scanned (defensive).
    assert _double_quoted_segments('echo "open <x>') == ["open <x>"]
