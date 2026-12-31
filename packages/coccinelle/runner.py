"""Coccinelle (spatch) runner — invoke rules and parse structured output.

spatch 1.3 has no --json flag. We use Python scripting blocks injected into
rules to emit structured COCCIRESULT lines on stdout that we parse here.

For rules that already contain their own Python scripting (human-authored
static rules), we parse their output directly. For rules without scripting,
we wrap them with a reporting harness.

Trust posture: rules with their own scripting blocks execute code inside
spatch, so they only run when the caller passes ``allow_scripting=True``
(reserved for in-repo, code-trust rules). Untrusted / LLM-synthesised
rules keep the default False and are refused with a structured error;
they rely on the injected harness instead. The default subprocess runner
routes spatch through core.sandbox with network blocked.
"""

import dataclasses
import functools
import json
import fnmatch
import logging
import os
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, MutableMapping
from itertools import chain, groupby
from pathlib import Path
from typing import TYPE_CHECKING, Any

from core.analysis.coccinelle_metadata import (
    RULE_MAX_BYTES as _RULE_MAX_BYTES,
    emitted_rule_ids as _emitted_rule_ids,
    required_defines,
)
from core.analysis.rule_versions import VersionProbeCache, rule_version_refusal, version_tuple as _release_version
from core.config import RaptorConfig
from core.run.scratch import scratch_dir
from core.run.toolprobe import probe_patiently
from core.sandbox._capture import capture_truncated
from core.security.log_sanitisation import escape_nonprintable, sanitise_for_terminal
from core.source import ReadBudgetExceededError, read_text_gated
from core.source.lines import iter_splitlines, split_lines

from .models import SpatchMatch, SpatchResult

if TYPE_CHECKING:
    from core.sandbox._pathpin import PythonRuntimeAlias

logger = logging.getLogger(__name__)

RESULT_PREFIX = "COCCIRESULT:"
_SPATCH_BIN = "spatch"
_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]")


def _make_nonce() -> str:
    """Per-invocation evidence nonce for the COCCIRESULT marker.

    spatch's transform/context diff output re-emits UNMODIFIED source
    lines from the scanned file, and hostile source can therefore plant
    a literal ``COCCIRESULT:{...}`` line that reaches our stdout parse
    (U14-F2: attacker-chosen file/line/rule minted as a verified
    SpatchMatch, PoC'd through an ``#if 0`` block). Every invocation
    now rewrites the rule's emit sites to ``COCCIRESULT-<nonce>:`` and
    the parser accepts ONLY that marker. The nonce is generated after
    the scanned repo was authored, so no repo content can carry it;
    a bare or wrong-nonce marker line is rejected and logged as an
    attack signal.
    """
    return secrets.token_hex(16)


def _nonced_prefix(nonce: str) -> str:
    return f"COCCIRESULT-{nonce}:"

# Position-metavariable names that we refuse to inject into the
# @script:python@ harness — they'd shadow Python builtins / keywords
# or our own scratch identifiers (``_p``, ``_m``), confusing the
# embedded interpreter or enabling unexpected behaviour from a
# hostile .cocci rule. The dunder-prefix check above this set
# catches ``__import__`` / ``__builtins__`` etc. without enumeration.
_COCCI_POS_VAR_DENY = frozenset({
    # Python keywords
    "True", "False", "None", "if", "else", "elif", "for", "while",
    "import", "from", "as", "def", "class", "return", "yield",
    "lambda", "try", "except", "finally", "raise", "with", "pass",
    "break", "continue", "global", "nonlocal", "assert", "in", "is",
    "not", "and", "or",
    # Harness-scope locals
    "json", "sys", "_p", "_m",
    # Common shadow-the-builtin foot-guns
    "int", "str", "bytes", "open", "type", "list", "dict", "set",
    "tuple", "object", "print", "id", "input", "exec", "eval",
    "compile", "globals", "locals", "vars", "getattr", "setattr",
    "hasattr", "delattr",
})

# SmPL scripting constructs. `@script:python@`, `@script:ocaml@`,
# `@initialize:python@`, and `@finalize:python@` blocks execute code
# inside the spatch process, and the script *constraint* form
# (`identifier i : script:python { ... }`, no `@`-header at all) does
# the same on the newer Coccinelle grammars that accept it. An
# LLM-synthesised or otherwise untrusted rule carrying any of them is
# a code-execution vector, not a pattern.
#
# The gate judges the rule the way spatch's LEXER does, not the way
# the raw bytes read. spatch skips /*...*/ and //-to-EOL comments
# anywhere — including inside a rule header (`@/*c*/script:python@`
# runs its script payload on spatch 1.3; python and ocaml both
# probed), spanning lines, between the keyword and the colon
# (`@script/*c*/:python@`), and after it — and accepts any
# whitespace (newline, CR, FF, tab) between `@` and the keyword and
# spaces around the `:`. The matcher therefore runs over
# _lexical_scan() — comments replaced by whitespace, string/char-
# literal contents blanked — and matches the bare keyword+colon.
#
# The matcher is deliberately WIDER than the probed executable set:
# no line anchoring and no `@` requirement, so it also refuses the
# script-constraint form (`identifier i : script:python { ... }`,
# accepted by newer Coccinelle grammars, no `@`-header at all),
# mid-line headers, and keywords a laxer parser might lex out of
# positions spatch 1.3 rejects. On the untrusted paths every
# widening only refuses more.
#
# Fail direction: every raw-text/lexer divergence is tuned to refuse
# MORE, never less — a wrongly refused untrusted rule costs one LLM
# retry; a wrongly admitted rule is code execution inside spatch plus
# COCCIRESULT evidence forgery. A comment merely *mentioning*
# "@script:python" still does not trip the gate (comments are
# stripped first — inert for spatch too), and neither does the
# marker inside a SAME-LINE string literal (blanked; probed: spatch
# agrees on the same-line close and never runs a header out of one).
# Strings and char constants WITHOUT a same-line close are a
# different matter — spatch lexes those across newlines — and refuse
# as ambiguous instead (see _lexical_scan). RAPTOR's own reporting
# harness is appended by _inject_harness AFTER the gate and is
# exempt by construction.
_SCRIPT_BLOCK_RE = re.compile(
    r"\b(?:script|initialize|finalize)[\s\\]*:",
    re.IGNORECASE,
)

# Lifecycle blocks export interpreter state across script rules. Separate
# rule files must not acquire a shared initialization/finalization scope.
_LIFECYCLE_BLOCK_RE = re.compile(r"\b(?:initialize|finalize)\s*:", re.IGNORECASE)

# Longest span a single quote may open as a char literal in
# _lexical_scan before the gate refuses to classify it. Real C/SmPL
# char literals are tiny ('x', '\n', '\x41'). A quote pair LONGER
# than the cap on one line is a multi-char constant — spatch lexes it
# as ONE token, so demoting the quote to a stray character would let
# the literal's CONTENT reach the comment scanner (an embedded /*
# would open a phantom comment and truncate a live script header out
# of the gate's view). Ambiguous over-cap literals are therefore
# REFUSED outright on untrusted paths (refuse-more; costs one LLM
# retry), never demoted.
_CHAR_LITERAL_CAP = 11  # MUST stay < len("script:ocaml") — pinned by test


def _scan_rule(
    text: str, char_literal_cap: int,
) -> tuple[str, str, bool]:
    """Normalise SmPL rule text the way spatch's lexer sees it.

    Returns ``(view, bare, ambiguous)``. ``bare`` is the text with a space
    for each comment, its line breaks and all literals kept; rules that may
    not hold scripts are run from it (see ``rule_without_scripts``). ``view`` is the text with comments
    (``/*...*/`` and ``//`` to end-of-line) turned into whitespace
    and string/char-literal CONTENTS blanked (the quotes stay);
    length-preserving except for stripped comments. ``ambiguous`` is
    True when the text contains quoting the scanner refuses to
    classify — spatch can lex a quoted span WIDER than this view in
    four shapes, and each would hand live-looking text (embedded
    ``/*`` comment openers included) to the comment stripper,
    opening a phantom comment that truncates a following script
    header out of the gate's sight while spatch sees no comment at
    all:

    - a ``'`` pair closing on the same line but only BEYOND
      ``_CHAR_LITERAL_CAP`` (a multi-char constant, one token for
      spatch);
    - two ``'`` in a row, which no valid rule contains;
    - a ``'`` with no same-line close when ANY later ``'`` exists
      (spatch lexes a char constant ACROSS newlines to it);
    - a ``"`` with no same-line close — raw newline OR backslash
      continuation — when any later ``"`` exists (spatch lexes a
      string literal across both).

    All four refuse. The only demoted quotes are truly unpairable
    ones (last quote of their kind in the text): probed inert on
    spatch 1.3 — it consumes to EOF hunting the close and executes
    nothing, even when the swallowed tail is independently
    executable.

    Divergences from the real lexer are deliberately refuse-more:

    - an unterminated ``/*`` truncates the rest (probed: spatch
      lexes nothing after it either, so nothing hidden there can
      execute);
    - a same-line-closed quote pair is blanked — for ``'`` the cap
      keeps any hidden span shorter than the shortest executable
      scripting spelling, and for ``"`` spatch agrees on the
      same-line close (escape handling probed) and never runs a
      header out of a same-line string.
    """
    out: list[str] = []
    bare: list[str] = []
    i = 0
    n = len(text)
    ambiguous = False
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            out.append(" ")
            bare.append(" ")
            if end == -1:
                break
            bare.append("\n" * text.count("\n", i, end))
            i = end + 2
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            out.append(" ")
            bare.append(" ")
            if nl == -1:
                break
            i = nl  # keep the newline itself
            continue
        if c == '"':
            end = -1
            j = i + 1
            while j < n:
                ch = text[j]
                if ch == "\\":
                    if j + 1 < n and text[j + 1] == "\n":
                        # Backslash continuation: no same-line close.
                        break
                    j += 2
                    continue
                if ch == '"':
                    end = j
                    break
                if ch == "\n":
                    break
                j += 1
            if end == -1:
                # No same-line close — whether the scan stopped at a
                # raw newline or a backslash continuation. spatch
                # lexes a string literal ACROSS both to a later close
                # quote (probed: rules with either shape parse and
                # run), so everything between is one token for spatch
                # while it would stay LIVE in this view — an embedded
                # /* on the continuation line would open a phantom
                # comment and truncate a following script header out
                # of the gate's sight. Refuse whenever any later
                # quote exists to pair with; only a quote with
                # nothing left to pair against is a plain character
                # (probed inert: spatch consumes to EOF hunting the
                # close and executes nothing, even when the swallowed
                # tail is independently executable).
                if text.find('"', i + 1) != -1:
                    ambiguous = True
                out.append(c)
                bare.append(c)
                i += 1
                continue
            out.append('"')
            out.append(" " * (end - i - 1))
            out.append('"')
            bare.append(text[i:end + 1])
            i = end + 1
            continue
        if c == "'":
            end = -1
            j = i + 1
            while j < n:
                ch = text[j]
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == "'":
                    end = j
                    break
                if ch == "\n":
                    break
                j += 1
            if end == -1:
                # No same-line close. spatch lexes a char constant
                # ACROSS newlines to a later close quote — everything
                # between is one token for spatch while it stays LIVE
                # in this view, so an embedded /* would open a
                # phantom comment and truncate a following script
                # header out of the gate's sight. Refuse whenever any
                # later quote exists to pair with; only a quote with
                # nothing left to pair against is a plain character
                # (probed inert: spatch consumes to EOF and executes
                # nothing).
                if text.find("'", i + 1) != -1:
                    ambiguous = True
                out.append(c)
                bare.append(c)
                i += 1
                continue
            if end == i + 1 or end - i > char_literal_cap:
                # Two quotes in a row (spatch takes the second one as
                # the first character of a constant), or an
                # over-cap multi-char constant: refuse to classify
                # (see _CHAR_LITERAL_CAP). Emit the quote as a plain
                # character so the view stays inspectable.
                ambiguous = True
                out.append(c)
                bare.append(c)
                i += 1
                continue
            out.append("'")
            out.append(" " * (end - i - 1))
            out.append("'")
            bare.append(text[i:end + 1])
            i = end + 1
            continue
        out.append(c)
        bare.append(c)
        i += 1
    return "".join(out), "".join(bare), ambiguous


def _lexical_scan_uncached(
    text: str, char_literal_cap: int,
) -> tuple[str, bool]:
    """The view of the text and whether its quoting is ambiguous."""
    view, _bare, ambiguous = _scan_rule(text, char_literal_cap)
    return view, ambiguous


# Keep at most 32 small rule bodies/views. Cache text, never a filename or
# stat identity: callers still reread rules and enforce their size/version
# gates, so edits, refusals and per-invocation nonces remain fresh.
_cached_lexical_scan = functools.lru_cache(maxsize=32)(_lexical_scan_uncached)


def _lexical_scan(text: str) -> tuple[str, bool]:
    """Reuse immutable lexical results for identical, bounded rule text."""
    if type(text) is str and len(text) <= 64 * 1024:
        return _cached_lexical_scan(text, _CHAR_LITERAL_CAP)
    # Do not retain large inputs or impose hashing on str subclasses.
    return _lexical_scan_uncached(text, _CHAR_LITERAL_CAP)

# Structured-refusal messages shared by run_rule / run_rules_batched.
SCRIPT_BLOCK_REFUSAL = (
    "Rule contains a scripting block (@script:/@initialize:/@finalize: "
    "header or script:-constraint), quoting too ambiguous to prove "
    "the absence of one (a multi-char character constant), a "
    "#spatch line with options, or an #include of a file in quotes, and "
    "allow_scripting=False — refused before spatch invocation. "
    "Scripting blocks, also those of an included file, execute code inside "
    "spatch, and options in the rule change which files are searched; pass "
    "allow_scripting=True only for in-repo, code-trust rules."
)

_RESULT_MARKER_REFUSAL = (
    "Rule contains the COCCIRESULT result-marker text and "
    "allow_scripting=False — refused before spatch invocation. The "
    "runner nonce-rewrites every marker in the rule it executes, so a "
    "rule-supplied emit site would be minted into accepted match "
    "evidence (forgery). RAPTOR injects its own reporting harness; "
    "remove the marker text, or pass allow_scripting=True only for "
    "in-repo, code-trust rules."
)


# spatch takes options from a line of the rule such as "#spatch --c++", also
# from one inside a comment. This pattern accepts more than spatch does.
_OPTIONS_LINE_RE = re.compile(r"#\s*spatch")

# Before the first rule, #include "FILE" adds the rules and scripting blocks of
# any file. Further down it is only a pattern for the C code. Both are refused:
# <FILE> also works as a pattern and never adds rules.
_INCLUDED_FILE_RE = re.compile(r'#\s*include\s*"')


def contains_script_block(rule_text: str) -> bool:
    """True when ``rule_text`` declares an SmPL scripting construct
    (``@script:`` / ``@initialize:`` / ``@finalize:`` rule header, or
    the ``script:``-constraint form on a metavariable declaration) —
    or when its quoting is lexically AMBIGUOUS (an over-cap
    multi-char char constant) so the scan cannot prove the absence
    of one (see ``_lexical_scan``); both refuse on untrusted paths.
    So do a ``#spatch`` line, whose options can leave files out without
    an error, an ``#include`` of a file in quotes, which can hold
    scripting blocks itself, and any other line with ``#`` that
    ``rule_without_scripts`` does not know.

    Shared gate: the runner refuses such rules unless the caller
    passes ``allow_scripting=True``, and checker synthesis uses the
    same predicate to reject LLM-emitted rules before they are
    persisted to disk. Matches over the lexical view so comment /
    whitespace spellings the real parser accepts cannot slip past a
    raw-text scan (see ``_SCRIPT_BLOCK_RE``).
    """
    return bool(rule_without_scripts(rule_text)[1])


# The only lines with "#" that a rule without scripts may hold. Coccinelle
# reads some others, such as #pragma, as one piece up to the end of the line,
# so that a comment or a quote in them does not mean what it seems to.
_HASH_LINE_RE = re.compile(
    r"#[ \t]*(?:include[ \t]*(?:<[\w.+/-]+>|\.\.\.)|(?:define|undef)[ \t]+\w)")

# Coccinelle begins a line at these, the checks below do not.
_OTHER_LINE_START_RE = re.compile(r"\r(?!\n)|\f")

_SCRIPT_HEADER_RE = re.compile(
    r"^[^\S\n]*@[^@\n]*\b(?:script|initialize|finalize)\s*:", re.IGNORECASE | re.MULTILINE)


def rule_without_scripts(rule_text: str) -> tuple[str, str]:
    """The text to run for a rule that may not hold scripts, and why not.

    The second value is empty for a rule that may run. The text has no
    comments, so Coccinelle gets exactly what was checked here: nothing that
    was taken for a comment reaches it. Line breaks stay, so line numbers do.
    """
    if _OTHER_LINE_START_RE.search(rule_text):
        return "", (
            "Rule refused: it has a carriage return without a line feed, or a "
            "form feed. Coccinelle begins a new line there. Use ordinary line ends."
        )
    _view, bare, ambiguous = _scan_rule(rule_text, _CHAR_LITERAL_CAP)
    # What is checked is the text that will run, not the one it came from.
    view, again, still_ambiguous = _scan_rule(bare, _CHAR_LITERAL_CAP)
    if (ambiguous or still_ambiguous or again != bare
            or _SCRIPT_BLOCK_RE.search(view) or _SCRIPT_HEADER_RE.search(bare)
            or _INCLUDED_FILE_RE.search(view)
            or _OPTIONS_LINE_RE.search(rule_text)):
        return "", SCRIPT_BLOCK_REFUSAL
    lines, given = split_lines(view), split_lines(rule_text)
    for number, line in enumerate(lines):
        for sign in re.finditer("#", line):
            # A comment over several lines would end the definition early.
            continues = given[number].count("/*") > given[number].count("*/")
            if continues or not _HASH_LINE_RE.match(line, sign.start()):
                return "", (
                    f"Rule refused at line {number + 1}, "
                    f"{given[number].strip()[:80]!r}: a rule that may not run "
                    "scripts can use # only for #include <FILE>, #include ..., "
                    "#define NAME and #undef NAME, with any comment closed on "
                    "the same line. Change or remove this line."
                )
    return bare, ""


def _spatch_tool_paths(spatch: str | None) -> "list[str | PythonRuntimeAlias]":
    """Keep the executable and its identified installed support readable.

    The native-host installer uses a bin executable with a sibling
    lib/coccinelle tree. Only that canonical tree is added; neither the
    installation prefix nor an environment-selected directory is admitted.
    Missing, incomplete or externally redirected support retains the original
    executable-only paths and the tool's normal failure behavior.
    """
    if spatch is None:
        return []
    from core.sandbox.tool_folders import own_folder
    executable_dir = Path(spatch).resolve().parent
    paths = [own_folder(spatch)]
    support = executable_dir.parent / "lib" / "coccinelle"
    try:
        resolved = support.resolve(strict=True)
        if resolved != support or not resolved.is_dir():
            return paths
        for name in ("standard.h", "standard.iso", "python/coccilib/__init__.py"):
            resource = resolved / name
            if (not resource.is_file()
                    or not resource.resolve(strict=True).is_relative_to(resolved)):
                return paths
    except (OSError, RuntimeError):
        return paths
    paths.append(str(resolved))
    return paths


def _without_virtual_environments(path: str) -> str:
    """*path* minus the program folders of Python virtual environments.

    spatch embeds the Python it was built with, and that Python takes its
    prefix from the first ``python3`` on PATH. An activated environment is
    foreign to it, and in the read-restricted sandbox its ``pyvenv.cfg`` can
    be visible but unreadable, which ends every rule with a script block.
    """
    return os.pathsep.join(
        folder for folder in path.split(os.pathsep)
        if not os.path.exists(os.path.join(folder, os.pardir, "pyvenv.cfg")))


def _own_environment(env: MutableMapping[str, str], scratch: Path) -> None:
    """Let spatch and its Python take settings and modules only from RAPTOR.

    spatch reads ``.cocciconfig`` in the home folder and in the folder where it
    starts, and its Python imports modules from there. Both are the private
    scratch folder. Python before 3.11 ignores ``PYTHONSAFEPATH``.
    """
    if env.get("PATH"):
        env["PATH"] = _without_virtual_environments(env["PATH"])
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    env.update(HOME=str(scratch), PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")


def _sandboxed_run(cmd, **kwargs):
    """Default subprocess runner: spatch inside core.sandbox with
    network blocked.

    Mirrors packages/codeql/query_runner.py: the rule text may carry
    embedded scripting (trusted in-repo rules, or the harness we
    inject), so the process gets no network and the standard sandbox
    filesystem posture. ``tool_paths`` exposes the spatch install dir
    and identified sibling support tree so mount-ns mode keeps installed
    resources visible outside /usr/bin — caller-supplied ``tool_paths`` extras (include dirs
    that must stay visible inside the mount view) are merged in.
    The invocation sites pass ``target=``/``output=`` so filesystem
    confinement actually engages; without them run() is a bare-run
    (network/seccomp/rlimits only) and warns accordingly. Sandbox
    layers degrade internally when unavailable; a SandboxSetupError
    propagates — fail loud, never mask as a benign result. Callers
    that pass an explicit ``subprocess_runner`` bypass this entirely
    (tests use stubs; adapters bring their own sandbox wrapper).
    """
    from core.sandbox import run as sandbox_run

    sp = _spatch_path()
    tool_paths = _spatch_tool_paths(sp)
    for extra in kwargs.pop("tool_paths", None) or []:
        if str(extra) not in tool_paths:
            tool_paths.append(str(extra))
    # env_caller_filtered: every caller in this module derives its env
    # from get_safe_env() (plus the private scratch TMPDIR), so the
    # sandbox's "unfiltered caller env" warning does not apply — and
    # would otherwise fire once per spatch invocation.
    kwargs.setdefault("env_caller_filtered", True)
    return sandbox_run(
        cmd,
        block_network=True,
        # spatch reads files only. A socket inherited from the caller's shell
        # would also be refused beside a models config.
        stdin=subprocess.DEVNULL,
        tool_paths=tool_paths or None,
        caller_label="coccinelle-runner",
        **kwargs,
    )


def _confined_default_runner(
    subprocess_runner: Callable[..., Any] | None,
    source: Path | None,
    scratch: Path,
    include_dirs: list[Path] | None = None,
) -> Callable[..., Any]:
    """Resolve the runner for one spatch invocation.

    A caller-supplied ``subprocess_runner`` is returned untouched — it
    owns its own isolation posture and its signature carries only the
    subprocess-shaped kwargs. The default runner is bound to this
    invocation's confinement surfaces so ``core.sandbox.run`` engages
    filesystem confinement instead of the bare-run posture (network/
    seccomp/rlimits only, plus its once-per-process warning):
    ``target=`` the scanned tree (read-only in the mount view), or a
    single file on its own where :func:`shown_source` says so,
    ``output=`` the invocation's scratch dir (rule file + spatch temp
    copies, the one writable surface), and any ``-I`` include dirs as
    read-only tool paths so the mount view keeps them visible. The
    default invocation restricts reads to these declared surfaces and
    the sandbox's system-runtime paths; explicit runners retain their
    own isolation contract and subprocess-shaped signature.
    """
    if subprocess_runner is not None:
        return subprocess_runner
    # The sandbox takes a folder as its target; a file is a read-only input.
    alone = source is not None and source.is_file()
    return functools.partial(
        _sandboxed_run,
        target=str(source) if source is not None and not alone else None,
        output=str(scratch),
        tool_paths=[*([str(source)] if alone else []),
                    *(str(d) for d in include_dirs or [])],
        restrict_reads=True,
    )


# Resolve `spatch` ONCE per process via shutil.which and cache the
# absolute path. Pre-fix every subprocess call passed the bare
# `"spatch"` and the kernel did a fresh PATH lookup at exec time.
# Two pain points the cache closes:
#   * Performance: a multi-rule scan run can fire dozens of
#     subprocess.run / Popen invocations; each one re-scans every
#     PATH entry to find spatch.
#   * Race: between `is_available()` (which probes PATH via
#     `shutil.which`) and the subsequent subprocess.run that
#     re-resolves PATH internally, an attacker who can rewrite PATH
#     (a long-running RAPTOR session that picks up a new env var
#     mid-run, an upstream tool that mutates os.environ) could
#     swap out spatch. Cache locks in the resolved path discovered
#     at first probe.
# The cached path is the REAL path (os.path.realpath of the which()
# result): package managers and opam installs commonly place a symlink
# on PATH while the actual binary (and its sibling data files) live in
# the install prefix. The mount-ns visibility check realpaths cmd[0]
# and the bind tree carries the RESOLVED tool dir, so exec'ing the
# un-realpath'd symlink either fails ENOENT inside the namespace or
# silently drops the run to the Landlock-only fallback tier
# (selftest-05 scanner precedent: exec tools via their real path).
_resolved_spatch: str | None = None
_spatch_resolved: bool = False  # True once we've cached (None or path).


# Very-quiet can suppress C parse failures even on a zero exit.
#
# Without --no-show-diff a match of a "*" line makes spatch cut the marked code
# out of a copy, parse that copy again and report "parse error" when the rest is
# no valid C, although the target has no fault. RAPTOR never reads the diff.
#
# spatch starts diff, and for several files at once also egrep, through a shell
# with the file names as they are. --no-show-diff and
# --disable-worth-trying-opt keep file names away from that shell, so that every
# file is searched whatever its name. egrep only sorts out files without the
# rule's words beforehand, so the matches stay the same.
#
# The options stand after --quiet, which sets several options at once. Every
# spatch that knows the first two also knows the others.
_REPORTING_OPTIONS = ("--quiet", "--parse-error-msg", "--no-show-diff")
_FILE_LIST_OPTIONS = ("--disable-worth-trying-opt",)


# The name of a scanned folder in the scratch folder, see _folder_operand.
_FOLDER_LINK = "scanned-folder"


def _folder_operand(folder: Path, scratch: Path) -> str:
    """How to name a folder to spatch, so that it finds the files in it.

    spatch does not find a folder with a space or another special character
    in its path, and does not enter a link. It then examines nothing and
    reports no error. Such a folder gets a plain name in the scratch folder,
    where spatch runs. ``/.`` at the end makes it enter the link.
    """
    text = str(folder)
    if not folder.is_symlink() and shlex.quote(text) == text:
        return text
    (scratch / _FOLDER_LINK).symlink_to(folder, target_is_directory=True)
    return f"{_FOLDER_LINK}/."


# The link at the start of a name, as spatch prints it: with or without "/.".
_LINK_NAME_RE = re.compile(rf"(?<![\w/.-]){_FOLDER_LINK}(?:/\.(?![\w.-]))?(?![\w.-])")


def _real_names(text: str, folder: Path, operand: str) -> str:
    """*text* of spatch with the folder's own path in place of the link.

    The path is shown on one line, also when it holds control characters.
    """
    if not operand.startswith(_FOLDER_LINK):
        return text
    return _LINK_NAME_RE.sub(lambda _match: escape_nonprintable(str(folder)), text)


def _in_folder(
    matches: list[SpatchMatch], folder: Path, operand: str,
) -> list[SpatchMatch]:
    """Name the files as for any other folder when spatch got the link."""
    link = f"{_FOLDER_LINK}/"
    if not operand.startswith(link):
        return matches
    return [dataclasses.replace(match, file=str(folder / match.file[len(link):]))
            if match.file.startswith(link) else match for match in matches]


def _source_folder(target: Path) -> Path | None:
    """The folder where relative include folders start."""
    if target.is_file():
        return target.parent
    return target if target.is_dir() else None


def shown_source(target: Path) -> Path | None:
    """What the sandbox shows of the source, read-only.

    For a single file that is its whole folder, so that spatch finds headers
    beside it. The home folder, a folder above it, one with logins and those for
    programs in the home such as ~/.local stay out: there the sandbox shows the
    file alone. Any other folder is shown, also /tmp or ~/Downloads.
    """
    from core.sandbox.tool_folders import is_protected, is_shared_folder
    folder = _source_folder(target)
    if folder is None or not target.is_file():
        return folder
    target = target.absolute()
    if is_protected(target.parent) or is_shared_folder(target.parent):
        return target
    return target.parent


def _spatch_path() -> str | None:
    global _resolved_spatch, _spatch_resolved
    if not _spatch_resolved:
        _found = shutil.which(_SPATCH_BIN)
        _resolved_spatch = os.path.realpath(_found) if _found else None
        _spatch_resolved = True
    return _resolved_spatch


def is_available() -> bool:
    """Check whether spatch is on PATH."""
    # Always re-probe in is_available so test mocks of shutil.which
    # work as expected. The cache only locks in for command builds
    # (where the race-protection matters); is_available is a
    # cheap probe.
    return shutil.which(_SPATCH_BIN) is not None


# Minimum spatch version RAPTOR's shipped rule-set is authored against.
# Several attribute rules (engine/coccinelle/source_intel/attrs/*) match a
# *prefix* GCC attribute on a function declaration —
# ``__attribute__((deprecated)) T f(...);`` — which spatch only learned to
# parse at 1.3. On 1.1.1 (the apt build on Ubuntu 22.04/24.04 and Debian
# bookworm) those rules raise a SmPL parse error and emit nothing; the
# runner degrades per-rule (the run continues) but the rule is dead. The
# rule-integrity parse test gates on this so it skips — rather than
# false-fails — on a host whose spatch predates the floor.
MIN_SPATCH_VERSION = (1, 3)
_MAX_VERSION_TEXT_CHARS = 64 * 1024


def version() -> str | None:
    """Ask the pinned executable; accept only stable spatch banners."""
    binary = _spatch_path()
    if binary is None:
        return None
    # The answer decides which rules run.
    info = probe_patiently(binary)
    if info is None or info.returncode != 0:
        return None
    versions: dict[tuple[int, int, int], str] = {}
    for stream in (info.stdout, info.stderr):
        if not isinstance(stream, str):
            continue
        # A retained prefix cannot exclude a conflicting banner in the
        # discarded tail. Refuse the shared probe's retention ceiling.
        if len(stream) >= _MAX_VERSION_TEXT_CHARS:
            return None
        for line in stream.splitlines():
            line = line.strip()
            if line.startswith("spatch version "):
                value = line.removeprefix("spatch version ").strip()
                parsed = _release_version(value)
                if parsed is None:
                    return None
                versions.setdefault(parsed, value)
    # Conflicting banners cannot safely establish a rule's compatibility.
    return next(iter(versions.values())) if len(versions) == 1 else None


def version_tuple() -> tuple | None:
    """Stable major.minor for the informational floor; unknown stays unknown."""
    parsed = _release_version(version())
    return parsed[:2] if parsed is not None else None


def _rule_version_probe() -> Callable[[], str | None]:
    """One positive cache entry for one rule sweep, tied to its pinned binary."""
    cache = VersionProbeCache()

    def installed() -> str | None:
        return cache.get(version, _spatch_path)

    return installed


def meets_min_version() -> bool:
    """True iff an installed spatch is at least ``MIN_SPATCH_VERSION``.
    False when spatch is absent or its version can't be determined."""
    vt = version_tuple()
    return vt is not None and vt >= MIN_SPATCH_VERSION


def run_rule(
    target: Path,
    rule: Path,
    *,
    include_dirs: list[Path] | None = None,
    no_includes: bool = False,
    timeout: int = 300,
    env: dict[str, str] | None = None,
    defines: dict[str, str] | None = None,
    subprocess_runner=None,
    allow_scripting: bool = False,
    tree_files: set[str] | None = None,
    file_set: list[Path] | None = None,
    jobs: int = 0,
    _installed_version: Callable[[], str | None] | None = None,
) -> SpatchResult:
    """Run a single Coccinelle rule against a target.

    Args:
        target: File or directory to scan.
        rule: Path to .cocci rule file.
        include_dirs: Extra -I directories for header resolution.
        no_includes: Pass --no-includes (recommended for untrusted targets).
        timeout: Per-rule timeout in seconds.
        env: Subprocess environment (use get_safe_env() for untrusted targets).
        defines: Virtual identifier bindings passed as -D key=value.
        subprocess_runner: Optional callable replacing the default sandboxed
            runner. Must accept the same kwargs (capture_output, text,
            timeout, env, input) and return an object with
            returncode/stdout/stderr. Defaults to ``_sandboxed_run``
            (core.sandbox with network blocked). Callers that need a
            different isolation posture pass their own wrapper; tests
            pass stubs.
        allow_scripting: When False (default), a rule declaring an SmPL
            scripting construct (``@script:`` / ``@initialize:`` /
            ``@finalize:`` header, or a ``script:``-constraint) is
            refused with a structured error before any tempfile write or
            spatch invocation — those constructs execute code inside
            spatch. A rule carrying its own ``COCCIRESULT`` marker text
            is refused the same way: the nonce rewrite would otherwise
            mint the rule's emit site into accepted match evidence.
            Pass True only for in-repo, code-trust rules
            (engine/coccinelle shipped rules, cocci_flow templates).
            RAPTOR's own injected reporting harness is added after these
            gates and is exempt by construction.
        tree_files: Pre-enumerated C/H file walk of a directory target
            (see ``_collect_files_examined``). Multi-rule callers pass
            the same set for every rule so the loop-invariant tree walk
            happens once per run instead of once per rule.
        file_set: Explicit list of source files handed to ONE spatch
            invocation (one fork, one sandbox) instead of the target
            path. ``target`` must then be the directory that contains
            them, which the sandbox shows. Entries are made absolute
            relative to the caller's current directory. Match attribution
            uses that argv spelling. Reported input parse errors
            make coverage incomplete even when spatch exits zero;
            partial matches remain available. With no reported parse
            or output errors, quiet members are attributed from argv,
            not the match set. This is not an independent complete-parse
            witness. Split the combined result per
            file with :func:`demux_result_by_file`. An empty list is a
            no-op success (never a whole-tree ``--dir`` fallback).
        jobs: When > 1 and scanning in ``--dir`` mode, pass
            ``--jobs N`` so spatch parallelises internally (parmap).
            Requires ``--tmp-dir`` pointed into the writable scratch:
            parmap writes per-worker stdout/stderr redirect files into
            its tmp dir. The runner wires the tmp dir automatically.
            Ignored (with a warning)
            when ``file_set`` is given or the target is a single file:
            spatch's parmap only engages in ``--dir`` mode — an
            explicit file list runs serially regardless of ``--jobs``
            (measured on spatch 1.3), so silently accepting the flag
            there would misreport the concurrency actually applied.

    Returns:
        SpatchResult with matches parsed from COCCIRESULT lines.
    """
    rule = Path(rule).resolve()
    target = Path(target).absolute()
    rule_name = rule.stem

    if not is_available():
        return SpatchResult(
            rule=rule_name, rule_path=str(rule),
            errors=["spatch is not installed (coccinelle package not found on PATH)"],
            returncode=-1,
        )

    if not rule.exists():
        return SpatchResult(
            rule=rule_name, rule_path=str(rule),
            errors=[f"Rule file not found: {rule}"],
            returncode=-1,
        )

    # The shared reader checks regularity and the byte cap on the opened
    # descriptor, then bounds the read even if the file grows afterward.
    try:
        rule_text = read_text_gated(rule, _RULE_MAX_BYTES, encoding="utf-8")
    except ReadBudgetExceededError:
        return SpatchResult(
            rule=rule_name, rule_path=str(rule),
            errors=[f"Rule file exceeds {_RULE_MAX_BYTES}-byte cap"],
            returncode=-1,
        )
    except (OSError, ValueError) as e:
        return SpatchResult(
            rule=rule_name, rule_path=str(rule),
            errors=[f"Rule file unreadable (must be UTF-8 text): {e}"],
            returncode=-1,
        )

    refusal = rule_version_refusal(rule_text, _installed_version or version)
    if refusal:
        return SpatchResult(
            rule=rule_name, rule_path=str(rule), errors=[refusal], returncode=-1,
        )

    # Scripting gate — refuse before any tempfile write or spatch
    # invocation. See contains_script_block / allow_scripting docs.
    bare = rule_text
    if not allow_scripting:
        bare, refusal = rule_without_scripts(rule_text)
        if refusal:
            return SpatchResult(
                rule=rule_name, rule_path=str(rule),
                errors=[refusal],
                returncode=-1,
            )

    # Marker gate — an untrusted rule must never carry its own
    # COCCIRESULT emit site: the nonce rewrite below rewrites EVERY
    # marker in the text it executes, so a rule-supplied emit site
    # would be noncified into evidence the parser accepts (forged
    # matches minted as mechanical verdict) — the rule-side twin of
    # the hostile-source forgery the per-invocation nonce closes (see
    # _make_nonce). Refuse instead of noncifying; the injected harness
    # is appended AFTER this gate and is exempt by construction.
    if not allow_scripting and RESULT_PREFIX in rule_text:
        return SpatchResult(
            rule=rule_name, rule_path=str(rule),
            errors=[_RESULT_MARKER_REFUSAL],
            returncode=-1,
        )
    rule_text = bare

    if file_set is not None:
        # Member inputs are relative to the caller, before the child cwd changes.
        file_set = [Path(entry).absolute() for entry in file_set]
        if not target.is_dir():
            # The target is the include-resolution root (subprocess
            # cwd) in batch mode; a file target here is a caller bug
            # that would silently resolve headers from the wrong
            # directory — refuse rather than guess.
            return SpatchResult(
                rule=rule_name, rule_path=str(rule),
                errors=[
                    "file_set requires a directory target (the "
                    f"include-resolution root); got: {target}",
                ],
                returncode=-1,
            )
        if not file_set:
            # Empty batch is a no-op success. Falling through to the
            # positional-target branch would rescan the WHOLE tree in
            # --dir mode — a silent blast-radius surprise for a
            # caller that filtered its chunk down to nothing.
            return SpatchResult(
                rule=rule_name, rule_path=str(rule),
                returncode=0,
            )
        for entry in file_set:
            # Every entry must be a regular file: a DIRECTORY entry
            # makes spatch recurse (rc 0) — matches inside it demux
            # to keys that are not file_set members (dropped) while
            # the entry itself reads verified-silent, and a missing
            # entry's rc-255 whole-batch failure is a worse receipt
            # than a structured refusal naming the bad entry. Same
            # attribution-corruption rationale as the file-target and
            # empty-set refusals above.
            try:
                entry_is_file = Path(entry).is_file()
            except OSError:
                entry_is_file = False
            if not entry_is_file:
                return SpatchResult(
                    rule=rule_name, rule_path=str(rule),
                    errors=[
                        "file_set entries must be regular files; "
                        f"not a regular file: {entry}",
                    ],
                    returncode=-1,
                )

    if jobs and jobs > 1 and (file_set is not None or target.is_file()):
        # parmap only engages in --dir mode: an explicit file list (or
        # a single positional file) runs serially no matter what
        # --jobs says (measured on spatch 1.3 — a 100-file list with
        # --jobs 16 ran at single-lane speed). Passing the flag anyway
        # would make the caller believe N-way concurrency was applied.
        logger.warning(
            "coccinelle: --jobs ignored (spatch parallelises only in "
            "--dir mode; explicit file lists run serially)"
        )
        jobs = 0

    # Documentation and C string patterns mentioning Python scripts do not
    # provide reporting code; inspect the same lexer view as the script gate.
    needs_harness = (RESULT_PREFIX not in rule_text
                     and "script:python" not in _lexical_scan(rule_text)[0])

    # Per-invocation evidence nonce (see _make_nonce): every emit site
    # — the rule's own scripting blocks and our injected harness — is
    # rewritten from ``COCCIRESULT:`` to ``COCCIRESULT-<nonce>:``; the
    # parser accepts only the nonced marker.
    nonce = _make_nonce()
    exec_text = rule_text
    reporting_unavailable = False
    if needs_harness:
        exec_text = _inject_harness(rule_text, rule_name)
        reporting_unavailable = exec_text == rule_text
    exec_text = exec_text.replace(RESULT_PREFIX, _nonced_prefix(nonce))

    run_env = dict(env) if env is not None else RaptorConfig.get_safe_env()
    # Private scratch for spatch's own temp files. spatch materialises
    # per-file working copies (cocci-output-*, cocci_small_output-*)
    # in the temp dir and only removes them on clean exit — a timeout
    # kill or spatch crash strands them (observed: ~200 files from one
    # interrupted sweep). It honours TMPDIR, so scratch_dir points each
    # invocation at its own dir (TMPDIR exported into run_env) and
    # removes it on exit — including whatever a killed spatch left.
    # The scratch dir doubles as the default runner's sandbox
    # ``output=``, the one writable surface the mount-ns view
    # bind-mounts — everything spatch must read or write outside the
    # target tree has to live in it. Accepted residual: the bind
    # serves the scratch at its ORIGINAL absolute path, so its
    # framework-named leaf (and, under the launcher, its branded
    # session ancestors) become visible inside the child's mount view
    # even though the env scrub keeps the name out of the child env —
    # a fingerprint tell to a compromised spatch, not a containment
    # loss. spatch input is operator-trusted rules, and a neutral bind
    # location would need new mount plumbing.
    with scratch_dir("raptor-cocci-tmp-", env=run_env) as spatch_scratch:
        _own_environment(run_env, spatch_scratch)
        # The (possibly harnessed / nonce-substituted) rule text has
        # to reach spatch via a real file path. ``--sp-file -``
        # (stdin) does not work on spatch 1.3 (the build on every
        # host we ship to) — each spelling errors with either
        # ``Sys_error("-: No such file or directory")`` or
        # "unexpected code before the first rule". Always materialise
        # into the scratch dir: the ORIGINAL rule path (in-repo rules
        # dir) is not part of the sandbox's mount view, so handing it
        # to a confined spatch would fail file-not-found.
        try:
            fd, tmp_name = tempfile.mkstemp(
                suffix=".cocci", prefix="raptor-cocci-",
                dir=str(spatch_scratch))
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(exec_text)
            folder_operand = (_folder_operand(target, spatch_scratch)
                              if target.is_dir() and not file_set else "")
        except OSError as e:
            # Fail closed: running the ORIGINAL file would emit
            # plain (un-nonced) markers that the parser must reject,
            # so the run could only ever report false silence.
            # Pre-nonce this fell back to the un-harnessed rule; now
            # an unwritable scratch is a structured error instead.
            return SpatchResult(
                rule=rule_name, rule_path=str(rule),
                errors=[
                    "failed to materialise nonce-marked rule file: "
                    f"{e}",
                ],
                returncode=-1,
            )
        sp_file_path = Path(tmp_name)
        cmd = [_spatch_path() or _SPATCH_BIN, "--sp-file", str(sp_file_path)]

        if file_set:
            # Explicit multi-file batch: one spatch invocation, one
            # sandbox, per-file match attribution via the position
            # metavariable's file field (spatch echoes the argv
            # spelling).
            cmd.extend(str(f) for f in file_set)
        elif folder_operand:
            cmd.extend(["--dir", folder_operand])
        else:
            cmd.append(str(target))

        if jobs and jobs > 1:
            # Only reachable in --dir mode (file-list / single-file
            # jobs was zeroed above). --tmp-dir MUST live in the
            # writable scratch: parmap writes per-worker stdout/stderr
            # redirect files into its tmp dir.
            parmap_tmp = spatch_scratch / "parmap"
            try:
                parmap_tmp.mkdir(parents=True, exist_ok=True)
            except OSError as e:
                return SpatchResult(
                    rule=rule_name, rule_path=str(rule),
                    errors=[f"failed to create parmap tmp dir: {e}"],
                    returncode=-1,
                )
            cmd.extend(["--jobs", str(jobs), "--tmp-dir", str(parmap_tmp)])

        if no_includes:
            cmd.append("--no-includes")
        source_folder = _source_folder(target)
        # spatch starts elsewhere, so a relative folder is made absolute.
        include_dirs = [(source_folder or target) / d for d in include_dirs or []]
        for d in include_dirs:
            cmd.extend(["-I", str(d)])

        cmd.extend(_REPORTING_OPTIONS)
        if file_set and len(file_set) > 1:
            cmd.extend(_FILE_LIST_OPTIONS)

        if defines:
            for k, v in defines.items():
                cmd.extend(["-D", f"{k}={v}"])

        start = time.monotonic()
        runner = _confined_default_runner(
            subprocess_runner, shown_source(target), spatch_scratch, include_dirs)
        try:
            proc = runner(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=run_env,
                cwd=str(spatch_scratch),
            )
        except subprocess.TimeoutExpired as exc:
            # Capture partial output before giving up. spatch on
            # large repos sometimes runs past the timeout AFTER
            # producing partial results — pre-fix we threw away
            # everything (returned only "Timeout" error). Now we
            # parse whatever it managed to emit before the timeout
            # so operators see those matches in the report
            # alongside the timeout warning.
            partial_stdout = exc.stdout if isinstance(exc.stdout, str) else (
                exc.stdout.decode("utf-8", errors="replace") if exc.stdout else ""
            )
            partial_stderr = exc.stderr if isinstance(exc.stderr, str) else (
                exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
            )
            errors = [f"Timeout after {timeout}s (partial output captured)"]
            partial_matches = _dedup_matches(
                _parse_results(partial_stdout, rule_name, nonce=nonce, diagnostics=errors)
                + _parse_results(partial_stderr, rule_name, nonce=nonce, diagnostics=errors)
            )
            partial_matches = _in_folder(partial_matches, target, folder_operand)
            _sort_parallel_matches(partial_matches, jobs)
            return SpatchResult(
                rule=rule_name, rule_path=str(rule),
                matches=partial_matches,
                files_unfinished=sorted({m.file for m in partial_matches}),
                errors=errors,
                # Wall time actually spent before the kill — leaving
                # the default 0 misread the SLOWEST invocations as
                # instantaneous in timing reports.
                elapsed_ms=int((time.monotonic() - start) * 1000),
                returncode=-1,
                forged_markers=_warn_forged_markers(
                    partial_stdout, partial_stderr,
                    nonce=nonce, rule_name=rule_name, target=target,
                ),
            )
        except OSError as e:
            return SpatchResult(
                rule=rule_name, rule_path=str(rule),
                errors=[str(e)],
                returncode=-1,
            )
        elapsed = int((time.monotonic() - start) * 1000)

        errors = [_real_names(error, target, folder_operand)
                  for error in _parse_errors(proc.stderr)]
        lost = _lost_output(proc, single_file=target.is_file())
        errors += lost
        matches = _dedup_matches(
            _parse_results(proc.stdout, rule_name, nonce=nonce, diagnostics=errors)
            + _parse_results(proc.stderr, rule_name, nonce=nonce, diagnostics=errors)
        )
        matches = _in_folder(matches, target, folder_operand)
        _sort_parallel_matches(matches, jobs)

        # Engine failure must never read as verified silence: a
        # nonzero exit whose stderr matches none of the known
        # error patterns (segfault, OCaml fatal-error variants,
        # sandbox kill, a parametric rule's "No rules apply")
        # previously yielded errors=[] and a full files_examined —
        # coverage and refutation consumers then read the crashed
        # sweep as examined-clean. Mirror the semgrep runner:
        # synthesise an error from the returncode + stderr tail so
        # every caller inherits the error-vs-refuted distinction.
        if proc.returncode != 0 and not errors:
            stderr_tail = _real_names(
                escape_nonprintable((proc.stderr or "").strip()[-500:], preserve_newlines=True),
                target, folder_operand)
            errors.append(
                f"spatch exited with code {proc.returncode}"
                + (f": {stderr_tail}" if stderr_tail else "")
            )

        if reporting_unavailable:
            errors.append("Structured Coccinelle result reporting unavailable for this rule")

        matched = {m.file for m in matches}
        files_unfinished: list[str] = []
        # Reported parse failures or output loss can leave a zero-exit
        # run incomplete. Withhold quiet coverage and keep authentic
        # partial matches, as on the timeout path.
        if proc.returncode == 0 and not errors:
            if file_set:
                # Attribute quiet members from argv only after the
                # reported parse/output error checks above. A match
                # set alone cannot witness a complete parse.
                files_examined = sorted(str(f) for f in file_set)
            else:
                try:
                    files_examined = _collect_files_examined(
                        target, {m.file for m in matches}, tree_files=tree_files,
                        no_includes=no_includes,
                    )
                    if target.is_dir():
                        hidden, error = _hidden_by_name(
                            target, files_examined, {m.file for m in matches})
                        if hidden:
                            errors.append(error)
                            files_examined = [f for f in files_examined if f not in hidden]
                except OSError as exc:
                    errors.append(_source_inventory_error(exc))
                    files_examined = sorted({m.file for m in matches})
        else:
            # A file with a match may hold more that spatch did not reach.
            files_examined = []
            if (proc.returncode == 0 and not lost
                    and all(error.startswith(_NOT_EXAMINED) for error in errors)):
                files_examined = _finished_files(
                    proc.stderr, matched, target, folder_operand)
            files_unfinished = sorted(matched.difference(files_examined))

        return SpatchResult(
            rule=rule_name,
            rule_path=str(rule),
            matches=matches,
            files_examined=files_examined,
            errors=errors,
            output_cut=bool(lost),
            files_unfinished=files_unfinished,
            elapsed_ms=elapsed,
            returncode=proc.returncode,
            forged_markers=_warn_forged_markers(
                proc.stdout, proc.stderr,
                nonce=nonce, rule_name=rule_name, target=target,
            ),
        )


def _lacks_defines(rule_path: Path, defines: dict[str, str] | None) -> bool:
    """True for a readable parametric rule whose bindings were not supplied."""
    try:
        text = read_text_gated(rule_path, _RULE_MAX_BYTES, encoding="utf-8")
    except (ReadBudgetExceededError, OSError, ValueError):
        return False  # run_rule reports the unreadable rule itself
    missing = required_defines(text) - set(defines or {})
    if missing:
        logger.info("Coccinelle rule %s needs %s; not part of this run",
                    rule_path.stem, ", ".join(sorted(missing)))
    return bool(missing)


def run_rules(
    target: Path,
    rules_dir: Path,
    *,
    include_dirs: list[Path] | None = None,
    no_includes: bool = False,
    timeout_per_rule: int = 300,
    env: dict[str, str] | None = None,
    defines: dict[str, str] | None = None,
    subprocess_runner=None,
    allow_scripting: bool = False,
    on_rule=None,
    exclude_rules: frozenset[str] = frozenset(),
    jobs: int = 0,
) -> list[SpatchResult]:
    """Run all .cocci rules in a directory against a target.

    ``allow_scripting`` is forwarded to run_rule — pass True only for
    in-repo, code-trust rule directories.

    ``on_rule`` is an optional progress callback invoked BEFORE each
    rule runs as ``on_rule(index, total, rule_stem)`` (0-based index,
    total rules in this directory). A single spatch invocation can run
    for minutes on large C targets; the callback lets callers emit
    operator-facing progress instead of going silent for the whole
    directory. Callback failures are swallowed — progress must never
    cost a scan.

    ``exclude_rules`` omits explicitly unconfigured rule stems.

    A rule that declares ``@requires-defines`` is omitted unless ``defines``
    binds every name: its caller supplies them, and spatch rejects the rule
    without them, which would mark the whole scan incomplete.

    ``jobs`` is forwarded to every run_rule invocation: when > 1 and
    the target is a directory, each spatch parallelises internally via
    parmap (see run_rule). The rules themselves still run one after
    another — per-rule SpatchResult isolation, timeout accounting, and
    result ordering are unchanged; only the wall-clock of each
    whole-tree pass shrinks.

    Returns one SpatchResult per executed rule, in filename order.
    """
    rules_dir = Path(rules_dir)
    if not rules_dir.is_dir():
        return []

    try:
        rule_paths = sorted(
            path for path in rules_dir.iterdir() if fnmatch.fnmatch(path.name, "*.cocci")
        )
    except OSError as exc:
        return [SpatchResult(
            rule="coccinelle", rule_path=str(rules_dir), returncode=-1,
            errors=[f"Coccinelle rules directory could not be enumerated: {type(exc).__name__}"],
        )]
    exclude_rules = exclude_rules | {
        path.stem for path in rule_paths if _lacks_defines(path, defines)
    }
    if not any(path.stem not in exclude_rules for path in rule_paths):
        return []

    if not is_available():
        return [
            SpatchResult(
                rule="coccinelle",
                errors=["spatch is not installed (coccinelle package not found on PATH)"],
                returncode=-1,
            )
        ]

    # The C/H tree walk is loop-invariant (the target doesn't change
    # between rules) — enumerate once here instead of once per rule:
    # N rules previously meant 2N full recursive globs of the target.
    target = Path(target).absolute()
    try:
        tree_files = _walk_c_h(target) if target.is_dir() else None
    except OSError as exc:
        return [SpatchResult(
            rule=path.stem, rule_path=str(path), returncode=-1,
            errors=[_source_inventory_error(exc)],
        ) for path in rule_paths if path.stem not in exclude_rules]

    results = []
    installed_version = _rule_version_probe()
    for idx, rule_path in enumerate(rule_paths):
        if rule_path.stem in exclude_rules:
            continue
        if on_rule is not None:
            try:
                on_rule(idx, len(rule_paths), rule_path.stem)
            except Exception:  # noqa: BLE001 — progress must never cost a scan
                logger.debug(
                    "on_rule progress callback failed", exc_info=True,
                )
        result = run_rule(
            target, rule_path,
            include_dirs=include_dirs,
            no_includes=no_includes,
            timeout=timeout_per_rule,
            env=env,
            defines=defines,
            subprocess_runner=subprocess_runner,
            allow_scripting=allow_scripting,
            tree_files=tree_files,
            jobs=jobs,
            _installed_version=installed_version,
        )
        results.append(result)

    return results


# Common explicit same-line rule headers. This is a conservative preflight,
# not a SmPL parser: unrecognised syntax retains native validation/fallback.
_NAMED_RULE_HEADER_RE = re.compile(
    r"^[ \t]*@[ \t]*(?:script[ \t]*:[ \t]*[A-Za-z_]\w*[ \t]+)?"
    r"([A-Za-z_]\w*)\b[^@\r\n]*@", re.MULTILINE | re.ASCII,
)
_HEADER_KEYWORDS = frozenset({
    "script", "initialize", "finalize", "depends", "exists", "forall", "disable", "virtual",
})


def _named_rule_headers(view: str) -> set[str]:
    """Names in an already masked lexical view; no source rewriting."""
    return {m[1] for m in _NAMED_RULE_HEADER_RE.finditer(view)
            if m[1] not in _HEADER_KEYWORDS}


def run_rules_batched(
    target: Path,
    rules: list[Path],
    *,
    include_dirs: list[Path] | None = None,
    no_includes: bool = False,
    timeout: int = 300,
    env: dict[str, str] | None = None,
    defines: dict[str, str] | None = None,
    subprocess_runner=None,
    allow_scripting: bool = False,
    tree_files: set[str] | None = None,
    _installed_version: Callable[[], str | None] | None = None,
) -> dict[str, SpatchResult]:
    """Run multiple .cocci rules in a single spatch invocation.

    Concatenates rule files into one temp file so spatch parses the C
    AST once.  Results are demultiplexed by the ``rule`` field in each
    COCCIRESULT line. Plain rules needing an injected reporter run individually
    through run_rule, which attempts harness injection and reports unavailable
    structured output. Callers running scripted rules must pass
    ``allow_scripting=True``. With the default False, any rule declaring
    a scripting block gets a structured refusal result (no execution);
    the remaining rules still run.

    ``include_dirs`` / ``no_includes`` / ``defines`` carry run_rule's
    semantics (extra ``-I`` dirs, ``--no-includes`` for untrusted
    targets, ``-D`` virtual bindings) — the batched path used to
    silently drop all three, so rules that needed them diverged
    between the batched and per-rule lanes.

    ``tree_files`` optionally supplies the same C/H inventory accepted by
    run_rule. Otherwise a directory inventory is created when needed and
    shared through batch splitting and individual retries within this call.
    It is never reused by a later call or mutated by coverage filtering.

    Returns a dict keyed by rule stem name → SpatchResult.
    Falls back to per-rule run_rule when only one rule is given or
    accepted rules have colliding result IDs (including file-stem
    aliases). Individual execution preserves attribution in that case.
    Rules with lifecycle scripts (initialize/finalize), or ambiguous
    lexical structure, execute individually to isolate their interpreter
    state. The remaining rules can still batch. A failed/timed-out batch
    retries its accepted rules individually with the original timeout/options;
    incomplete batch matches never stand in for those per-rule results.
    """
    target = Path(target).absolute()
    # Keep every explicitly requested path: missing rules need a refusal,
    # not silent removal from the batch's result set.
    rules = [Path(r).resolve() for r in rules]
    if not rules:
        return {}
    installed_version = _installed_version or _rule_version_probe()
    if len(rules) == 1:
        result = run_rule(
            target, rules[0],
            include_dirs=include_dirs,
            no_includes=no_includes,
            timeout=timeout,
            env=env, defines=defines,
            subprocess_runner=subprocess_runner,
            allow_scripting=allow_scripting,
            tree_files=tree_files,
            _installed_version=installed_version,
        )
        return {rules[0].stem: result}

    if not is_available():
        return {
            r.stem: SpatchResult(
                rule=r.stem, rule_path=str(r),
                errors=["spatch is not installed"],
                returncode=-1,
            )
            for r in rules
        }

    inventory_error: str | None = None

    def target_inventory() -> set[str] | None:
        nonlocal tree_files, inventory_error
        if tree_files is None:
            try:
                if target.is_dir():
                    tree_files = _walk_c_h(target)
            except OSError as exc:
                tree_files = set()
                inventory_error = _source_inventory_error(exc)
        return tree_files

    parts = []
    rule_stems = []
    batched_rules = []
    refused: dict[str, SpatchResult] = {}
    alias_of: dict[str, str] = {}
    colliding_ids: set[str] = set()
    isolated_stems: set[str] = set()
    header_owner: dict[str, str] = {}
    colliding_headers: set[str] = set()
    for r in rules:
        # Use the same descriptor-bound cap and regular-file check as the
        # single-rule lane; a refused rule must not discard its siblings.
        try:
            text = read_text_gated(r, _RULE_MAX_BYTES, encoding="utf-8")
        except ReadBudgetExceededError:
            refused[r.stem] = SpatchResult(
                rule=r.stem, rule_path=str(r),
                errors=[f"Rule file exceeds {_RULE_MAX_BYTES}-byte cap"],
                returncode=-1,
            )
            continue
        except (OSError, ValueError) as e:
            refused[r.stem] = SpatchResult(
                rule=r.stem, rule_path=str(r),
                errors=[f"Rule file unreadable (must be UTF-8 text): {e}"],
                returncode=-1,
            )
            continue
        refusal = rule_version_refusal(text, installed_version)
        if refusal:
            refused[r.stem] = SpatchResult(
                rule=r.stem, rule_path=str(r), errors=[refusal], returncode=-1,
            )
            continue
        # Scripting + marker gates — same policy as run_rule, applied
        # before the batch tempfile is written. Refused rules never
        # reach spatch (and never reach the batch nonce rewrite).
        bare = text
        if not allow_scripting:
            bare, refusal = rule_without_scripts(text)
            if refusal:
                refused[r.stem] = SpatchResult(
                    rule=r.stem, rule_path=str(r),
                    errors=[refusal],
                    returncode=-1,
                )
                continue
        if not allow_scripting and RESULT_PREFIX in text:
            refused[r.stem] = SpatchResult(
                rule=r.stem, rule_path=str(r),
                errors=[_RESULT_MARKER_REFUSAL],
                returncode=-1,
            )
            continue
        text = bare
        view, ambiguous = _lexical_scan(text)
        needs_reporter = RESULT_PREFIX not in text and "script:python" not in view
        if ambiguous or _LIFECYCLE_BLOCK_RE.search(view) or needs_reporter:
            isolated_stems.add(r.stem)
        else:
            # SmPL rule names share a namespace across concatenated files.
            # Distinct result IDs do not make duplicate declarations valid.
            # Keep both owners separate, preserving each original rule text.
            for name in _named_rule_headers(view):
                prior = header_owner.setdefault(name, r.stem)
                if prior != r.stem:
                    isolated_stems.update((prior, r.stem))
                    colliding_headers.add(name)
        parts.append(f"// --- begin {r.stem} ---\n{text}\n")
        rule_stems.append(r.stem)
        batched_rules.append(r)
        # Alias map for the demux: several shipped rule files emit
        # 'rule' ids that differ from their file stem (e.g.
        # va_arg_mismatch.cocci emits only va_arg_promoted_type*,
        # double_close.cocci's second leg emits double_fclose).
        # Pre-fix the demux keyed on stems only and silently dropped
        # every alias emission — 100% of some rules' output.
        # File stems are routing aliases too: a literal emitted ID
        # must not steal another file's implicit stem attribution.
        for emitted in _emitted_rule_ids(text) | {r.stem}:
            prior = alias_of.setdefault(emitted, r.stem)
            if prior != r.stem:
                colliding_ids.add(emitted)

    if not rule_stems:
        return refused

    def _individual_results(selected: list[Path]) -> dict[str, SpatchResult]:
        return {
            r.stem: _record_inventory_error(run_rule(
                target, r,
                include_dirs=include_dirs,
                no_includes=no_includes,
                timeout=timeout,
                env=env, defines=defines,
                subprocess_runner=subprocess_runner,
                allow_scripting=allow_scripting,
                tree_files=target_inventory(),
                _installed_version=installed_version,
            ), inventory_error)
            for r in selected
        }

    if colliding_ids:
        # A nonce proves that a batch emitted the record, not WHICH
        # rule emitted it. Once IDs overlap, demultiplexing cannot
        # recover ownership. Preserve each rule's own matches/errors
        # with isolated runs; never combine this ambiguous batch.
        logger.warning(
            "Coccinelle batch has colliding result IDs %r — running "
            "accepted rules individually to preserve attribution",
            sorted(colliding_ids),
        )
        out = _individual_results(batched_rules)
        out.update(refused)
        return out

    if colliding_headers:
        logger.info("Coccinelle: separating rules with %d repeated named headers",
                    len(colliding_headers))

    if isolated_stems:
        out = {}
        # Keep invocation groups in input order. Only contiguous runs
        # without lifecycle state share a process.
        for isolated, group in groupby(
            batched_rules, key=lambda r: r.stem in isolated_stems,
        ):
            selected = list(group)
            if isolated:
                out.update(_individual_results(selected))
            else:
                grouped = run_rules_batched(
                    target, selected,
                    include_dirs=include_dirs, no_includes=no_includes,
                    timeout=timeout, env=env, defines=defines,
                    subprocess_runner=subprocess_runner,
                    allow_scripting=allow_scripting,
                    tree_files=target_inventory(),
                    _installed_version=installed_version,
                )
                out.update({
                    stem: _record_inventory_error(result, inventory_error)
                    for stem, result in grouped.items()
                })
        out.update(refused)
        return {r.stem: out[r.stem] for r in rules if r.stem in out}

    # Same per-invocation evidence nonce as run_rule (see _make_nonce):
    # one nonce covers the whole batch invocation.
    nonce = _make_nonce()
    combined = "\n".join(parts).replace(RESULT_PREFIX, _nonced_prefix(nonce))

    target = Path(target).absolute()
    run_env = dict(env) if env is not None else RaptorConfig.get_safe_env()
    # Same private-TMPDIR scratch as run_rule — see the comment there.
    # The batch rule file is materialised inside it for the same
    # reason as run_rule's: the scratch dir is the sandbox's writable
    # ``output=`` surface, the one place the confined spatch can read
    # it from.
    with scratch_dir("raptor-cocci-tmp-", env=run_env) as spatch_scratch:
        _own_environment(run_env, spatch_scratch)
        try:
            fd, tmp_name = tempfile.mkstemp(
                suffix=".cocci", prefix="raptor-cocci-batch-",
                dir=str(spatch_scratch),
            )
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(combined)
            folder_operand = _folder_operand(target, spatch_scratch) if target.is_dir() else ""
            tmp_path = Path(tmp_name)
        except OSError:
            out = {
                s: SpatchResult(
                    rule=s, errors=["failed to write batch file"],
                    returncode=-1,
                )
                for s in rule_stems
            }
            out.update(refused)
            return out

        cmd = [_spatch_path() or _SPATCH_BIN, "--sp-file", str(tmp_path)]
        if folder_operand:
            cmd.extend(["--dir", folder_operand])
        else:
            cmd.append(str(target))
        if no_includes:
            cmd.append("--no-includes")
        source_folder = _source_folder(target)
        # spatch starts elsewhere, so a relative folder is made absolute.
        include_dirs = [(source_folder or target) / d for d in include_dirs or []]
        for d in include_dirs:
            cmd.extend(["-I", str(d)])
        cmd.extend(_REPORTING_OPTIONS)
        if defines:
            for k, v in defines.items():
                cmd.extend(["-D", f"{k}={v}"])

        runner = _confined_default_runner(
            subprocess_runner, shown_source(target), spatch_scratch, include_dirs)

        start = time.monotonic()
        try:
            proc = runner(
                cmd, capture_output=True, text=True,
                timeout=timeout, env=run_env,
                cwd=str(spatch_scratch),
            )
        except subprocess.TimeoutExpired as exc:
            partial_stdout = exc.stdout if isinstance(
                exc.stdout, str,
            ) else (
                exc.stdout.decode("utf-8", errors="replace")
                if exc.stdout else ""
            )
            partial_stderr = exc.stderr if isinstance(
                exc.stderr, str,
            ) else (
                exc.stderr.decode("utf-8", errors="replace")
                if exc.stderr else ""
            )
            # Keep the forgery warning from the abandoned batch, but do
            # not adopt its incomplete matches or examined-file claims.
            _warn_forged_markers(
                partial_stdout, partial_stderr,
                nonce=nonce, rule_name="batch", target=target,
            )
            logger.warning(
                "Coccinelle batch timed out after %ss — retrying %d "
                "accepted rules individually with the same per-rule timeout",
                timeout, len(batched_rules),
            )
            out = _individual_results(batched_rules)
            out.update(refused)
            return out
        except OSError as e:
            out = {
                s: SpatchResult(
                    rule=s, errors=[str(e)], returncode=-1,
                )
                for s in rule_stems
            }
            out.update(refused)
            return out

        elapsed = int((time.monotonic() - start) * 1000)
        errors = [_real_names(error, target, folder_operand)
                  for error in _parse_errors(proc.stderr)]
        errors += _lost_output(proc, single_file=target.is_file())
        all_matches = _dedup_matches(
            _parse_results(proc.stdout, "batch", nonce=nonce, diagnostics=errors)
            + _parse_results(proc.stderr, "batch", nonce=nonce, diagnostics=errors),
        )
        all_matches = _in_folder(all_matches, target, folder_operand)
        forged = _warn_forged_markers(
            proc.stdout, proc.stderr,
            nonce=nonce, rule_name="batch", target=target,
        )

        by_rule = _demux_batch_matches(all_matches, rule_stems, alias_of, diagnostics=errors)

        # Match run_rule's result contract: files_examined is
        # populated (one shared tree walk for the whole batch —
        # coverage consumers previously read zero files from the
        # batch path), and every SpatchResult gets its OWN errors
        # list — passing one shared list object meant a consumer
        # mutating one result's errors silently edited all of them.
        #
        # Engine failure must never read as verified silence — the
        # same rc-synthesis run_rule applies: a nonzero batch exit
        # whose stderr matches no known error pattern previously
        # yielded errors=[] with the full tree in files_examined, so
        # coverage/refutation consumers read a crashed sweep as
        # examined-clean.
        if proc.returncode != 0 and not errors:
            stderr_tail = _real_names(
                escape_nonprintable((proc.stderr or "").strip()[-500:], preserve_newlines=True),
                target, folder_operand)
            errors.append(
                f"spatch exited with code {proc.returncode}"
                + (f": {stderr_tail}" if stderr_tail else "")
            )
        if proc.returncode != 0 or errors:
            logger.warning(
                "Coccinelle batch failed (exit %s) — retrying %d "
                "accepted rules individually to preserve per-rule results; "
                "first diagnostic: %s",
                proc.returncode, len(batched_rules),
                escape_nonprintable(errors[0][:200]),
            )
            out = _individual_results(batched_rules)
            out.update(refused)
            return out
        try:
            batch_examined = _collect_files_examined(
                target, {m.file for m in all_matches},
                no_includes=no_includes, tree_files=target_inventory(),
            )
            if target.is_dir():
                hidden, error = _hidden_by_name(
                    target, batch_examined, {m.file for m in all_matches})
                if hidden:
                    errors.append(error)
                    batch_examined = [f for f in batch_examined if f not in hidden]
        except OSError as exc:
            inventory_error = _source_inventory_error(exc)
            batch_examined = []
        out = {
            s: _record_inventory_error(SpatchResult(
                rule=s, rule_path=str(r),
                matches=by_rule.get(s, []),
                files_examined=list(batch_examined),
                errors=list(errors),
                elapsed_ms=elapsed,
                returncode=proc.returncode,
                forged_markers=forged,
            ), inventory_error)
            for s, r in zip(rule_stems, batched_rules)
        }
        out.update(refused)
        return out


def _demux_batch_matches(
    all_matches: list[SpatchMatch],
    rule_stems: list[str],
    alias_of: dict[str, str],
    *, diagnostics: list[str] | None = None,
) -> dict[str, list[SpatchMatch]]:
    """Attribute batch matches to their emitting rule file.

    ``alias_of`` maps every emitted rule id (scanned from the rule
    text) plus each file stem to the owning stem. An id that maps to
    no batched rule is logged loudly — never silently dropped: with
    the evidence nonce in place any parsed match came from a batched
    rule's own scripting, so an unattributable id means the alias
    scan missed an emission shape and needs fixing.
    """
    by_rule: dict[str, list[SpatchMatch]] = {s: [] for s in rule_stems}
    unassigned = 0
    for m in all_matches:
        stem = alias_of.get(m.rule)
        if stem is None or stem not in by_rule:
            unassigned += 1
            logger.warning(
                "batched COCCIRESULT rule id %r not attributable to "
                "any batched rule file (stems: %s) — match at %s:%s "
                "dropped from per-rule results",
                m.rule, ", ".join(sorted(by_rule)), m.file, m.line,
            )
            continue
        by_rule[stem].append(m)
    if unassigned and diagnostics is not None:
        diagnostics.append(f"Coccinelle batch has {unassigned} match(es) with unassigned rule identities")
    return by_rule


def _sort_parallel_matches(matches: list[SpatchMatch], jobs: int) -> None:
    """Restore a stable match order after a ``--jobs`` run.

    spatch's parmap workers interleave their COCCIRESULT lines
    nondeterministically, so two identical ``--jobs N`` runs emit the
    same match SET in different orders — which would flow through to
    SARIF ``results[]`` ordering and break diff-based or golden-file
    consumers. Serial runs keep spatch's native (input-file) order
    untouched: it is already deterministic and downstream consumers
    pin it.
    """
    if jobs and jobs > 1:
        # The full dedup key: anything less (e.g. omitting message)
        # leaves same-position multi-message matches ordered by the
        # nondeterministic interleave sort stability preserves.
        matches.sort(key=lambda m: (m.file, m.line, m.column,
                                    m.line_end, m.column_end,
                                    m.rule, m.message))


def _dedup_matches(matches: list[SpatchMatch]) -> list[SpatchMatch]:
    """Remove duplicate matches (same file+full source span+rule+message),
    preserving order.

    The ``message`` field MUST be part of the key. Multi-rule cocci
    files (PR-4 function_inventory, source_intel multi-message rules)
    legitimately emit multiple distinct messages at the same
    (file, line) — for example ``def:foo`` and ``call:bar`` both
    landing at line 1 of a one-line function definition that also
    contains a call. Dropping `message` from the key would silently
    coalesce these into a single match, losing the per-message
    information. End positions are equally significant: two match extents
    starting at the same token must not collapse into an arbitrary span.
    """
    seen: set = set()
    result = []
    for m in matches:
        key = (m.file, m.line, m.column, m.line_end, m.column_end, m.rule, m.message)
        if key not in seen:
            seen.add(key)
            result.append(m)
    return result


def _source_inventory_error(exc: OSError) -> str:
    return f"Coccinelle source inventory unavailable: {type(exc).__name__}"


def _record_inventory_error(result: SpatchResult, error: str | None) -> SpatchResult:
    if error:
        if error not in result.errors:
            result.errors.append(error)
        result.files_examined = sorted({match.file for match in result.matches})
    return result


def _walk_c_h(target: Path) -> set[str]:
    """One recursive enumeration of the target's C source surface.

    Both .c and .h — with includes enabled, spatch examines
    preprocessed translation units which pull headers in via
    #include expansion, and operators tracking "did the rule examine
    this header?" need .h in the list. Under ``--no-includes`` the
    headers are NEVER parsed; ``_collect_files_examined`` filters
    them back out so the claim tracks what spatch actually saw.
    """
    files: set[str] = set()
    for path in target.rglob("*"):
        if not path.name.endswith((".c", ".h")):
            continue
        try:
            # In a folder spatch leaves out every link. A linked header can
            # still be read through an #include.
            if path.name.endswith(".c") and path.is_symlink():
                continue
            if path.is_file():
                files.add(str(path))
        except OSError as exc:
            # Older supported Python versions can raise for inaccessible
            # metadata. An unverifiable entry cannot establish file coverage.
            logger.debug("Coccinelle source inventory skipped an entry: %s", type(exc).__name__)
    return files


def _collect_files_examined(
    target: Path,
    match_files: set,
    *,
    tree_files: set[str] | None = None,
    no_includes: bool = False,
) -> list[str]:
    """Build files_examined from the target path plus any match files.

    spatch has no machine-readable log of which files it processed,
    so we approximate: for a single file target we know exactly; for
    a directory we enumerate *.c, plus *.h only when includes are
    enabled (header coverage is then approximate — only headers a
    scanned TU actually #includes were seen). Under ``no_includes``
    — exactly what the prereqs sweep and the untrusted-target
    recommendation use — spatch never opens a header, so listing
    ``*.h`` claimed verified silence for files the run was
    structurally blind to, and ``to_coverage_record`` propagated the
    over-claim into coverage-coccinelle.json.

    ``tree_files``: pre-enumerated directory walk to reuse. The walk is
    loop-invariant across the rules of one run, so multi-rule callers
    (run_rules) enumerate once and pass it in — per-rule re-walks cost
    minutes of stat traffic on kernel-scale targets.
    """
    if target.is_file():
        examined = {str(target)} | match_files
    elif target.is_dir():
        walked = tree_files if tree_files is not None else _walk_c_h(target)
        if no_includes:
            walked = {f for f in walked if not f.endswith(".h")}
        examined = walked | match_files
    else:
        examined = set(match_files)
    return sorted(examined)


def _inject_harness(rule_text: str, rule_name: str) -> str:
    """Wrap a plain SmPL rule with a Python reporting harness.

    Adds an @script:python block that emits COCCIRESULT JSON lines for
    each match. Binds the first position metavariable from the first
    named rule — only correct for single-rule SmPL files, so files
    with more than one distinct rule name are detected and returned
    un-harnessed (spatch still runs, just without COCCIRESULT
    structured output).

    If no position metavariable is found, returns the rule unchanged.
    The caller still executes it but discloses unavailable reporting.
    """
    # Reuse the lexer view so comment/string examples cannot supply a
    # position binding or masquerade as a second named rule.
    # `re.ASCII` so `\w` matches only ASCII identifiers. Pre-fix the
    # bare pattern admitted Unicode word chars (Cyrillic, Greek,
    # CJK, fullwidth letters) — and the captured pos_var is then
    # f-string-interpolated into the synthesised @script:python
    # harness AND used as a Python identifier in the harness's for-
    # loop. Python 3 accepts Unicode identifiers, but a hostile
    # rule file with a homoglyph pos_var could produce a harness
    # whose runtime identifier collides with a different rule
    # variable visually but not structurally. Stick to ASCII for
    # the harness-injected identifier; legitimate Coccinelle rules
    # use ASCII metavariable names per convention.
    view, ambiguous = _lexical_scan(rule_text)
    if ambiguous:
        return rule_text
    pos_match = re.search(r"\bposition\s+(\w+)", view, re.ASCII)
    if pos_match is None:
        return rule_text
    pos_var = pos_match.group(1)

    # ASCII-restricted via re.ASCII above, but the captured name
    # becomes a Python identifier inside the @script:python@ harness
    # below — it sits in scope alongside ``json``, ``sys``, ``int``,
    # ``_p``, ``_m`` etc. A hostile coccinelle rule could pick a
    # name that shadows a builtin (``int``, ``open``, ``__import__``)
    # or our own scratch vars and confuse the embedded interpreter.
    # Reject anything in the Python builtin/keyword namespace or
    # starting with a DUNDER (``__``); rule names that fail this
    # check skip harness injection (spatch still runs, just
    # without COCCIRESULT structured output).
    #
    # Pre-fix this rejected ALL underscore-prefixed names
    # (``startswith("_")`` was the first clause), which clobbered
    # legitimate C-style single-underscore positions like
    # ``position _pos``. Single-underscore now flows through —
    # only the Python-dunder pattern + the explicit
    # ``_COCCI_POS_VAR_DENY`` blocklist (``_p`` / ``_m`` etc.)
    # block injection.
    if pos_var.startswith("__") or pos_var in _COCCI_POS_VAR_DENY:
        return rule_text

    # Detect multi-rule .cocci files. Pre-fix the harness only
    # bound to the FIRST `@rule_name@` block, so:
    #   * If the position variable was declared in a LATER
    #     rule, spatch raised "unbound metavariable" for the
    #     harness reference.
    #   * If multiple rules each declared their own position
    #     vars, only the first one's matches were captured;
    #     the rest silently produced no COCCIRESULT output.
    # `re.findall(r"@(\w+)@", rule_text)` finds all named rule
    # headers. Multi-rule (>1 distinct name) returns the rule
    # text unchanged — spatch still runs (just without our
    # JSON harness), and the caller logs that structured
    # output was unavailable for this rule file. Better than
    # silently emitting partial / wrong data.
    # `re.ASCII` for the same identifier-scope reason as above —
    # rule names are Python identifiers in the harness.
    rule_names = re.findall(r"@[ \t]*(\w+)[ \t]*@", view, re.ASCII)
    if len(set(rule_names)) > 1:
        # Multi-rule file — harness injection isn't safe.
        # Caller handles the no-output case via spatch's
        # raw stdout.
        return rule_text
    if not rule_names:
        return rule_text
    rule_id = rule_names[0]

    safe_name = _SAFE_NAME_RE.sub("_", rule_name)
    # ``json.dumps(safe_name)`` produces a properly-quoted Python
    # string literal — including escapes for any backslashes or
    # double quotes that might end up in safe_name after a future
    # widening of _SAFE_NAME_RE. Pre-fix the f-string interpolated
    # safe_name BETWEEN double quotes; today's regex (``[A-Za-z0-9_-]``)
    # prevents quote/backslash chars but a single regex change
    # would let a hostile rule break out of the string literal.
    safe_name_repr = json.dumps(safe_name)

    harness = f"""

@script:python@
{pos_var} << {rule_id}.{pos_var};
@@

import json, sys
for _p in {pos_var}:
    _m = {{"file": _p.file, "line": int(_p.line), "col": int(_p.column), "line_end": int(_p.line_end), "col_end": int(_p.column_end), "rule": {safe_name_repr}}}
    sys.stderr.write("{RESULT_PREFIX}" + json.dumps(_m) + "\\n")
"""
    return rule_text + harness


def _output_lines(output: str) -> Iterable[str]:
    """Bound large multiline output without changing adapter operations.

    Small and sparse streams retain the direct C splitter; dense native
    streams use shared display-line iteration with bounded temporary lists.
    """
    if (type(output) is str and len(output) >= 16 * 1024
            and output.count("\n", 0, 16 * 1024) >= 32):
        return iter_splitlines(output)
    return output.splitlines()


def _parse_results(
    output: str, rule_name: str, nonce: str | None = None,
    *, diagnostics: list[str] | None = None,
) -> list[SpatchMatch]:
    """Parse COCCIRESULT lines from spatch stdout or stderr.

    When ``nonce`` is given (every runner invocation passes one), only
    lines carrying the per-invocation ``COCCIRESULT-<nonce>:`` marker
    are accepted — a bare ``COCCIRESULT:`` line (or one with a guessed
    nonce) planted in hostile source and re-emitted by spatch's diff
    output is NOT parseable evidence (U14-F2). ``nonce=None`` keeps
    the legacy plain-prefix parse for callers that post-process raw
    spatch output outside a runner invocation (unit tests). When supplied,
    ``diagnostics`` receives a count-only notice for unusable authenticated
    rows; raw malformed content is never copied into execution errors.
    """
    prefix = _nonced_prefix(nonce) if nonce else RESULT_PREFIX
    # Stripping a display line cannot create an absent literal prefix.
    if type(output) is str and type(prefix) is str and prefix not in output:
        return []
    matches = []
    malformed = 0
    for line in _output_lines(output):
        line = line.strip()
        if line.startswith(prefix):
            json_str = line[len(prefix):]
            try:
                d = json.loads(json_str)
            except (json.JSONDecodeError, ValueError, RecursionError):
                malformed += 1
                continue
            # Type-guard: spatch's @script:python harness always emits
            # an object, but a malformed rule (operator-supplied SmPL
            # that built the JSON literal incorrectly) could emit a
            # bare array, string, or null. `.setdefault` then crashed
            # with AttributeError, taking out the WHOLE result-parsing
            # loop for that invocation. Skip non-object payloads.
            if not isinstance(d, dict):
                malformed += 1
                continue
            d.setdefault("rule", rule_name)
            try:
                match = SpatchMatch.from_dict(d)
                # No path means no source match. Optional bad coordinates stay
                # unknown instead of costing this match or neighboring rows.
                if not match.file:
                    malformed += 1
                    continue
                if not match.rule:
                    match.rule = rule_name
                matches.append(match)
            except (TypeError, ValueError, KeyError, OverflowError):
                malformed += 1
                continue
    if malformed and diagnostics is not None:
        diagnostics.append(f"Coccinelle emitted {malformed} malformed structured result row(s)")
    return matches


def _forged_marker_lines(output: str, nonce: str) -> Iterator[str]:
    """COCCIRESULT-shaped lines that do NOT carry the invocation nonce.

    These are exactly the lines the pre-nonce parser would have
    accepted as verified matches: a repo-planted ``COCCIRESULT:{...}``
    surviving in an ``#if 0`` block, a #define continuation, or any
    context line spatch's diff output re-emits. Rejected from the
    match set by _parse_results; surfaced here as an attack signal.
    """
    prefix = _nonced_prefix(nonce)
    if type(output) is str and "COCCIRESULT" not in output:
        return
    for line in _output_lines(output):
        s = line.strip()
        if not s.startswith("COCCIRESULT"):
            continue
        if s.startswith(prefix):
            continue
        yield s[:200]


def _warn_forged_markers(
    stdout: str, stderr: str, *, nonce: str, rule_name: str, target: Path,
) -> int:
    """Count + log forged COCCIRESULT markers across both streams."""
    count = 0
    first = ""
    for marker in chain(_forged_marker_lines(stdout or "", nonce),
                        _forged_marker_lines(stderr or "", nonce)):
        count += 1
        if count == 1:
            first = sanitise_for_terminal(marker, max_len=200)
    if count:
        logger.warning(
            "COCCIRESULT forgery signal: %d marker line(s) without the "
            "per-invocation nonce rejected (rule %s, target %s) — "
            "likely hostile-source evidence-forgery attempt; first: %s",
            count, rule_name, target, first,
        )
    return count


_ERROR_PATTERNS = (
    "parse error", "semantic error", "fatal error", "syntax error",
    "unbound metavariable", "already tagged token", "metavariable not used",
)


#: In a folder spatch goes on after a file that it cannot open, or on which it
#: fails, and still ends with exit code 0.
_LEFT_OUT = ("Skipping unreadable file:", "EXN:")
_NOT_EXAMINED = "file not examined: "

#: spatch names the file of a parse error on the next line.
_IN_FILE = "= error in "
_MORE_INFO = "; set verbose_parsing for more info"


def _finished_files(stderr: str, matched: set[str], target: Path, operand: str) -> list[str]:
    """The files with a match that spatch finished, although it failed on others.

    spatch names each file on which it failed at the end of a line. When a line
    ends with no existing file, it may stand for any file, so none is returned.
    A file that spatch could not open has no match and needs no care here.

    Names are compared as they are, so lines end at a line feed only and keep
    their spaces. A name with a line break of any kind is never returned: its
    line may have been cut, and would then name another file.
    """
    failed: set[str] = set()
    for line in stderr.split("\n"):
        if not line.lstrip().startswith("EXN:"):
            continue
        if operand.startswith(_FOLDER_LINK):
            line = line.replace(_FOLDER_LINK, str(target))
        ends = (line[cut.end():] for cut in re.finditer(" in ", line))
        named = {os.path.abspath(end) for end in ends if os.path.lexists(end)}
        if not named:
            return []
        failed |= named
    above = str(target)
    return sorted(
        name for name in matched
        if os.path.abspath(name) not in failed
        and len(f"{name.removeprefix(above)}.".splitlines()) == 1)


def _lost_output(proc: Any, *, single_file: bool) -> list[str]:
    """An error when the sandbox kept only the start of spatch's output."""
    if not any(capture_truncated(proc)):
        return []
    advice = "review this file by hand" if single_file else "scan a smaller folder"
    return ["spatch printed more than RAPTOR can keep, so matches may be missing; "
            + advice]


def _parse_errors(stderr: str) -> list[str]:
    """Extract error messages from spatch stderr, ignoring info lines."""
    errors: list[str] = []
    unnamed = False  # The last line was a parse error that names no file.
    for line in _output_lines(stderr):
        line = line.strip()
        if unnamed and line.startswith(_IN_FILE):
            name = line.removeprefix(_IN_FILE).removesuffix(_MORE_INFO)
            errors[-1] += f" in {sanitise_for_terminal(name, max_len=500)}"
            unnamed = False
            continue
        unnamed = line == "parse error"
        if not line:
            continue
        if line.startswith("COCCIRESULT"):
            # Covers both the plain prefix and the per-invocation
            # nonced marker (COCCIRESULT-<nonce>:).
            continue
        if line.startswith("init_defs_builtins:"):
            continue
        if line.startswith("HANDLING:"):
            continue
        low = line.lower()
        if any(p in low for p in _ERROR_PATTERNS):
            errors.append(escape_nonprintable(line))
        elif line.startswith(_LEFT_OUT):
            errors.append(f"{_NOT_EXAMINED}{sanitise_for_terminal(line, max_len=500)}")
    return errors


def _hidden_by_name(
    folder: Path, files: Iterable[str], matched: set[str],
) -> tuple[set[str], str]:
    """Files below *folder* that spatch cannot have read, and the error for them.

    spatch reads its list of a folder's files line by line. A name with a line
    break falls apart there; when other files have the parts as their names,
    spatch does not even report it. The path of the folder itself does no harm,
    see _folder_operand.
    """
    above = str(folder)
    hidden = {name for name in files if "\n" in name.removeprefix(above)} - matched
    if not hidden:
        return hidden, ""
    names = ", ".join(sanitise_for_terminal(name, max_len=300) for name in sorted(hidden)[:3])
    more = f" and {len(hidden) - 3} more" if len(hidden) > 3 else ""
    return hidden, f"file not examined: line break in its name: {names}{more}"


# ---------------------------------------------------------------------------
# Multi-file batching: caps and per-file demultiplexing
# ---------------------------------------------------------------------------

# Files handed to one spatch invocation when a caller chunks a file
# list for batching. Trades fork/sandbox amortisation against blast
# radius, in both directions:
#   * Lower and the per-invocation overhead dominates again — at 25
#     files the sandboxed startup cost (~120-150 ms: namespace +
#     Landlock setup, rule materialisation, OCaml init) amortises to
#     ~5-6 ms/file; below ~8 files most of the batching win is gone.
#   * Higher and one batch failure or timeout throws away more files'
#     work (a failed batch propagates an error to EVERY member — see
#     demux_result_by_file), the batch timeout has to stretch further,
#     and argv length grows on deep trees.
BATCH_CHUNK_FILES = 25

# Headroom per additional batched file when scaling a single-file
# timeout to a chunk, and the cap on how far the scaled timeout may
# stretch. See derive_batch_timeout_s for the two-direction rationale.
_BATCH_PER_FILE_TIMEOUT_S = 10
_BATCH_TIMEOUT_CAP_FACTOR = 4


def derive_batch_workers(cpu_count: int | None = None) -> int:
    """Worker-pool width for running batched spatch invocations.

    Each spatch process is single-threaded, so a pool of concurrent
    batch invocations is what actually fans the sweep across cores.
    Derived, both directions:
      * Higher and the pool competes with everything else on the box —
        the audit orchestrator's LLM worker pool, joern's JVM, and the
        per-invocation sandbox setup serialise on kernel resources;
        beyond ~16 lanes the measured speedup on kernel-scale files
        plateaued while memory (each spatch peaks at ~50-200 MB on
        large TUs) kept climbing.
      * Lower and the parallel win evaporates: single-lane spatch on a
        63k-file tree is a >13 h/rule floor; even 2 lanes halves it.
    Above the two-worker floor, cpu//4 leaves headroom for the
    orchestrator and sandbox supervisors. The floor can exceed the CPU
    count on a one-CPU host: this width is a scheduling heuristic, not
    a hard CPU limit.
    """
    if cpu_count is None:
        cpu_count = os.cpu_count() or 1
    return min(16, max(2, cpu_count // 4))


def derive_batch_timeout_s(base_timeout_s: int, n_files: int) -> int:
    """Scale a single-file spatch timeout to an *n_files* batch.

    ``base + 10 s x (n - 1)``, capped at ``4 x base``. Both directions:
      * Longer (uncapped linear x n) and one pathological batch stalls
        a worker lane for K single-file timeouts — at the leg's 120 s
        base and K=25 that is 50 minutes of lane time lost to work the
        serial path would have abandoned per-file.
      * Shorter (no per-file headroom) and a batch of ordinary files
        trips the single-file budget purely by being a batch — the
        typical per-file cost is well under 1 s, but individual
        kernel-scale TUs measured in the tens of seconds, and a
        tripped batch timeout discards every member's work (callers
        degrade to per-file recompute).
    """
    if n_files <= 1:
        return base_timeout_s
    scaled = base_timeout_s + _BATCH_PER_FILE_TIMEOUT_S * (n_files - 1)
    return min(scaled, base_timeout_s * _BATCH_TIMEOUT_CAP_FACTOR)


def demux_result_by_file(
    result: SpatchResult,
    file_set: list[Path],
    target_root: Path,
) -> dict[str, SpatchResult]:
    """Split one multi-file batch result into per-file results.

    Returns ``{relative_path: SpatchResult}`` with an entry for EVERY
    file in *file_set* (keys are relative to *target_root* when the
    entry resolves under it, else the argv spelling). Matches
    attribute by ``SpatchMatch.file`` — spatch echoes the argv path in
    the position metavariable. A match-free file gets an empty-match
    result whose ``files_examined`` carries itself only when the batch
    has no reported parse/output error. Quiet-member attribution comes
    from argv, not the match set, and is not a complete-parse witness.

    A failed batch (``not result.ok``) propagates the error to EVERY
    member with ``files_examined=[]`` so no consumer can read a member
    of a crashed batch as refuted / examined-clean; callers degrade
    those files to per-file recompute. Unassigned matches likewise
    invalidate every member: guessing an attribution or dropping a hit
    must never manufacture verified silence.
    """
    root = Path(target_root).resolve()
    relative_paths: dict[str, str] = {}

    def _rel(spelling: str) -> str:
        if spelling in relative_paths:
            return relative_paths[spelling]
        # A report may contain thousands of matches for one input. Resolve
        # each spelling once per batch, including failed/outside-root paths.
        relative = spelling
        p = Path(spelling)
        if p.is_absolute():
            try:
                relative = str(p.resolve().relative_to(root))
            except (ValueError, OSError):
                relative_paths[spelling] = spelling
                return spelling
        relative_paths[spelling] = relative
        return relative

    by_file: dict[str, list[SpatchMatch]] = {}
    for m in result.matches:
        by_file.setdefault(_rel(m.file), []).append(m)

    members = [_rel(str(Path(f).absolute())) for f in file_set]
    errors = list(result.errors)
    if by_file.keys() - set(members):
        # Never turn an unassigned authentic hit into verified silence.
        # Do not guess by basename: distinct source files can share it.
        errors.append("Coccinelle batch contains matches outside its input file set")
    failed = not result.ok or bool(errors)
    out: dict[str, SpatchResult] = {}
    for rel in members:
        out[rel] = SpatchResult(
            rule=result.rule,
            rule_path=result.rule_path,
            matches=list(by_file.get(rel, [])),
            files_examined=[] if failed else [rel],
            errors=list(errors),
            output_cut=result.output_cut,
            elapsed_ms=result.elapsed_ms,
            returncode=result.returncode,
            forged_markers=result.forged_markers,
        )
    return out
