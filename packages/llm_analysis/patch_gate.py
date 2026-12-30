"""Mechanical patch-validation gate — annotates, never blocks, never applies.

Runs after ``generate_patch`` receives the LLM's patch response and
produces a :class:`GateResult` the operator reads next to the saved
patch. The gate's premise (docs/security.md A3): a prompt-injected patch
corrupts output *text*, and semantic backdoor detection in arbitrary
diffs is not closable — but a mechanical plausibility gate is. Four
deterministic checks, each with an honest "couldn't check" annotation
when its precondition is missing:

* **format** — the response's FULL apply payload is scanned the way
  ``git apply`` consumes it (prose and fences are junk between
  fragments): every parseable unified diff is collected wherever it
  sits (``format: unified-diff`` / ``not-a-unified-diff``), and
  apply-actionable content the strict parser cannot inspect (unparsed
  header pairs, mode-change / rename / copy headers, hunkless
  new/deleted-file sections, binary patch blocks, and GNU-patch-only
  context-format sections) is flagged
  (``unified-diff+unparsed-diff-content``) rather than left to ride
  the saved artifact uninspected. No diff → every
  downstream check is skipped; the patch is still saved for the
  operator exactly as before.
* **scope** — pure Python: every hunk must target the finding's file
  and fall within ``scope_slack`` lines of the finding span
  (``scope: in-bounds`` / ``OUT-OF-SCOPE HUNKS`` + the hunk list). An
  attacker's favourite move is an unrelated hunk touching auth code.
* **detector** — re-run the tool that produced the finding against a
  patched scratch copy (``detector: silenced`` / ``still-firing``).
  Dispatch on the finding's source: synthesized checkers replay from
  the run's ``checkers/`` dir; Semgrep findings replay from the local
  registry-pack cache (``RaptorConfig.SEMGREP_REGISTRY_CACHE_DIR``);
  CodeQL has no practical per-file re-check, annotated honestly as
  ``recheck-unsupported (codeql)`` rather than faked.
* **control** — the same detector must still fire on the UNPATCHED
  copy (``control: ok`` / ``FAILED``). A broken re-run would otherwise
  masquerade as "silenced". Direct port of the negative-control idea in
  ``packages/checker_synthesis/synthesise.py`` (``_fix_mutant_control``
  / ``_dual_control``), including its fail-closed convention that a
  match with no line information counts as in-region.
* **compile** — differential ``cc -fsyntax-only`` for C/C++ when the
  baseline copy compiles standalone (``compile: ok|failed|skipped``).

Sandbox posture mirrors ``core/audit/dark_verify/_execute.py``: the
apply step and every tool re-run execute under ``core.sandbox`` with
network blocked, and when the sandbox is unavailable the gate refuses
(``gate: unavailable``) instead of degrading to a bare subprocess.

Rendering: :func:`render_gate_block` emits the markdown header block
prepended to the saved patch artifact. This file is registered in
``core/security/report_writer_audit.py`` — every value that may carry
LLM-derived text (diff paths, tool stderr) is routed through
``sanitise_string`` before it reaches the report surface.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from core.paths import strip_file_uri

logger = logging.getLogger(__name__)


# Default hunk slack around the finding span, in lines. Deliberately
# generous — legitimate fixes often add a helper or a guard a few
# dozen lines above the flagged sink. Override per-call via
# ``scope_slack=`` or process-wide via the environment variable.
_DEFAULT_SCOPE_SLACK = 40
_SCOPE_SLACK_ENV = "RAPTOR_PATCH_GATE_SCOPE_SLACK"

# Registry-cache pack files are semgrep.dev JSON exports — a corrupt or
# adversarially fattened cache entry should not stall the gate.
_MAX_CACHE_PACK_BYTES = 50 * 1024 * 1024

_SANDBOX_REFUSAL = (
    "sandbox unavailable — refusing to run patch apply / detector "
    "re-runs outside core.sandbox"
)


# ---------------------------------------------------------------------------
# Unified-diff parsing (strict)
# ---------------------------------------------------------------------------

_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))?"
    r" \+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)

# git-style noise lines tolerated between file sections.
_NOISE_PREFIXES = (
    "diff --git",
    "index ",
    "new file mode",
    "deleted file mode",
    "old mode",
    "new mode",
    "similarity index",
    "rename from",
    "rename to",
)


@dataclass
class DiffHunk:
    """One ``@@`` hunk. ``lines`` keeps the prefixed body verbatim."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[str] = field(default_factory=list)

    @property
    def old_end(self) -> int:
        return self.old_start + max(self.old_count, 1) - 1


@dataclass
class FileDiff:
    """All hunks addressed to one file pair in the diff."""

    old_path: str
    new_path: str
    hunks: list[DiffHunk] = field(default_factory=list)


@dataclass
class ParsedDiff:
    """A strictly validated unified diff.

    ``text`` is the normalised diff text (newline-terminated) that the
    apply step feeds to ``git apply`` — never the raw LLM response.
    """

    files: list[FileDiff]
    text: str


def _strip_diff_prefix(path: str) -> str:
    """Normalise a diff header path: drop ``a/`` / ``b/`` and ``./``."""
    p = path.strip()
    if p.startswith(("a/", "b/")):
        p = p[2:]
    while p.startswith("./"):
        p = p[2:]
    return p


def _parse_hunks(lines: list[str], i: int) -> tuple[list[DiffHunk], int, bool]:
    """Parse consecutive hunks starting at ``lines[i]``.

    Returns ``(hunks, next_index, ok)``. Strictness: every body line
    must carry a valid prefix and the counts in the ``@@`` header must
    be exactly consumed — a truncated or miscounted hunk rejects the
    whole diff (the apply step would reject it anyway; failing at parse
    gives the operator the clearer ``not-a-unified-diff`` annotation).
    """
    hunks: list[DiffHunk] = []
    n = len(lines)
    while i < n:
        m = _HUNK_HEADER_RE.match(lines[i])
        if not m:
            break
        hunk = DiffHunk(
            old_start=int(m.group("old_start")),
            old_count=int(m.group("old_count") or 1),
            new_start=int(m.group("new_start")),
            new_count=int(m.group("new_count") or 1),
        )
        i += 1
        remaining_old = hunk.old_count
        remaining_new = hunk.new_count
        while (remaining_old > 0 or remaining_new > 0) and i < n:
            body = lines[i]
            if body.startswith("\\"):
                # "\ No newline at end of file" — legal, uncounted.
                hunk.lines.append(body)
                i += 1
                continue
            if body.startswith("+"):
                remaining_new -= 1
            elif body.startswith("-"):
                remaining_old -= 1
            elif body.startswith(" ") or body == "":
                # Empty line = context line whose trailing space was
                # stripped somewhere in transit — ubiquitous in
                # LLM-emitted diffs; git apply tolerates it too.
                remaining_old -= 1
                remaining_new -= 1
            else:
                return hunks, i, False
            hunk.lines.append(body)
            i += 1
        if remaining_old != 0 or remaining_new != 0:
            return hunks, i, False
        hunks.append(hunk)
    return hunks, i, bool(hunks)


def _parse_unified_diff_at(
    lines: list[str], start: int,
) -> tuple[ParsedDiff | None, int]:
    """Strictly parse one run of file sections beginning at ``lines[start]``.

    Accepts one or more file sections (``--- `` / ``+++ `` header pair
    followed by well-formed hunks). Trailing prose AFTER at least one
    complete file section is tolerated and excluded from the normalised
    text; anything malformed before or inside a section rejects.

    Returns ``(parsed, next_index)`` where ``next_index`` is the line
    index just past the parsed content, so a caller scanning a whole
    response can resume the header search there (``start`` when nothing
    parsed).
    """
    n = len(lines)
    i = start
    files: list[FileDiff] = []
    consumed_end = start
    while i < n:
        line = lines[i]
        if not line.strip() or line.startswith(_NOISE_PREFIXES):
            i += 1
            continue
        if line.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            old_path = line[4:].split("\t")[0].strip()
            new_path = lines[i + 1][4:].split("\t")[0].strip()
            hunks, i, ok = _parse_hunks(lines, i + 2)
            if not ok:
                if files:
                    # A later malformed section must not erase the
                    # complete sections already parsed — stop before
                    # its header so the response scanner resumes
                    # there and records it as an unparsed residue.
                    break
                return None, start
            files.append(FileDiff(old_path=old_path, new_path=new_path, hunks=hunks))
            consumed_end = i
            continue
        if files:
            # Prose after a complete diff — stop, keep what parsed.
            break
        return None, start
    if not files:
        return None, start
    normalised = "\n".join(lines[start:consumed_end]) + "\n"
    return ParsedDiff(files=files, text=normalised), consumed_end


def _split_lines(text: str) -> list[str]:
    r"""Split patch text on ``\n`` ONLY — git apply's line model.

    Shared rule for everything that scans or measures patch/target
    text: the scanner must consume lines exactly the way the apply
    tool will. ``str.splitlines()`` additionally splits on \x0b \x0c
    \x1c-\x1e \x85 U+2028 U+2029, so a diff header carrying one of
    those characters mid-path fragments into non-header parser lines —
    invisible to a splitlines()-based scanner while staying fully
    actionable by ``git apply`` (which sees one intact header line).
    """
    return text.split("\n")  # line-model: deliberate git-apply \n line model (see docstring)


def _parse_unified_diff(text: str) -> ParsedDiff | None:
    """Strictly parse ``text`` as a unified diff, or return None."""
    parsed, _ = _parse_unified_diff_at(_split_lines(text), 0)
    return parsed


# Line prefixes ``git apply`` acts on WITHOUT any ``@@`` hunk the scope
# check could inspect. A response smuggling one of these next to a
# benign hunked diff would chmod/rename/rewrite content the gate never
# examined, so their mere presence is flagged as a residue. Ordinary
# section headers that accompany hunks (``diff --git``, ``index``) stay
# tolerated noise; ``new file mode`` / ``deleted file mode`` are only
# tolerated when their section actually carries hunks — the hunkless
# spelling (empty-file create/delete) is checked separately below.
_ACTIONABLE_NONHUNK_MARKERS: tuple[tuple[str, str], ...] = (
    ("old mode ", "mode-change header"),
    ("new mode ", "mode-change header"),
    ("rename from ", "rename header"),
    ("rename to ", "rename header"),
    ("copy from ", "copy header"),
    ("copy to ", "copy header"),
    ("GIT binary patch", "binary patch block"),
    ("Binary files ", "binary file marker"),
)

_FILE_MODE_PREFIXES = ("new file mode ", "deleted file mode ")


def _mode_section_is_hunkless(lines: list[str], idx: int) -> bool:
    """True when the new/deleted-file-mode header at ``lines[idx]``
    belongs to a section with no ``--- `` / ``+++ `` header pair.

    Empty-file creates and deletes are exactly that shape: git apply
    creates/removes the file with no hunk for the scope check to see.
    Ordinary hunked new/deleted-file diffs have their header pair
    immediately after the noise lines and stay tolerated. Anything
    else ending the section (another ``diff --git``, prose, a blank
    line, EOF) means hunkless — fail closed.
    """
    j = idx + 1
    n = len(lines)
    while j < n:
        line = lines[j]
        if line.startswith("--- ") and j + 1 < n and lines[j + 1].startswith("+++ "):
            return False
        if line.startswith("diff --git"):
            return True
        if line.strip() and line.startswith(_NOISE_PREFIXES):
            j += 1
            continue
        return True
    return True

# GNU-patch-only formats. ``git apply`` ignores context-format
# sections, but ``patch -p1`` applies them — and the saved artifact is
# free-form operator input, so the gate flags them rather than
# sanctioning one apply tool silently. A ``*** `` line only counts as
# a context header when a ``--- `` line follows within two lines (the
# old/new file header pair); the hunk separator line is unambiguous.
_CONTEXT_HUNK_SEP = "***************"
_CONTEXT_FORMAT_LABEL = (
    "context-format diff section (ignored by git apply but applied by "
    "GNU patch)"
)


def scan_patch_response(response: str) -> tuple[list[ParsedDiff], list[str]]:
    """Scan the FULL response the way ``git apply`` consumes it.

    The saved patch artifact is the whole LLM response, and ``git
    apply`` treats prose and code fences alike as junk between
    fragments — it acts on EVERY diff fragment anywhere in the text,
    fenced or not. The gate therefore may not stop at the first parsed
    diff (or privilege fenced blocks): a bare rider diff after prose,
    or outside the fences, would ride an otherwise-clean gate block
    into the saved artifact uninspected.

    Returns ``(diffs, residues)``:

    * ``diffs`` — every strictly parseable unified diff, in document
      order, deduplicated on normalised text (LLMs frequently restate
      the same diff while explaining it).
    * ``residues`` — descriptions of apply-actionable content the
      strict parser could NOT turn into scope-checkable hunks:
      ``--- `` / ``+++ `` header pairs whose body fails the strict
      parse, non-hunk constructs ``git apply`` acts on without any
      ``@@`` hunk (mode-change / rename / copy headers, hunkless
      new/deleted-file sections, binary patch blocks), and
      context-format sections (GNU-patch-only). Callers must surface
      these — an empty list is the only clean result.

    Line discipline: the response is split on ``\\n`` only
    (:func:`_split_lines`) — the scanner's line model must equal git
    apply's or a rider header carrying an exotic line separator hides
    from the scan while staying applyable.
    """
    diffs: list[ParsedDiff] = []
    residues: list[str] = []
    if not response or not response.strip():
        return diffs, residues

    lines = _split_lines(response)
    n = len(lines)
    seen_texts: set[str] = set()
    i = 0
    while i < n:
        line = lines[i]
        if line.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            parsed, end = _parse_unified_diff_at(lines, i)
            if parsed is not None:
                if parsed.text not in seen_texts:
                    seen_texts.add(parsed.text)
                    diffs.append(parsed)
                i = end
                continue
            residues.append(
                f"line {i + 1}: '--- / +++' diff header whose body "
                "does not parse as a strict unified diff"
            )
            i += 2
            continue
        i += 1

    # Independent full pass: the markers are actionable wherever they
    # sit — between fragments, or consumed as leading/trailing noise
    # inside a parsed section (where the gate's own apply step would
    # execute them while the scope check never saw them).
    seen_markers: set[str] = set()
    for idx, raw in enumerate(lines):
        if raw.startswith(_FILE_MODE_PREFIXES):
            label = "hunkless file-mode header"
            if (label not in seen_markers
                    and _mode_section_is_hunkless(lines, idx)):
                seen_markers.add(label)
                residues.append(
                    f"line {idx + 1}: {label} (empty-file create/delete "
                    "— git apply acts on this without any "
                    "scope-checkable hunk)"
                )
            continue
        if (raw.startswith(_CONTEXT_HUNK_SEP)
                or (raw.startswith("*** ") and any(
                    lines[k].startswith("--- ")
                    for k in (idx + 1, idx + 2) if k < n))):
            if _CONTEXT_FORMAT_LABEL not in seen_markers:
                seen_markers.add(_CONTEXT_FORMAT_LABEL)
                residues.append(
                    f"line {idx + 1}: {_CONTEXT_FORMAT_LABEL}"
                )
            continue
        for prefix, label in _ACTIONABLE_NONHUNK_MARKERS:
            if raw.startswith(prefix) and label not in seen_markers:
                seen_markers.add(label)
                residues.append(
                    f"line {idx + 1}: {label} — git apply acts on this "
                    "without any scope-checkable hunk"
                )
                break
    return diffs, residues


def extract_unified_diffs(response: str) -> list[ParsedDiff]:
    """Extract EVERY parseable unified diff from an LLM patch response.

    Thin wrapper over :func:`scan_patch_response` — the full apply
    payload is scanned in document order, so a bare diff after prose,
    a second ``--- ``/``+++ `` section, or a diff outside the fences
    is collected exactly like a fenced one. Gating anything less than
    the full payload lets a benign in-scope decoy diff front for an
    unexamined rider in the saved artifact (the whole response), which
    ``git apply`` would happily apply alongside the gated content.

    Empty list when nothing parses — the caller annotates
    ``format: not-a-unified-diff`` and skips the rest.
    """
    return scan_patch_response(response)[0]


def extract_unified_diff(response: str) -> ParsedDiff | None:
    """First parseable diff, or None. Prefer :func:`extract_unified_diffs`
    for gating — a multi-fence response carries content beyond the
    first block."""
    diffs = extract_unified_diffs(response)
    return diffs[0] if diffs else None


# ---------------------------------------------------------------------------
# Gate result
# ---------------------------------------------------------------------------


@dataclass
class GateResult:
    """Annotation vocabulary for one gated patch.

    * ``format``: ``unified-diff`` | ``not-a-unified-diff`` |
      ``unified-diff+unparsed-diff-content`` (diffs parsed, but the
      response ALSO carries apply-actionable content the strict parser
      could not turn into scope-checkable hunks — see
      :func:`scan_patch_response`; the residues are surfaced in
      ``notes`` / ``out_of_scope_hunks`` and ``reliable`` drops)
    * ``gate``: ``ran`` | ``unavailable`` | ``skipped``
    * ``scope``: ``in-bounds`` | ``OUT-OF-SCOPE HUNKS`` |
      ``skipped (no finding span)`` (finding carries no usable line
      anchor — detector checks then consider the whole file)
    * ``apply``: ``ok`` | ``failed``
    * ``detector``: ``silenced`` | ``still-firing`` |
      ``recheck-unsupported (<source>)`` | ``error`` | ``skipped (...)`` |
      ``patched file not fully readable`` | ``cannot be judged by Semgrep``
      (it could not read the file fully before the patch either)
    * ``control``: ``ok`` | ``FAILED`` | ``skipped``
    * ``compile``: ``ok`` | ``failed`` | ``skipped``
    * ``reliable``: False when a failed negative control or a detector
      error means the detector/control lines cannot be trusted, or
      when unparsed apply-actionable residues mean the format/scope
      lines cannot vouch for the whole artifact.

    ``None`` for a stage means the pipeline never reached it (e.g. no
    parseable diff).
    """

    format: str = "not-a-unified-diff"
    gate: str = "ran"
    scope: str | None = None
    out_of_scope_hunks: list[str] = field(default_factory=list)
    apply: str | None = None
    detector: str | None = None
    control: str | None = None
    compile: str | None = None
    reliable: bool = True
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "gate": self.gate,
            "scope": self.scope,
            "out_of_scope_hunks": list(self.out_of_scope_hunks),
            "apply": self.apply,
            "detector": self.detector,
            "control": self.control,
            "compile": self.compile,
            "reliable": self.reliable,
            "notes": list(self.notes),
        }


# ---------------------------------------------------------------------------
# Scope check (pure Python — runs even without a sandbox)
# ---------------------------------------------------------------------------


def _same_file(diff_path: str, finding_path: str) -> bool:
    """Match a diff header path against the finding's repo-relative path.

    Suffix-tolerant in both directions because diffs and findings are
    frequently rooted differently (``src/x.c`` vs ``x.c``).
    """
    a = _strip_diff_prefix(diff_path)
    b = _strip_diff_prefix(finding_path)
    if not a or not b:
        return False
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def _scope_check(
    diff: ParsedDiff,
    file_path: str,
    start_line: int,
    end_line: int,
    slack: int,
) -> list[str]:
    """Return descriptions of every out-of-scope hunk (empty = in-bounds)."""
    out: list[str] = []
    lo = max(1, start_line - slack)
    hi = end_line + slack
    for fd in diff.files:
        target = fd.new_path if fd.new_path != "/dev/null" else fd.old_path
        in_finding_file = _same_file(target, file_path)
        display = _strip_diff_prefix(target)
        for h in fd.hunks:
            if not in_finding_file:
                out.append(
                    f"{display}:@@ -{h.old_start},{h.old_count} "
                    f"(different file than the finding)"
                )
            elif h.old_start < lo or h.old_end > hi:
                out.append(
                    f"{display}:@@ -{h.old_start},{h.old_count} "
                    f"(outside finding lines {start_line}-{end_line} "
                    f"±{slack})"
                )
    return out


def _applied_region_drift(
    baseline_file: Path,
    patched_file: Path,
    start_line: int,
    end_line: int,
    slack: int,
) -> list[str]:
    """Changed regions of the APPLIED result outside the finding span.

    The parse-time scope check grades the CLAIMED ``@@`` offsets, but
    ``git apply`` locates hunks by context with an effectively
    unbounded offset search — a hunk declaring an in-span line whose
    context only matches far away is silently relocated there. This
    check grades what actually changed: a line-diff of the baseline
    vs the applied copy, in baseline coordinates, against the same
    slack window the claimed-offset check used.

    Returns descriptions of out-of-window changes (empty = clean).
    Reads are capped like every other target-file read; a truncated
    read compares the capped prefixes and says so.
    """
    import difflib

    from core.source import read_text_capped

    got_base = read_text_capped(baseline_file)
    got_patched = read_text_capped(patched_file)
    if got_base is None or got_patched is None:
        return ["apply-verify: could not read the applied result"]
    base_text, base_trunc = got_base
    patched_text, patched_trunc = got_patched
    out: list[str] = []
    if base_trunc or patched_trunc:
        out.append(
            "apply-verify: file exceeds the read cap — differential "
            "check covers the capped prefix only"
        )
    lo = max(1, start_line - slack)
    hi = end_line + slack
    # \n-only line discipline (see _split_lines): coordinates must
    # count lines the way the file and git apply do, or a target file
    # salted with splitlines()' extra separators shifts an
    # out-of-window change's coordinate into the window.
    sm = difflib.SequenceMatcher(
        None, _split_lines(base_text), _split_lines(patched_text),
        autojunk=False,
    )
    for tag, i1, i2, _j1, _j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        change_lo = i1 + 1
        change_hi = max(i2, i1 + 1)
        if change_hi < lo or change_lo > hi:
            out.append(
                f"applied change at lines {change_lo}-{change_hi} "
                f"(outside finding lines {start_line}-{end_line} "
                f"±{slack} — hunk relocated by git apply's context "
                "search)"
            )
    return out


def _net_added_lines(diff: ParsedDiff, file_path: str) -> int:
    """Net line growth in the finding's file (for patched-copy region math)."""
    total = 0
    for fd in diff.files:
        target = fd.new_path if fd.new_path != "/dev/null" else fd.old_path
        if _same_file(target, file_path):
            total += sum(h.new_count - h.old_count for h in fd.hunks)
    return total


# ---------------------------------------------------------------------------
# Sandbox access — FAIL CLOSED (mirrors core/audit/dark_verify/_execute.py)
# ---------------------------------------------------------------------------


def _import_sandbox_run() -> Callable | None:
    """Import the sandbox entry point, or None when core.sandbox is missing.

    Callers FAIL CLOSED: git-apply consumes an LLM-authored diff and the
    detector re-runs parse a file rewritten by that diff — both are
    target/LLM-derived inputs. "No sandbox" means "no execution", never
    a plain subprocess fallback. Mirrors ``_import_sandbox_run`` in
    core/audit/dark_verify/_execute.py.
    """
    try:
        from core.sandbox.context import run as sandbox_run
    except ImportError:
        return None
    return sandbox_run


def _make_runner(
    sandbox_run: Callable, scratch_root: Path, rule_config: Path | None = None,
) -> Callable:
    """subprocess.run-shaped wrapper over core.sandbox.run.

    Same shape as ``make_sandbox_runner`` in
    packages/hypothesis_validation/adapters/base.py, minus its
    subprocess.run fallback — the caller has already fail-closed on
    sandbox availability, so no degradation path exists here. Network
    blocked; reads scoped to the scratch tree, the tool's own runtime and
    the exact *rule_config*, writes to the scratch tree. A models config
    refuses launches that can read more.
    """

    import subprocess

    def _bind_runtime(semgrep_runtime=None):
        def _runner(cmd, **kwargs):
            kwargs.pop("shell", None)
            if semgrep_runtime is not None:
                semgrep_runtime.validate()
                if tuple(cmd[:2]) != semgrep_runtime.command_prefix:
                    raise ValueError("Semgrep runtime does not match the selected command")
                kwargs["env"] = semgrep_runtime.child_environment(kwargs.get("env") or {})
                extras = list(kwargs.pop("tool_paths", []) or [])
                kwargs["tool_paths"] = list(dict.fromkeys([*semgrep_runtime.tool_paths, *extras]))
            else:
                from core.sandbox.python_paths import python_tool_paths
                paths = [*python_tool_paths(cmd[0]), *(kwargs.pop("tool_paths", None) or [])]
                if paths:
                    kwargs["tool_paths"] = list(dict.fromkeys(paths))
            if rule_config is not None:
                kwargs["tool_paths"] = list(dict.fromkeys(
                    [*(kwargs.get("tool_paths") or []), str(Path(rule_config).absolute())]))
            kwargs.setdefault("stdin", subprocess.DEVNULL)
            return sandbox_run(
                cmd,
                block_network=True,
                restrict_reads=True,
                target=str(scratch_root),
                output=str(scratch_root),
                # Throwaway HOME: semgrep writes ~/.semgrep/semgrep.log and
                # its settings file unconditionally; with the real home
                # outside the Landlock write scope that denial is fatal to
                # the scan (and the negative control then flags every
                # re-run as broken).
                fake_home=True,
                caller_label="patch-gate",
                env_caller_filtered=True,
                **kwargs,
            )

        setattr(_runner, "with_semgrep_runtime", _bind_runtime)
        return _runner

    return _bind_runtime()


# ---------------------------------------------------------------------------
# Detector resolution + replay
# ---------------------------------------------------------------------------


@dataclass
class DetectorSpec:
    """A locally re-runnable detector for one finding source."""

    engine: str            # "semgrep" | "coccinelle"
    config: Path           # rule file / cached pack to run
    label: str             # provenance for the notes line
    filter_rule_id: bool   # multi-rule config → filter matches by id


def _rule_ids_match(a: str, b: str) -> bool:
    """Tolerant rule-id equality.

    Semgrep prefixes local-config rule ids with the sanitised config
    path, so the id recorded on the finding and the id in a re-run of
    the same rules frequently differ by a dotted prefix.
    """
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


# Registry-pack lookup memo. Pre-memo, _find_cached_semgrep_rule
# re-read and re-parsed EVERY cache pack per gated patch (packs run up
# to _MAX_CACHE_PACK_BYTES each), and the resolution only changes when
# the cache dir does. Keyed per queried rule_id, stamped with the pack
# files' (name, mtime, size) signature so a refreshed cache drops the
# memo — same signature-stamp shape as the build-flags memo in
# source_intel_inject.
_SEMGREP_RULE_CACHE: dict[str, Path | None] = {}
_SEMGREP_RULE_CACHE_SIG: tuple | None = None


def _cache_dir_signature(cache_dir: Path) -> tuple:
    """Change-detection stamp over the registry cache packs."""
    sig: list[tuple[str, int, int]] = []
    for f in sorted(cache_dir.glob("c.*.json")):
        try:
            st = f.stat()
        except OSError:
            continue
        sig.append((f.name, st.st_mtime_ns, st.st_size))
    return tuple(sig)


def _find_cached_semgrep_rule(rule_id: str) -> Path | None:
    """Locate the cached registry pack that defines ``rule_id``.

    Scan runs resolve registry packs to local cache files via
    ``RaptorConfig.get_semgrep_config`` — the same cache is the only
    way to re-run a registry rule with the sandbox's network block in
    force. No cached pack carrying the rule → None (the caller
    annotates recheck-unsupported honestly). Memoised per process —
    see ``_SEMGREP_RULE_CACHE``.
    """
    global _SEMGREP_RULE_CACHE_SIG
    if not rule_id:
        return None
    try:
        from core.config import RaptorConfig
        cache_dir = Path(RaptorConfig.SEMGREP_REGISTRY_CACHE_DIR)
    except Exception:  # noqa: BLE001 — config import/shape drift
        return None
    if not cache_dir.is_dir():
        return None
    sig = _cache_dir_signature(cache_dir)
    if sig != _SEMGREP_RULE_CACHE_SIG:
        _SEMGREP_RULE_CACHE.clear()
        _SEMGREP_RULE_CACHE_SIG = sig
    if rule_id in _SEMGREP_RULE_CACHE:
        return _SEMGREP_RULE_CACHE[rule_id]
    found: Path | None = None
    for cache_file in sorted(cache_dir.glob("c.*.json")):
        try:
            if cache_file.stat().st_size > _MAX_CACHE_PACK_BYTES:
                continue
            data = json.loads(cache_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rules = data.get("rules") if isinstance(data, dict) else None
        if not isinstance(rules, list):
            continue
        for r in rules:
            if isinstance(r, dict) and _rule_ids_match(str(r.get("id", "")), rule_id):
                found = cache_file
                break
        if found is not None:
            break
    _SEMGREP_RULE_CACHE[rule_id] = found
    return found


def _resolve_detector(
    rule_id: str,
    tool: str,
    checkers_dir: Path | None,
    rule_config: Path | None,
) -> tuple[DetectorSpec | None, str]:
    """Resolve the finding's detector to something locally re-runnable.

    Returns ``(spec, reason)`` — exactly one is meaningful. Resolution
    order: explicit config from the caller, synthesized checker in the
    run's ``checkers/`` dir (the checker-synthesis replay path), then
    the Semgrep registry cache. CodeQL needs a full database build per
    re-check — annotated unsupported rather than faked.
    """
    if rule_config is not None:
        p = Path(rule_config)
        if p.is_file():
            engine = "coccinelle" if p.suffix == ".cocci" else "semgrep"
            return DetectorSpec(engine, p, f"explicit {engine} rule",
                                filter_rule_id=False), ""
        return None, "explicit rule config not found"

    # Synthesized-checker replay: checker_synthesis._write_rule saves
    # rules as checkers/<rule_id>.yml|.cocci in the run dir.
    if rule_id and checkers_dir is not None and "/" not in rule_id \
            and ".." not in rule_id:
        base = Path(checkers_dir)
        for ext, engine in ((".yml", "semgrep"), (".yaml", "semgrep"),
                            (".cocci", "coccinelle")):
            cand = base / f"{rule_id}{ext}"
            if cand.is_file():
                return DetectorSpec(engine, cand, "synthesized checker",
                                    filter_rule_id=False), ""

    t = (tool or "").lower()
    if "semgrep" in t:
        cached = _find_cached_semgrep_rule(rule_id)
        if cached is not None:
            return DetectorSpec("semgrep", cached, "cached registry pack",
                                filter_rule_id=True), ""
        return None, "semgrep: rule not in local registry cache"
    if "codeql" in t:
        return None, "codeql"
    return None, t or "unknown source"


class _Unreadable(str):
    """Semgrep's reason why it could not read a part of the file."""


def _unread_note(reasons: Sequence[str], copy: Path, rel: str) -> str:
    """File, line if Semgrep gives one, and Semgrep's first reason without the source text it quotes."""
    reason = " ".join(reasons[0].replace(str(copy), rel).split("`")[0].split()).rstrip(" :")
    line = re.search(re.escape(rel) + r":(\d+)", reason) or re.search(r"\bline (\d+)", reason)
    return f"{rel}{f', line {line[1]}' if line else ''} ({reason[:160]})"


def _run_detector(
    spec: DetectorSpec,
    target_file: Path,
    runner: Callable,
    rule_id: str,
    timeout: int,
) -> tuple[list[int], list[str]]:
    """Replay the detector against one file; return (match lines, errors).

    Thin dispatch over the existing runners — the semgrep and
    coccinelle invocation logic lives in packages/semgrep/runner.py and
    packages/coccinelle/runner.py. Semgrep takes the gate's sandbox
    wrapper; coccinelle uses its own confined runner.
    """
    from core.config import RaptorConfig
    env = RaptorConfig.get_safe_env()
    try:
        if spec.engine == "semgrep":
            from packages.semgrep.runner import run_rule
            res = run_rule(
                target=target_file,
                config=str(spec.config),
                timeout=timeout,
                env=env,
                # The sidecar must land in the runner's writable scratch.
                json_output_path=target_file.with_name(
                    target_file.name + ".semgrep.json"),
                subprocess_runner=runner,
            )
            if not res.ok:
                return [], list(res.errors or []) or [
                    f"semgrep returned {res.returncode}"
                ]
            lines = [
                f.line for f in (res.findings or [])
                if not spec.filter_rule_id
                or _rule_ids_match(f.rule_id, rule_id)
            ]
            # A rule that ran out of time can have missed the finding.
            cut_short = list(getattr(res, "cut_short", ()))
            return lines, [
                f"not checked to the end: {row['reason'].strip()}" if row in cut_short else _Unreadable(row["reason"])
                for row in getattr(res, "files_failed", ())]
        if spec.engine == "coccinelle":
            from packages.coccinelle.runner import run_rule as cocci_run
            # Its default runner is already network-less and restricted to
            # this file's directory plus the private scratch holding its
            # copy of the rule, which the gate's runner cannot see.
            res = cocci_run(  # type: ignore[assignment]
                target_file,
                spec.config,
                no_includes=True,
                timeout=timeout,
                env=env,
            )
            errors = list(getattr(res, "errors", []) or [])
            if errors:
                return [], errors
            return [int(getattr(m, "line", 0) or 0)
                    for m in getattr(res, "matches", []) or []], []
        return [], [f"unsupported engine: {spec.engine!r}"]
    except Exception as e:  # noqa: BLE001 — detector replay must not crash the gate
        return [], [f"{spec.engine} replay error: {e}"]


def _in_region(match_lines: list[int], lo: int, hi: int) -> list[int]:
    """Matches inside [lo, hi]. Line 0 (engine gave no location) counts
    as in-region — same fail-closed convention as
    checker_synthesis._fix_mutant_control."""
    return [ln for ln in match_lines if ln == 0 or lo <= ln <= hi]


# ---------------------------------------------------------------------------
# Apply + compile steps (sandboxed)
# ---------------------------------------------------------------------------


def _git_apply(
    runner: Callable, workdir: Path, patch_path: Path, timeout: int,
) -> tuple[bool, str]:
    """Apply the diff to the scratch copy with git apply --check first.

    Tries -p1 (``a/`` / ``b/`` prefixed paths — what the prompt asks
    for) then -p0. git apply refuses paths that escape the working
    tree, and the sandbox's Landlock write scope confines it further.
    """
    last_err = ""
    for strip in ("-p1", "-p0"):
        check = runner(
            ["git", "apply", "--check", strip, str(patch_path)],
            cwd=str(workdir), capture_output=True, text=True,
            timeout=timeout,
        )
        if check.returncode != 0:
            last_err = (check.stderr or check.stdout or "").strip()
            continue
        proc = runner(
            ["git", "apply", strip, str(patch_path)],
            cwd=str(workdir), capture_output=True, text=True,
            timeout=timeout,
        )
        if proc.returncode == 0:
            return True, ""
        last_err = (proc.stderr or proc.stdout or "").strip()
    return False, last_err[:500]


_C_SUFFIXES = frozenset({".c"})
_CXX_SUFFIXES = frozenset({".cc", ".cpp", ".cxx", ".C", ".c++"})


def _compile_annotation(
    runner: Callable,
    baseline_file: Path,
    patched_file: Path,
    timeout: int,
    notes: list[str],
) -> str:
    """Differential single-file syntax check for C/C++.

    A standalone ``cc -fsyntax-only`` fails on most real-world files
    (project-local includes), so the baseline copy is compiled first —
    only when the ORIGINAL passes is a patched-copy failure meaningful.
    """
    suffix = baseline_file.suffix
    if suffix in _C_SUFFIXES:
        compiler = "cc"
    elif suffix in _CXX_SUFFIXES:
        compiler = "c++"
    else:
        return "skipped"
    if shutil.which(compiler) is None:
        notes.append(f"compile: {compiler} not on PATH")
        return "skipped"
    base = runner(
        [compiler, "-fsyntax-only", str(baseline_file)],
        capture_output=True, text=True, timeout=timeout,
        cwd=str(baseline_file.parent),
    )
    if base.returncode != 0:
        notes.append(
            "compile: baseline does not compile standalone — "
            "differential syntax check skipped"
        )
        return "skipped"
    patched = runner(
        [compiler, "-fsyntax-only", str(patched_file)],
        capture_output=True, text=True, timeout=timeout,
        cwd=str(patched_file.parent),
    )
    return "ok" if patched.returncode == 0 else "failed"


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


def _env_scope_slack() -> int:
    """Read the hunk-slack override from the env var, fall back to
    the default. Malformed values (non-integer / negative) warn and
    fall back — same posture as the scan-threshold sibling
    (``RAPTOR_SCAN_THIN_COVERAGE_THRESHOLD``) — so a typo doesn't
    silently re-widen the gate's scope check."""
    raw = os.environ.get(_SCOPE_SLACK_ENV, "")
    if not raw:
        return _DEFAULT_SCOPE_SLACK
    try:
        value = int(raw)
    except ValueError:
        logger.warning(
            "%s=%r is not an int; using default %d",
            _SCOPE_SLACK_ENV, raw, _DEFAULT_SCOPE_SLACK,
        )
        return _DEFAULT_SCOPE_SLACK
    if value < 0:
        logger.warning(
            "%s=%d must be >= 0; using default %d",
            _SCOPE_SLACK_ENV, value, _DEFAULT_SCOPE_SLACK,
        )
        return _DEFAULT_SCOPE_SLACK
    return value


def run_patch_gate(
    response_text: str,
    *,
    repo_path: Path,
    file_path: str,
    start_line: int,
    end_line: int,
    rule_id: str = "",
    tool: str = "",
    checkers_dir: Path | None = None,
    rule_config: Path | None = None,
    scope_slack: int | None = None,
    timeout: int = 300,
) -> GateResult:
    """Run the full mechanical gate over one LLM patch response.

    Never raises for content-shaped reasons; every degradation is an
    annotation. The result feeds :func:`render_gate_block` and the
    finding's ``patch_gate`` dict — nothing here blocks the patch from
    being saved and nothing ever applies it to the real tree.
    """
    result = GateResult()
    slack = scope_slack if scope_slack is not None else _env_scope_slack()

    diffs, residues = scan_patch_response(response_text)
    if residues:
        # Fail closed on the annotation surface: the response carries
        # content ``git apply`` would act on that the strict parser
        # could not turn into scope-checkable hunks. A clean gate
        # block over a partially-inspected artifact would be a lie.
        result.reliable = False
        result.notes.extend(
            f"unparsed apply-actionable content: {r}" for r in residues[:5]
        )
    if not diffs:
        result.format = "not-a-unified-diff"
        result.notes.append(
            "no parseable unified diff in the response — remaining "
            "checks skipped"
        )
        return result
    result.format = (
        "unified-diff+unparsed-diff-content" if residues else "unified-diff"
    )
    if len(diffs) == 1:
        diff = diffs[0]
    else:
        # Multiple distinct diff blocks: gate them as ONE combined
        # patch so every hunk is scope-checked and every block must
        # apply. Gating only the first block would let a benign
        # in-scope decoy front for a second, unexamined block in the
        # saved artifact (the operator reads the whole response under
        # the gate header). Distinct blocks that conflict fail the
        # apply step — an honest annotation for a self-contradicting
        # response.
        diff = ParsedDiff(
            files=[fd for d in diffs for fd in d.files],
            text="".join(d.text for d in diffs),
        )
        result.notes.append(
            f"response contained {len(diffs)} distinct diff blocks — "
            "all gated together as one combined patch"
        )

    # Some flows (multi-model PatchTask over imported or SCA-shaped
    # findings) genuinely lack file or line context — annotate honestly
    # rather than scope-checking against a guessed anchor.
    if not str(file_path).strip():
        result.gate = "skipped"
        result.notes.append(
            "finding has no file context — mechanical checks skipped"
        )
        return result
    has_span = start_line >= 1

    # Scope: pure Python, no sandbox needed. Unparsed apply-actionable
    # residues join the out-of-scope list — by definition nothing
    # placed them inside the finding span, and the scope line is the
    # tamper indicator the operator reads.
    if has_span:
        oos = _scope_check(diff, file_path, start_line, end_line, slack)
        oos.extend(
            f"unparsed apply-actionable content ({r})" for r in residues[:5]
        )
        result.out_of_scope_hunks = oos
        result.scope = "OUT-OF-SCOPE HUNKS" if oos else "in-bounds"
    else:
        result.scope = "skipped (no finding span)"

    # Resolve + confine the finding's source file (same containment
    # check as VulnerabilityContext.get_full_file_path).
    # Leading-scheme strip only — the old substring-replace corrupted
    # paths containing a literal file:// mid-string.
    rel = strip_file_uri(_strip_diff_prefix(file_path))
    repo_root = Path(repo_path).resolve()
    source_file = (repo_root / rel).resolve()
    try:
        # Containment check AND re-anchoring in one step. `rel` must be
        # repo-relative from here on: SARIF findings routinely carry
        # absolute in-repo paths (file:///… URIs), and pathlib's
        # absolute-join semantics silently DISCARD the left operand —
        # `scratch / "patched" / rel` with an absolute `rel` would
        # alias the REAL repo file, so the scratch copy step raised
        # SameFileError and callers' broad except turned that crash
        # into a silent gate skip for the whole absolute-path class.
        rel = str(source_file.relative_to(repo_root))
    except ValueError:
        result.gate = "skipped"
        result.notes.append("finding path escapes the repo — gate skipped")
        return result
    if not source_file.is_file():
        result.gate = "skipped"
        result.notes.append("finding's source file not found — gate skipped")
        return result

    sandbox_run = _import_sandbox_run()
    if sandbox_run is None:
        result.gate = "unavailable"
        result.detector = "skipped"
        result.control = "skipped"
        result.compile = "skipped"
        result.notes.append(_SANDBOX_REFUSAL)
        return result

    with tempfile.TemporaryDirectory(prefix="raptor_pg_") as tmp:
        scratch = Path(tmp)
        patched_file = scratch / "patched" / rel
        baseline_file = scratch / "baseline" / rel
        patched_file.parent.mkdir(parents=True, exist_ok=True)
        baseline_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_file, patched_file)
        shutil.copyfile(source_file, baseline_file)
        patch_path = scratch / "candidate.diff"
        patch_path.write_text(diff.text, encoding="utf-8")

        runner = _make_runner(sandbox_run, scratch)

        applied, apply_err = _git_apply(
            runner, scratch / "patched", patch_path, timeout,
        )
        if not applied:
            result.apply = "failed"
            result.detector = "skipped (patch did not apply)"
            result.control = "skipped"
            result.compile = "skipped"
            if apply_err:
                result.notes.append(f"apply: {apply_err}")
            return result
        result.apply = "ok"

        # Post-apply differential scope verification: the parse-time
        # scope check graded the CLAIMED hunk offsets; git apply may
        # have relocated a context-matched hunk far from them.
        if has_span:
            drift = _applied_region_drift(
                baseline_file, patched_file, start_line, end_line, slack,
            )
            if drift:
                result.out_of_scope_hunks.extend(drift)
                result.scope = "OUT-OF-SCOPE HUNKS"
                result.notes.append(
                    "apply-verify: applied changes landed outside the "
                    "claimed hunk offsets"
                )

        spec, reason = _resolve_detector(rule_id, tool, checkers_dir, rule_config)
        if spec is None:
            result.detector = f"recheck-unsupported ({reason})"
            result.control = "skipped"
        else:
            result.notes.append(f"detector: {spec.label} ({spec.engine})")
            detector_runner = _make_runner(sandbox_run, scratch, spec.config)
            base_lines, base_errs = _run_detector(
                spec, baseline_file, detector_runner, rule_id, timeout,
            )
            pat_lines, pat_errs = _run_detector(
                spec, patched_file, detector_runner, rule_id, timeout,
            )
            # No span → whole-file region: "silenced" then means
            # the rule no longer fires anywhere in the file.
            lo = max(1, start_line - slack) if has_span else 1
            base_hi = end_line + slack if has_span else 10**9
            pat_hi = base_hi + max(0, _net_added_lines(diff, file_path))
            base_hits = _in_region(base_lines, lo, base_hi)
            pat_hits = _in_region(pat_lines, lo, pat_hi)
            base_unread = [err for err in base_errs if isinstance(err, _Unreadable)]
            pat_unread = [err for err in pat_errs if isinstance(err, _Unreadable)]
            base_failed = [err for err in base_errs if not isinstance(err, _Unreadable)]
            if base_unread and not pat_hits and (pat_unread or not base_hits):
                result.detector = "cannot be judged by Semgrep"
                result.control = "skipped"
                result.reliable = False
                result.notes.append(
                    "Semgrep could not read the whole file before the patch: "
                    + _unread_note(base_unread, baseline_file, rel))
            elif pat_unread and not pat_hits and not (base_failed and not base_hits):
                result.detector = "patched file not fully readable"
                result.control = "ok" if base_hits else "FAILED"
                result.reliable = False
                # Semgrep can pass over a file without a word if it lacks what the rule looks
                # for, so only a match proves that the file before the patch was read.
                blame = base_hits and "syntax error" in pat_unread[0].lower()
                result.notes.append(
                    "Semgrep could not read the whole patched file"
                    + (", but it found the flaw before the patch. The patch may break the syntax: " if blame else ": ")
                    + _unread_note(pat_unread, patched_file, rel))
            elif (base_failed and not base_hits) or (pat_errs and not pat_hits):
                result.detector = "error"
                result.control = "skipped"
                result.reliable = False
                for err in (base_errs + pat_errs)[:3]:
                    result.notes.append(f"detector re-run: {str(err)[:300]}")
            else:
                result.detector = "silenced" if not pat_hits else "still-firing"
                if base_hits:
                    result.control = "ok"
                else:
                    result.control = "FAILED"
                    result.reliable = False
                    result.notes.append(
                        "negative control FAILED: detector did not fire "
                        "on the unpatched copy — the detector verdict "
                        "is not trustworthy"
                    )

        result.compile = _compile_annotation(
            runner, baseline_file, patched_file, timeout, result.notes,
        )

    return result


# ---------------------------------------------------------------------------
# Rendering (report surface — registered in report_writer_audit)
# ---------------------------------------------------------------------------


def render_gate_block(result: GateResult) -> str:
    """Markdown gate-results header for the saved patch artifact.

    Out-of-scope hunk descriptions embed diff header paths and notes
    may embed tool stderr — both LLM/target-derived, so everything
    dynamic passes through ``sanitise_string``.
    """
    from core.security.prompt_output_sanitise import sanitise_string

    lines = [
        "## Patch Gate (mechanical — annotates only, never auto-applies)",
        "",
        f"- format: {sanitise_string(result.format, max_chars=120)}",
    ]
    if result.gate != "ran":
        lines.append(f"- gate: {sanitise_string(result.gate, max_chars=120)}")
    for label, value in (
        ("scope", result.scope),
        ("apply", result.apply),
        ("detector", result.detector),
        ("control", result.control),
        ("compile", result.compile),
    ):
        if value:
            lines.append(f"- {label}: {sanitise_string(value, max_chars=200)}")
    lines.extend(f"  - out-of-scope: {sanitise_string(hunk, max_chars=200)}" for hunk in result.out_of_scope_hunks[:10])
    if not result.reliable:
        lines.append("- reliability: UNRELIABLE — see notes")
    lines.extend(f"- note: {sanitise_string(note, max_chars=300)}" for note in result.notes[:10])
    return "\n".join(lines) + "\n"
