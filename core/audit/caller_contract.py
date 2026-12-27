"""Caller-contract call-site digest for the review context.

Targets the caller-proof false-positive family: teardown / NULL-contract
hypotheses ("double free if called twice", "NULL deref if a caller
passes NULL") formed against a function reviewed in isolation, where
every actual call site upholds the assumed precondition.  The review
context's caller section shows only the first call line per caller with
one line of context — no guard windows, no post-call reuse, no
all-sites coverage — so the reviewer cannot weigh the hypothesis
against how the function is actually used.

This module builds a mechanical digest of ALL in-repo call sites for
contract-risk functions (teardown-named helpers and pointer-parameter
deallocation wrappers): per-site excerpts covering the guard window
above each call and the reuse window after it, plus an enumeration
honesty header derived from what actually executed — the method the
enumeration used (call graph vs bounded tree scan), whether the scan
hit its file cap, how many unresolved callers the graph reported, and
how many test-file sites were set aside.

Epistemics: "all N current callers uphold the precondition" is a
statement about the current tree, not the function — the contract stays
violated-in-waiting.  The digest therefore feeds the review prompt as
context the model weighs (report the concern at low confidence as an
API-robustness note when every enumerated site is clean); it never
stamps ``evidence_tool``, never promotes, and never refutes.  Static
enumeration misses indirect calls (function pointers, macros), and the
rendered digest says so.  No LLM calls.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from core.source.lines import split_lines

logger = logging.getLogger(__name__)

#: Render at most this many call sites in full.
MAX_SITES_RENDERED = 20
#: Above this many sites the digest declines to enumerate (ubiquitous
#: APIs like logging helpers: per-site evidence is noise at that scale
#: and the prompt cost is unbounded).
DECLINE_OVER_SITES = 25
#: Excerpt window around each call site.
_BEFORE_LINES = 6
_AFTER_LINES = 4
#: Per-line render cap — call-site lines come from the scanned repo.
_MAX_LINE_CHARS = 200
#: Brace-matching bound for inferring a definition's closing line.
_MAX_DEF_SCAN_LINES = 2000

# Teardown-shaped names: the stem vocabulary the ptr-lifecycle channel
# already uses for release events, plus init-inverse stems.
_TEARDOWN_NAME_RE = re.compile(
    r"(?:^|_)(?:free|destroy|release|put|teardown|cleanup|clear|"
    r"close|stop|fini|deinit|uninit)(?:_|$)",
    re.IGNORECASE,
)

# A deallocation-looking call.  The argument-binding check below keeps
# this from firing on every function that frees a local on an error
# path: only frees of a *parameter* (or a field of one) mark the
# function as a teardown wrapper.
# The prefix run before ``free`` is bounded: unbounded, a long
# identifier stuffed with ``free`` repeats makes every occurrence
# re-scan the rest of the word for the call parenthesis — quadratic
# on hostile source. Real dealloc-wrapper names sit far inside 256
# chars (trade-off: a longer name stops matching, versus an
# unbounded scan).
_DEALLOC_NAME = r"(?:\w{0,256}free\w*|\w+_(?:destroy|release|put|teardown))"


def _param_names(metadata: dict[str, Any]) -> list[str]:
    """Parameter names from checklist metadata (dicts or pairs)."""
    names: list[str] = []
    for p in metadata.get("parameters", []) or []:
        name = ""
        if isinstance(p, dict):
            name = str(p.get("name", ""))
        elif isinstance(p, (list, tuple)) and p:
            name = str(p[0] or "")
        if name and re.fullmatch(r"[A-Za-z_]\w*", name):
            names.append(name)
    return names


def is_contract_risk_function(
    function_name: str,
    metadata: dict[str, Any],
    source: str,
) -> bool:
    """Should this function get a caller-contract digest?

    True for teardown-named functions and for functions that pass one
    of their own parameters (or a field of one) to a
    deallocation-looking call — the wrapper shape behind
    "double free if called twice" / "NULL deref if caller passes NULL"
    hypotheses.  Deliberately narrow: the digest costs prompt tokens
    on every triggered review.
    """
    if _TEARDOWN_NAME_RE.search(function_name or ""):
        return True
    if not source:
        return False
    params = _param_names(metadata)
    if not params:
        return False
    param_alt = "|".join(re.escape(p) for p in params)
    # The optional '&' gates its own trailing whitespace: the naive
    # ``\s*&?\s*`` put two unbounded whitespace spans around it —
    # quadratic on a call-opening line ending in a whitespace run.
    dealloc_on_param = re.compile(
        rf"\b{_DEALLOC_NAME}\s*\(\s*(?:&\s*)?(?:{param_alt})\b",
        re.IGNORECASE,
    )
    return bool(dealloc_on_param.search(source))


def _is_test_file(rel_path: str) -> bool:
    """The same conventional test-file predicate the inventory
    call-graph path applies (``callers_of(exclude_test_files=True)``)
    — reused so the tree-scan fallback and the graph path exclude the
    same files instead of rendering a test-only caller as ordinary
    evidence.  False (keep the site) when the predicate is
    unavailable, matching a graph path that could not exclude either.
    """
    try:
        from core.analysis.reachability import _is_test_file as pred

        return pred(rel_path)
    except Exception:
        return False


def _enumeration_quality(
    inventory: dict[str, Any] | None,
    file_path: str,
    function_name: str,
) -> tuple[int | None, tuple[str, ...]]:
    """Keep unresolved caller counts separate from files with lost identities."""
    if not inventory:
        return None, ()
    try:
        from core.analysis.reachability import InternalFunction, callers_of

        result = callers_of(
            inventory,
            InternalFunction(file_path=file_path, name=function_name, line=0),
            exclude_test_files=True,
        )
        return (len(result.uncertain) + len(result.method_match_overinclusive),
                tuple(result.unresolved_files))
    except Exception:
        logger.debug(
            "caller_contract: callers_of failed for %s:%s",
            file_path, function_name, exc_info=True,
        )
        return None, ()


def _enumeration_uncertainty(
    inventory: dict[str, Any] | None, file_path: str, function_name: str,
) -> int | None:
    """Legacy count view: loss makes the caller count unknown, not zero."""
    count, unresolved = _enumeration_quality(inventory, file_path, function_name)
    return None if unresolved else count


def _infer_def_end(
    target_path: Path,
    rel_file: str,
    line_start: int,
) -> int:
    """Closing-brace line of the definition starting at ``line_start``,
    or ``line_start`` when it cannot be determined.

    C-family brace matching without string/comment parsing — good
    enough to keep a self-recursive call inside the body from counting
    as a call site when the caller did not supply ``line_end``; the
    fallback (span collapses to the signature line) only ever
    under-excludes, never hides a real external caller.
    """
    try:
        resolved = (target_path / rel_file).resolve()
        if not resolved.is_relative_to(target_path.resolve()):
            return line_start
    except OSError:
        return line_start
    # House-capped read (64 MiB budget): a planted blob must be
    # refused, not buffered — this runs on the default review path.
    from .context import _read_target_line_window

    start = max(0, line_start - 1)
    end = max(0, line_start - 1 + _MAX_DEF_SCAN_LINES)
    lines = _read_target_line_window(resolved, start, end, target_root=target_path)
    if lines is None:
        return line_start
    depth = 0
    opened = False
    for i, line in enumerate(lines, start=start):
        for ch in line:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth <= 0:
                    return i + 1
    return line_start


def _site_excerpt(
    target_path: Path,
    rel_file: str,
    line: int,
    file_cache: dict[str, list[str] | None],
) -> str:
    """Numbered excerpt around one call site (guard window above,
    reuse window below)."""
    if rel_file not in file_cache:
        try:
            resolved = (target_path / rel_file).resolve()
            if not resolved.is_relative_to(target_path.resolve()):
                file_cache[rel_file] = None
            else:
                # House-capped read (64 MiB budget): the FULL text of
                # every call-site file is cached here on the default
                # review path for contract-risk functions, amplified
                # per function — a planted blob must be refused, not
                # buffered (+200 MiB RSS for one 100 MiB file).
                from .context import _read_target_text

                text = _read_target_text(resolved, target_root=target_path)
                file_cache[rel_file] = (
                    split_lines(text) if text is not None else None
                )
        except OSError:
            file_cache[rel_file] = None
    lines = file_cache[rel_file]
    if not lines or line < 1 or line > len(lines):
        return ""
    start = max(0, line - 1 - _BEFORE_LINES)
    end = min(len(lines), line + _AFTER_LINES)
    return "\n".join(
        f"{i + 1:5d}{'>' if i + 1 == line else ' '} "
        f"{lines[i][:_MAX_LINE_CHARS]}"
        for i in range(start, end)
    )


def build_caller_contract_digest(
    target_path: Path,
    file_path: str,
    function_name: str,
    *,
    line_start: int = 0,
    line_end: int | None = None,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """All-in-repo-call-sites digest for one function, or None when
    nothing useful can be said (enumeration failed outright).

    Returns a dict:
        function, file: identity
        total_sites: int (all discovered, before any cap)
        sites: [{file, caller, line, excerpt}] (capped)
        declined: bool — too many sites to enumerate usefully
        enumeration: "call-graph" | "tree-scan" — the path that
            actually produced the sites (a present-but-unresolving
            inventory reports "tree-scan")
        scan_capped: bool — the bounded tree scan hit its file cap
        scanned_files: int — files the tree scan covered (0 for the
            call-graph path)
        uncertain_callers: int | None — graph edges it could not
            resolve definitively (None = the graph did not drive
            this enumeration)
        unresolved_graph_files: tuple[str, ...] — source files whose graph
            identities were lost; distinct from a count of possible callers
        test_sites_excluded: int — test-file call sites set aside,
            mirroring the graph path's test exclusion
    """
    try:
        from .api_boundary import _enumerate_call_sites_with_report

        def_end = line_end
        if line_start and not def_end:
            def_end = _infer_def_end(
                Path(target_path), file_path, line_start,
            )
        def_span = (line_start, def_end or line_start) if line_start else None
        sites, report = _enumerate_call_sites_with_report(
            Path(target_path),
            function_name,
            def_file=file_path,
            def_span=def_span,
            inventory=inventory,
        )
    except Exception:
        logger.debug(
            "caller_contract: enumeration failed for %s:%s",
            file_path, function_name, exc_info=True,
        )
        return None

    kept = [s for s in sites if not _is_test_file(s.get("file", ""))]
    test_excluded = len(sites) - len(kept)
    method = report.get("method", "tree-scan")
    graph_uncertain, graph_unresolved = _enumeration_quality(inventory, file_path, function_name)
    uncertain = graph_uncertain if method == "call-graph" else None
    unresolved_graph_files = tuple(sorted(set(graph_unresolved)
        | set(report.get("unresolved_graph_files") or ())))
    digest: dict[str, Any] = {
        "function": function_name,
        "file": file_path,
        "total_sites": len(kept),
        "sites": [],
        "declined": False,
        "enumeration": method,
        # The enumerator caps total sites, skips oversized files and
        # drops call-shaped matches whose argument list overflows the
        # span bound; each means the site list may be partial —
        # folded into the same incompleteness flag the render
        # already narrates.
        "scan_capped": bool(
            report.get("scan_capped")
            or report.get("site_capped")
            or report.get("span_capped")
            or report.get("size_skipped")
        ),
        "scanned_files": int(report.get("scanned_files", 0)),
        "uncertain_callers": uncertain,
        "unresolved_graph_files": unresolved_graph_files,
        "test_sites_excluded": test_excluded,
    }
    if len(kept) > DECLINE_OVER_SITES:
        digest["declined"] = True
        return digest

    file_cache: dict[str, list[str] | None] = {}
    tp = Path(target_path)
    for site in kept[:MAX_SITES_RENDERED]:
        excerpt = _site_excerpt(
            tp, site.get("file", ""), int(site.get("line", 0)), file_cache,
        )
        digest["sites"].append({
            "file": site.get("file", ""),
            "caller": site.get("caller", ""),
            "line": site.get("line", 0),
            "excerpt": excerpt,
        })
    return digest
