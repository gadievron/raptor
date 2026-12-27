"""Consistency comparators beyond the return census.

Phase-1 dimensions:

* **Flag/mode consistency** (§3.7) — "n opens use ``O_NOFOLLOW`` /
  ``0600``, 1 doesn't; n requests set ``verify=True``, 1 sets
  ``verify=False``". Peer group: same-callee sites with a
  constant-resolvable argument at the same position. For bitmask
  positions the majority vote is **per bit** (a flag present in
  ≥ 75 % of sites and absent in the deviant — set equality is too
  strict); for value/kwarg positions it is a value majority. The
  comparator is vocabulary-free; the Tier-A flag registry
  (:mod:`core.audit.fail_open_roles`, the single Tier-A home) only
  *grades* security relevance afterwards. Detection-grade throughout
  — mode differences are frequently intentional — so every receipt
  carries the ``-majority`` rule-id variant and promotes only through
  cross-namespace aggregation.

* **Error-path resource cleanup** (§3.2) — "n error paths
  free/unlock/close, 1 doesn't". Learned acquire/release pairs only
  (study domain-model ``paired_operations`` +
  ``contract_pairs.discover_project_verbs``); no hardcoded project
  API lists. Promote-capable only when the pair contract is learned
  AND the binding does not escape the function; ownership transfer is
  the classic intentional deviation → ``ownership-unresolved``.

All comparators ride the census's shared parse cache — zero LLM
calls, zero subprocesses.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any

from .callsite_consistency import (
    USAGE_TESTED,
    _KEYWORDS,
    _SECURITY_CALLEE_RE,
    _ScopeReadIndex,
    _callee_name_ts,
    _classify_usage_ts,
    _parse_source_cached,
)
from .fail_open_roles import SecurityFlag, security_flag_role
from .peer_evidence import FamilyMember, PeerEvidence, PeerExhibit
from typing import TYPE_CHECKING
from core.source.lines import slice_text, split_lines

if TYPE_CHECKING:
    from tree_sitter import Node

logger = logging.getLogger(__name__)

# Native source splitting is pure. Capture its binding before traversal:
# later callbacks must not replace the snapshot eager preparation made.
_CONSISTENCY_LINES_IMPL = split_lines
_CONSISTENCY_TYPE_IMPL = type
_CONSISTENCY_LEN_IMPL = len

try:
    from .ts_extract import (
        _CALL_TYPES,
        _find_enclosing_function,
        _get_func_name,
        _node_line,
        _node_text,
        _walk_descendants,
    )
    _TS_AVAILABLE = True
except ImportError:
    _TS_AVAILABLE = False

DIMENSION_FLAG_MODE = "flag-mode"
DIMENSION_CLEANUP = "cleanup"

MIN_GROUP_SITES = 3
CONSISTENCY_RATIO = 0.75

_FLAG_TOKEN_RE = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\b")
_INT_LITERAL_RE = re.compile(
    r"^(?:0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[0-7]*|[1-9]\d*)$",
)

# Bound the argument-position analysis (varargs tails are noise).
_MAX_ARG_POSITIONS = 6
_MAX_DEVIATIONS = 80


def _parse_int_literal(text: str) -> int | None:
    t = text.strip()
    if not _INT_LITERAL_RE.match(t):
        return None
    try:
        if t.lower().startswith("0x"):
            return int(t, 16)
        if t.lower().startswith("0o"):
            return int(t, base=0)
        if t.startswith("0") and len(t) > 1:
            return int(t, 8)
        return int(t)
    except ValueError:
        return None


@dataclass
class _ArgSite:
    """One call site's argument view."""

    file: str
    line: int
    enclosing_function: str
    args: list[str] = field(default_factory=list)
    kwargs: dict[str, str] = field(default_factory=dict)
    snippet: str = ""


@dataclass
class FlagModeDeviation:
    """One flag/mode outlier (§3.7). Always detection-grade."""

    callee: str
    position: str          # "arg2" | "kwarg:verify"
    kind: str              # "bitmask" | "value" | "kwarg"
    file: str
    line: int
    enclosing_function: str
    majority_repr: str
    deviant_repr: str
    n: int
    conforming: int
    security: SecurityFlag | None = None
    cwe: str = ""
    peer_evidence: PeerEvidence | None = None

    @property
    def ratio(self) -> float:
        return self.conforming / self.n if self.n else 0.0

    @property
    def description(self) -> str:
        graded = (
            f" [{self.cwe}: {self.security.role}]" if self.security
            else ""
        )
        return (
            f"{self.callee}({self.position}): "
            f"{self.conforming}/{self.n} sites use "
            f"{self.majority_repr}; this site uses "
            f"{self.deviant_repr}{graded}"
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "callee": self.callee,
            "position": self.position,
            "kind": self.kind,
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "majority": self.majority_repr,
            "deviant": self.deviant_repr,
            "n": self.n,
            "conforming": self.conforming,
            "ratio": round(self.ratio, 3),
            "cwe": self.cwe,
        }
        if self.security is not None:
            d["security_role"] = self.security.role
        if self.peer_evidence is not None:
            d["peer_evidence"] = self.peer_evidence.to_dict()
        return d


def _extract_arg_sites(
    source_texts: dict[str, str],
) -> dict[str, list[_ArgSite]]:
    """Per-callee argument views, one parse per file (shared cache).

    Per-file failure isolation: an extraction error skips that file
    (counted, logged) instead of aborting the dimension."""
    if not _TS_AVAILABLE:
        return {}
    by_callee: dict[str, list[_ArgSite]] = {}
    failed = 0
    for file_path, source in source_texts.items():
        try:
            _arg_sites_for_file(file_path, source, by_callee)
        except Exception:
            failed += 1
            logger.debug("consistency: arg-site extraction failed on %s",
                         file_path, exc_info=True)
    if failed:
        logger.warning(
            "consistency: arg-site extraction skipped %d file(s) that "
            "raised — peer groups may be smaller than the source set",
            failed,
        )
    return by_callee


def _arg_sites_for_file(
    file_path: str,
    source: str,
    by_callee: dict[str, list[_ArgSite]],
) -> None:
    tree, lang = _parse_source_cached(file_path, source)
    if tree is None or lang is None:
        return
    call_types = _CALL_TYPES.get(lang, ())
    if call_types:
        src = source.encode("utf-8", errors="replace")
        line_split = split_lines
        defer_lines = (_CONSISTENCY_TYPE_IMPL(source) is str and str.__len__(source) >= 16 * 1024
                       and line_split is _CONSISTENCY_LINES_IMPL)
        lines_pending = defer_lines
        lines = [] if lines_pending else line_split(source)
        for node in _walk_descendants(tree.root_node):
            if node.type not in call_types:
                continue
            callee = _callee_name_ts(node, lang, src)
            if not callee or callee in _KEYWORDS or len(callee) < 2:
                continue
            arg_node = node.child_by_field_name("arguments")
            if arg_node is None:
                continue
            args: list[str] = []
            kwargs: dict[str, str] = {}
            for child in arg_node.children:
                if not child.is_named or child.type == "comment":
                    continue
                if child.type == "keyword_argument":
                    kname = child.child_by_field_name("name")
                    kvalue = child.child_by_field_name("value")
                    if kname is not None and kvalue is not None:
                        kwargs[_node_text(kname, src)] = _node_text(
                            kvalue, src,
                        ).strip()
                    continue
                args.append(_node_text(child, src).strip())
            enclosing = _find_enclosing_function(node, lang)
            func_name = (
                _get_func_name(enclosing, lang, src)
                if enclosing else "<module>"
            )
            line = _node_line(node)
            if lines_pending:
                lines = line_split(source)
                lines_pending = False
            snippet = (
                lines[line - 1].strip()[:200]
                if 1 <= line <= len(lines) else ""
            )
            by_callee.setdefault(callee, []).append(_ArgSite(
                file=file_path,
                line=line,
                enclosing_function=func_name,
                args=args[:_MAX_ARG_POSITIONS],
                kwargs=kwargs,
                snippet=snippet,
            ))


def _flag_tokens(arg_text: str) -> frozenset[str] | None:
    """Bitmask view of an argument: UPPER_CASE flag tokens. None when
    the argument isn't a flag expression."""
    if "|" not in arg_text and not _FLAG_TOKEN_RE.fullmatch(arg_text.strip()):
        return None
    tokens = frozenset(_FLAG_TOKEN_RE.findall(arg_text))
    return tokens or None


def _resolve_value(
    arg_text: str, constants: dict[str, int] | None,
) -> int | None:
    lit = _parse_int_literal(arg_text)
    if lit is not None:
        return lit
    if constants and arg_text.strip() in constants:
        return constants[arg_text.strip()]
    return None


def _mode_grades_permissive(deviant: int, majority: int) -> bool:
    """Group/world-writable bits present in the deviant but not the
    majority (0666 among 0600 peers)."""
    return bool((deviant & 0o022) & ~(majority & 0o022))


def _peer_evidence_for(
    callee: str,
    position: str,
    deviant: _ArgSite,
    conforming_sites: list[_ArgSite],
    n: int,
) -> PeerEvidence:
    return PeerEvidence(
        dimension=DIMENSION_FLAG_MODE,
        formation="same_callee",
        group_key=f"{callee}[{position}]",
        n=n,
        conforming=len(conforming_sites),
        ratio=len(conforming_sites) / n if n else 0.0,
        deviant=PeerExhibit(deviant.file, deviant.line, deviant.snippet),
        exhibits=[
            PeerExhibit(s.file, s.line, s.snippet)
            for s in conforming_sites[:3]
        ],
        contract_source="majority",
        provenance=f"flag_mode:{position}",
    )


def detect_flag_mode_deviations(
    source_texts: dict[str, str],
    *,
    constants: dict[str, int] | None = None,
    min_sites: int = MIN_GROUP_SITES,
    ratio: float = CONSISTENCY_RATIO,
) -> list[FlagModeDeviation]:
    """Flag/mode consistency comparator (§3.7).

    *constants*: named-constant resolution table
    (``constant_resolution.build_unique_constants(...).as_int_dict()``)
    — reused, never reimplemented.
    """
    deviations: list[FlagModeDeviation] = []
    by_callee = _extract_arg_sites(source_texts)

    for callee, sites in sorted(by_callee.items()):
        if len(sites) < min_sites:
            continue

        # Positional analysis.
        max_pos = max(len(s.args) for s in sites)
        for pos in range(min(max_pos, _MAX_ARG_POSITIONS)):
            with_pos = [s for s in sites if len(s.args) > pos]
            if len(with_pos) < min_sites:
                continue
            position = f"arg{pos}"

            # Bitmask leg: per-bit majority. A position is a mask
            # only when some site actually combines flags — a bare
            # UPPER_CASE token alone is a named constant and belongs
            # to the value leg (where the resolution table decides).
            is_mask_position = any("|" in s.args[pos] for s in with_pos)
            token_sets = {
                id(s): _flag_tokens(s.args[pos]) for s in with_pos
            }
            flagged = [
                s for s in with_pos if token_sets[id(s)] is not None
            ]
            if is_mask_position and len(flagged) >= min_sites:
                all_tokens: set[str] = set()
                for s in flagged:
                    all_tokens |= token_sets[id(s)]  # type: ignore[arg-type]
                for token in sorted(all_tokens):
                    have = [
                        s for s in flagged if token in token_sets[id(s)]  # type: ignore[operator]
                    ]
                    lack = [
                        s for s in flagged
                        if token not in token_sets[id(s)]  # type: ignore[operator]
                    ]
                    if not lack or len(have) < len(flagged) * ratio \
                            or len(have) <= len(lack):
                        continue
                    sec = security_flag_role(token)
                    deviations.extend(FlagModeDeviation(
                            callee=callee,
                            position=position,
                            kind="bitmask",
                            file=s.file,
                            line=s.line,
                            enclosing_function=s.enclosing_function,
                            majority_repr=f"…|{token}",
                            deviant_repr=s.args[pos][:80],
                            n=len(flagged),
                            conforming=len(have),
                            security=sec,
                            cwe=sec.cwe if sec else "",
                            peer_evidence=_peer_evidence_for(
                                callee, f"{position}:{token}", s,
                                have, len(flagged),
                            ),
                        ) for s in lack)
                continue  # a bitmask position is not also a value one

            # Value leg: constant-resolvable majority.
            values = {
                id(s): _resolve_value(s.args[pos], constants)
                for s in with_pos
            }
            resolved = [s for s in with_pos if values[id(s)] is not None]
            if len(resolved) < min_sites \
                    or len(resolved) < len(with_pos) * ratio:
                continue
            counts: dict[int, int] = {}
            for s in resolved:
                counts[values[id(s)]] = counts.get(values[id(s)], 0) + 1  # type: ignore[index,arg-type]
            majority_value = max(counts, key=lambda v: counts[v])
            if counts[majority_value] < len(resolved) * ratio:
                continue
            conforming_sites = [
                s for s in resolved if values[id(s)] == majority_value
            ]
            for s in resolved:
                if values[id(s)] == majority_value:
                    continue
                sec = None
                cwe = ""
                if _mode_grades_permissive(values[id(s)], majority_value):  # type: ignore[arg-type]
                    cwe = "CWE-732"
                deviations.append(FlagModeDeviation(
                    callee=callee,
                    position=position,
                    kind="value",
                    file=s.file,
                    line=s.line,
                    enclosing_function=s.enclosing_function,
                    majority_repr=f"0o{majority_value:o}",
                    deviant_repr=s.args[pos][:80],
                    n=len(resolved),
                    conforming=len(conforming_sites),
                    security=sec,
                    cwe=cwe,
                    peer_evidence=_peer_evidence_for(
                        callee, position, s, conforming_sites,
                        len(resolved),
                    ),
                ))

        # Keyword-argument analysis (value majority per kwarg name).
        kwarg_names: set[str] = set()
        for s in sites:
            kwarg_names |= set(s.kwargs)
        for kname in sorted(kwarg_names):
            with_kw = [s for s in sites if kname in s.kwargs]
            if len(with_kw) < min_sites:
                continue
            counts_s: dict[str, int] = {}
            for s in with_kw:
                v = s.kwargs[kname]
                counts_s[v] = counts_s.get(v, 0) + 1
            majority_v = max(counts_s, key=lambda v: counts_s[v])
            if counts_s[majority_v] < len(with_kw) * ratio:
                continue
            conforming_sites = [
                s for s in with_kw if s.kwargs[kname] == majority_v
            ]
            sec = security_flag_role(kname)
            for s in with_kw:
                if s.kwargs[kname] == majority_v:
                    continue
                deviations.append(FlagModeDeviation(
                    callee=callee,
                    position=f"kwarg:{kname}",
                    kind="kwarg",
                    file=s.file,
                    line=s.line,
                    enclosing_function=s.enclosing_function,
                    majority_repr=f"{kname}={majority_v}",
                    deviant_repr=f"{kname}={s.kwargs[kname]}",
                    n=len(with_kw),
                    conforming=len(conforming_sites),
                    security=sec,
                    cwe=sec.cwe if sec else "",
                    peer_evidence=_peer_evidence_for(
                        callee, f"kwarg:{kname}", s, conforming_sites,
                        len(with_kw),
                    ),
                ))

        if len(deviations) >= _MAX_DEVIATIONS:
            break

    deviations.sort(
        key=lambda d: (d.security is None, -d.ratio, d.file, d.line),
    )
    return deviations[:_MAX_DEVIATIONS]


# ── error-path resource cleanup (§3.2) ──────────────────────────────


@dataclass(frozen=True)
class LearnedPair:
    """One learned acquire/release contract pair. Learned only —
    study domain-model ``paired_operations`` or ``contract_pairs``
    verb mining; there is no static fallback list here."""

    acquire: str
    release: str
    kind: str          # "alloc_free" | "lock_unlock" | "mutex" | ...
    source: str        # "domain_model" | "project_verbs"
    provenance: str    # e.g. "paired_operations:mutex"


def learned_cleanup_pairs(
    domain_model: dict[str, Any] | None,
    function_names: set[str] | None = None,
) -> list[LearnedPair]:
    """Acquire/release pairs from the learned surfaces (§3.2):
    domain-model ``paired_operations`` (the proven seam), plus
    ``contract_pairs.discover_project_verbs`` verb pairs bound to the
    actual function names present in the inventory."""
    pairs: list[LearnedPair] = []
    seen: set[tuple[str, str]] = set()

    for entry in (domain_model or {}).get("paired_operations") or []:
        if not isinstance(entry, dict):
            continue
        acquire = str(entry.get("acquire") or "").split("(")[0].strip()
        release = str(entry.get("release") or "").split("(")[0].strip()
        kind = str(entry.get("kind") or "").lower() or "discovered"
        if not acquire or not release:
            continue
        key = (acquire, release)
        if key in seen:
            continue
        seen.add(key)
        pairs.append(LearnedPair(
            acquire=acquire,
            release=release,
            kind=kind,
            source="domain_model",
            provenance=f"paired_operations:{kind}",
        ))

    if function_names:
        try:
            from core.concepts.contract_pairs import discover_project_verbs
            verb_pairs = discover_project_verbs(
                [{"name": n} for n in sorted(function_names)],
            )
        except Exception:
            logger.debug("cleanup pairs: verb discovery failed",
                         exc_info=True)
            verb_pairs = []
        by_prefix: dict[str, list[str]] = {}
        for name in function_names:
            head = name.split("_", 1)[0]
            by_prefix.setdefault(head, []).append(name)
        for producer_verbs, consumer_verbs, kind in verb_pairs:
            for pverb in producer_verbs:
                for acquire in by_prefix.get(pverb, ()):
                    stem = acquire[len(pverb):]
                    if not stem.startswith("_"):
                        continue
                    for cverb in consumer_verbs:
                        release = f"{cverb}{stem}"
                        if release not in function_names:
                            continue
                        key = (acquire, release)
                        if key in seen:
                            continue
                        seen.add(key)
                        pairs.append(LearnedPair(
                            acquire=acquire,
                            release=release,
                            kind=getattr(kind, "value", str(kind)),
                            source="project_verbs",
                            provenance=(
                                f"project_verbs:{pverb}/{cverb}"
                            ),
                        ))
    return pairs


@dataclass
class CleanupDeviation:
    """One error path / sibling caller that omits the learned release."""

    pair: LearnedPair
    leg: str               # "intra_path" | "cross_function"
    file: str
    line: int              # deviant return line / function line
    enclosing_function: str
    binding: str           # captured resource variable ("" if unnamed)
    n: int                 # paths / sibling callers compared
    conforming: int
    ownership_transfer: bool = False
    peer_evidence: PeerEvidence | None = None

    @property
    def ratio(self) -> float:
        return self.conforming / self.n if self.n else 0.0

    @property
    def description(self) -> str:
        what = (
            "error paths release" if self.leg == "intra_path"
            else "sibling callers release"
        )
        suffix = (
            " (binding escapes — ownership transfer unresolved)"
            if self.ownership_transfer else ""
        )
        return (
            f"{self.conforming}/{self.n} {what} "
            f"{self.pair.acquire}()'s resource via "
            f"{self.pair.release}(); this path does not{suffix}"
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "acquire": self.pair.acquire,
            "release": self.pair.release,
            "pair_source": self.pair.source,
            "provenance": self.pair.provenance,
            "leg": self.leg,
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "binding": self.binding,
            "n": self.n,
            "conforming": self.conforming,
            "ratio": round(self.ratio, 3),
            "ownership_transfer": self.ownership_transfer,
        }
        if self.peer_evidence is not None:
            d["peer_evidence"] = self.peer_evidence.to_dict()
        return d


_RETURN_LINE_RE = re.compile(r"^\s*return\b")


# Admission limits bound extra retention between prepass dimensions;
# exceeding them never limits extraction or changes comparator inputs.
_SHARED_SPAN_MAX_CHARS = 1_000_000
_SHARED_SPAN_MAX_FUNCTIONS = 4096
_SHARED_SPAN_MAX_LINES = 16_384


@dataclass
class FunctionSpanMemo:
    """Read-only spans shared within one prepass, never across runs."""

    source_items: tuple[tuple[str, str], ...] = ()
    spans: list[tuple[str, str, int, list[str]]] | None = None


def _function_spans(
    source_texts: dict[str, str],
    *,
    _memo: FunctionSpanMemo | None = None,
) -> list[tuple[str, str, int, list[str]]]:
    """(file, function, start_line, body_lines) per function, on the
    shared parse cache.

    Per-file failure isolation: an extraction error skips that file
    (counted, logged) instead of aborting the dimension."""
    if not _TS_AVAILABLE:
        return []
    source_items = None
    if _memo is not None:
        if (len(source_texts) <= _SHARED_SPAN_MAX_FUNCTIONS
                and all(type(path) is str and type(source) is str
                        for path, source in source_texts.items())
                and sum(map(len, source_texts.values())) <= _SHARED_SPAN_MAX_CHARS):
            source_items = tuple(source_texts.items())
            if _memo.spans is not None and _memo.source_items == source_items:
                return _memo.spans
        _memo.spans = None
        _memo.source_items = ()
    spans: list[tuple[str, str, int, list[str]]] = []
    failed = 0
    complete = True
    for file_path, source in source_texts.items():
        try:
            complete = _function_spans_for_file(file_path, source, spans) and complete
        except Exception:
            failed += 1
            logger.debug("consistency: span extraction failed on %s",
                         file_path, exc_info=True)
    if failed:
        logger.warning(
            "consistency: span extraction skipped %d file(s) that "
            "raised — span-based dimensions see a smaller source set",
            failed,
        )
    if (_memo is not None and source_items is not None and not failed and complete
            and len(spans) <= _SHARED_SPAN_MAX_FUNCTIONS
            and sum(len(body) for _, _, _, body in spans) <= _SHARED_SPAN_MAX_LINES
            and sum(len(line) for _, _, _, body in spans for line in body)
            <= _SHARED_SPAN_MAX_CHARS):
        _memo.source_items = source_items
        _memo.spans = spans
    return spans


#: Public spelling of :func:`_function_spans` — cross-module
#: consumers (uniform-absence, clone-drift, the mutation corpus)
#: import the extraction surface by this name; the underscore
#: spelling stays as the in-module idiom. Rename the pair together.
#: (Distinct from ``field_census.function_spans``, which extracts
#: one source string into FunctionSpan records.)
function_spans = _function_spans


def _function_spans_for_file(
    file_path: str,
    source: str,
    spans: list[tuple[str, str, int, list[str]]],
) -> bool:
    from .ts_extract import _FUNCTION_TYPES
    tree, lang = _parse_source_cached(file_path, source)
    if tree is None or lang is None:
        return False
    func_types = _FUNCTION_TYPES.get(lang, ())
    if not func_types:
        return False
    src = source.encode("utf-8", errors="replace")
    line_split = split_lines
    defer_lines = (_CONSISTENCY_TYPE_IMPL(source) is str and str.__len__(source) >= 16 * 1024
                   and line_split is _CONSISTENCY_LINES_IMPL)
    lines_pending = defer_lines
    lines = [] if lines_pending else line_split(source)
    for node in _walk_descendants(tree.root_node):
        if node.type not in func_types:
            continue
        name = _get_func_name(node, lang, src)
        start = node.start_point[0] + 1
        end = node.end_point[0] + 1
        if lines_pending:
            lines = line_split(source)
            lines_pending = False
        spans.append((file_path, name, start, lines[start - 1:end]))
    return True


def _acquire_binding(body: list[str], acquire: str) -> tuple[int, str]:
    """(0-based line offset, binding name) of the first capturing
    acquire call, or (-1, "")."""
    pattern = re.compile(
        rf"(?:^|\W)(?:(\w+)\s*(?:=|:=)\s*)?{re.escape(acquire)}\s*\(",
    )
    for idx, line in enumerate(body):
        m = pattern.search(line)
        if m:
            return idx, m.group(1) or ""
    return -1, ""


def _binding_escapes(body: list[str], binding: str) -> bool:
    """Ownership transfer: the binding is returned or stored beyond
    the function's locals (§3.2 escape check)."""
    if not binding:
        return False
    esc = re.compile(
        rf"\breturn\s+{re.escape(binding)}\b"
        rf"|(?:->|\.)\w+\s*=\s*{re.escape(binding)}\b"
        rf"|\*\s*\w+\s*=\s*{re.escape(binding)}\b",
    )
    return any(esc.search(line) for line in body)


def detect_cleanup_deviations(
    source_texts: dict[str, str],
    pairs: list[LearnedPair],
    *,
    min_group: int = MIN_GROUP_SITES,
    ratio: float = CONSISTENCY_RATIO,
    _span_memo: FunctionSpanMemo | None = None,
) -> list[CleanupDeviation]:
    """Error-path resource cleanup comparator (§3.2), two legs:

    * intra-function: return segments after the acquisition, majority
      of which release — extends ``intra_function``'s cleanup-set
      majority with learned pairs;
    * cross-function: sibling callers of the same acquirer, majority
      of which release somewhere in their body.

    Deviations where the binding escapes the function carry
    ``ownership_transfer=True`` — the verdict layer maps those to
    ``ownership-unresolved`` (the classic intentional deviation).
    """
    if not pairs:
        return []
    deviations: list[CleanupDeviation] = []
    spans = (_function_spans(source_texts) if _span_memo is None
             else _function_spans(source_texts, _memo=_span_memo))

    for pair in pairs:
        release_re = re.compile(
            rf"(?:^|\W){re.escape(pair.release)}\s*\(",
        )

        # Cross-function leg: every function calling the acquirer.
        acquirers: list[tuple[str, str, int, list[str], str, int]] = []
        for file_path, name, start, body in spans:
            a_idx, binding = _acquire_binding(body, pair.acquire)
            if a_idx >= 0:
                acquirers.append((file_path, name, start, body, binding, a_idx))

        if len(acquirers) >= min_group:
            # Keep each function's computed vote. Repeated list membership
            # below compared every acquirer against all releasing bodies.
            release_flags = [
                any(release_re.search(line) for line in a[3])
                for a in acquirers
            ]
            releasing = [a for a, released in zip(acquirers, release_flags) if released]
            if len(releasing) >= len(acquirers) * ratio:
                exhibits = [
                    PeerExhibit(a[0], a[2], f"{a[1]} releases via "
                                            f"{pair.release}()")
                    for a in releasing[:3]
                ]
                for a, released in zip(acquirers, release_flags):
                    if released:
                        continue
                    file_path, name, start, body, binding, _ = a
                    escapes = _binding_escapes(body, binding)
                    deviations.append(CleanupDeviation(
                        pair=pair,
                        leg="cross_function",
                        file=file_path,
                        line=start,
                        enclosing_function=name,
                        binding=binding,
                        n=len(acquirers),
                        conforming=len(releasing),
                        ownership_transfer=escapes,
                        peer_evidence=PeerEvidence(
                            dimension=DIMENSION_CLEANUP,
                            formation="same_callee",
                            group_key=(
                                f"{pair.acquire}/{pair.release}"
                            ),
                            n=len(acquirers),
                            conforming=len(releasing),
                            ratio=len(releasing) / len(acquirers),
                            deviant=PeerExhibit(
                                file_path, start,
                                f"{name} never calls "
                                f"{pair.release}()",
                            ),
                            exhibits=exhibits,
                            contract_source=(
                                "domain_model"
                                if pair.source == "domain_model"
                                else "convention"
                            ),
                            provenance=pair.provenance,
                        ),
                    ))

        # Intra-function leg: return segments after the acquisition.
        for file_path, name, start, body, binding, a_idx in acquirers:
            segments: list[tuple[int, bool]] = []  # (ret line, released)
            released = False
            for idx in range(a_idx + 1, len(body)):
                if release_re.search(body[idx]):
                    released = True
                if _RETURN_LINE_RE.match(body[idx]):
                    segments.append((start + idx, released))
                    released = False
            if len(segments) < min_group:
                continue
            conforming = [s for s in segments if s[1]]
            if len(conforming) < len(segments) * ratio:
                continue
            for ret_line, was_released in segments:
                if was_released:
                    continue
                seg_body = body  # escape judged function-wide
                escapes = _binding_escapes(seg_body, binding)
                deviations.append(CleanupDeviation(
                    pair=pair,
                    leg="intra_path",
                    file=file_path,
                    line=ret_line,
                    enclosing_function=name,
                    binding=binding,
                    n=len(segments),
                    conforming=len(conforming),
                    ownership_transfer=escapes,
                    peer_evidence=PeerEvidence(
                        dimension=DIMENSION_CLEANUP,
                        formation="branch",
                        group_key=(
                            f"{file_path}:{name}:"
                            f"{pair.acquire}/{pair.release}"
                        ),
                        n=len(segments),
                        conforming=len(conforming),
                        ratio=len(conforming) / len(segments),
                        deviant=PeerExhibit(
                            file_path, ret_line,
                            f"return path without {pair.release}()",
                        ),
                        exhibits=[
                            PeerExhibit(
                                file_path, line_no,
                                f"return path releasing via "
                                f"{pair.release}()",
                            )
                            for line_no, ok in segments if ok
                        ][:3],
                        contract_source=(
                            "domain_model"
                            if pair.source == "domain_model"
                            else "convention"
                        ),
                        provenance=pair.provenance,
                    ),
                ))

    deviations.sort(key=lambda d: (d.file, d.line))
    return deviations[:_MAX_DEVIATIONS]


# ── argument-shape consistency (§3.6) ───────────────────────────────
#
# "9 callers pass sizeof(buf), 1 passes sizeof(ptr); n pass len,
# 1 passes capacity." Peer group: same-callee, same-argument-position
# sites. Each argument expression is classified into a shape class:
#
# * ``sizeof_array`` / ``sizeof_pointer`` / ``sizeof_deref`` /
#   ``sizeof_type`` — the identifier's declared kind is resolved by a
#   tree-sitter declaration lookup inside the enclosing function
#   (parameters included); a ``sizeof`` over a *pointer-typed*
#   identifier where the siblings size the pointed-to buffer is a
#   deterministic type fact (CWE-467) — the one promote-capable
#   sub-case, carried as the ``type_witness`` contract source;
# * ``stem_length`` / ``stem_size`` / ``stem_capacity`` /
#   ``stem_count`` — universal English identifier stems (not project
#   vocabulary), the length-vs-capacity confusion class (CWE-131);
# * ``literal`` / ``variable`` / ``expr`` — literal-vs-variable
#   variance (CWE-805 when a literal majority meets a variable
#   deviant or vice versa).
#
# Statistic (two-tier, per §2.3's registry-vs-majority split):
# n ≥ ``ARGSHAPE_MIN_SITES`` classified sites at the position, and
#
# * statistical shapes (stems, literal-vs-variable) need majority
#   ratio ≥ ``ARGSHAPE_RATIO`` (0.9 — legitimate shape variance is
#   high, stricter than the other dimensions);
# * the type-witness sub-case needs only ``CONSISTENCY_RATIO``
#   (0.75) — the declared-type fact is the premise, the sibling
#   majority is corroboration, not evidence.
#
# Minority strictly smaller in both tiers. Everything except the
# type-witness sub-case is detection-grade
# (``consistency:argument-shape-majority``).

DIMENSION_ARGUMENT_SHAPE = "argument-shape"

ARGSHAPE_MIN_SITES = 4
ARGSHAPE_RATIO = 0.9

# Every optional atom gates its own whitespace span: the naive
# ``\s*\(?\s*(\**)\s*…(\[..\])?\s*\)?`` stacked unbounded whitespace
# spans around optional atoms, and a ``sizeof``-opening argument
# ending in a long whitespace run made the engine try every split of
# the run between them — cubic even at the anchored match call.
# Match set unchanged; absent stars now capture None instead of ''
# (the consumer truth-tests the group).
_SIZEOF_ARG_RE = re.compile(
    r"^sizeof\s*(?:\(\s*)?(?:(\*+)\s*)?([A-Za-z_]\w*)"
    r"\s*(?:(\[[^\]]*\])\s*)?\)?$",
)
_TYPEISH_RE = re.compile(
    r"^(?:struct|union|enum)\b|_t$|^u?int\d+_t$",
)
_IDENT_ONLY_RE = re.compile(r"^[A-Za-z_]\w*$")

# Universal (non-project) identifier stems for the length-vs-capacity
# class. Substring match on the lowercased identifier.
_SHAPE_STEMS = (
    ("stem_capacity", ("capacity", "cap")),
    ("stem_length", ("length", "len")),
    ("stem_size", ("size", "sz")),
    ("stem_count", ("count", "cnt", "num")),
)

_SIZEOF_SHAPES = frozenset({
    "sizeof_array", "sizeof_pointer", "sizeof_deref", "sizeof_type",
    "sizeof_other",
})


@dataclass
class _ShapeSite:
    """One call site's argument shape at a fixed position."""

    file: str
    line: int
    enclosing_function: str
    shape: str
    arg_text: str
    detail: str = ""      # type-witness detail for sizeof shapes
    snippet: str = ""


def _declared_kind(func_node, name: str, src: bytes) -> tuple[str, str]:
    """(kind, declaration text) for *name* inside *func_node*.

    Kind is ``pointer`` / ``array`` / ``value`` / `""` (not declared
    here). Declarations and parameter declarations both count; the
    kind comes from the declarator chain between the declaration node
    and the identifier (``pointer_declarator`` / ``array_declarator``).
    """
    if func_node is None:
        return "", ""
    decl_types = (
        "declaration", "parameter_declaration", "field_declaration",
    )
    for node in _walk_descendants(func_node):
        if node.type not in decl_types:
            continue
        ident = None
        for n in _walk_descendants(node):
            if n.type in ("identifier", "field_identifier") \
                    and _node_text(n, src) == name:
                ident = n
                break
        if ident is None:
            continue
        kind = "value"
        walker = ident.parent
        while walker is not None and walker is not node.parent:
            if walker.type == "array_declarator":
                kind = "array"
                break
            if walker.type == "pointer_declarator":
                kind = "pointer"
                break
            walker = walker.parent
        decl_text = _node_text(node, src).strip()[:120]
        return kind, decl_text
    return "", ""


def _classify_arg_shape(
    arg_text: str,
    func_node,
    src: bytes,
    *,
    _declaration_cache: dict[tuple[int | None, str], tuple[str, str]] | None = None,
) -> tuple[str, str]:
    """(shape class, detail) for one argument expression."""
    text = arg_text.strip()
    m = _SIZEOF_ARG_RE.match(text)
    if text.startswith("sizeof") and m:
        stars, ident, subscript = m.group(1), m.group(2), m.group(3)
        if stars or subscript:
            # sizeof(*p) / sizeof(p[0]) size the pointed-to element.
            return "sizeof_deref", ident
        if _declaration_cache is None:
            kind, decl = _declared_kind(func_node, ident, src)
        else:
            # Tree node IDs distinguish same-named/nested functions. This
            # memo belongs to one file/tree and keeps only short results.
            key = (func_node.id if func_node is not None else None, ident)
            if key in _declaration_cache:
                kind, decl = _declaration_cache[key]
            else:
                kind, decl = _declared_kind(func_node, ident, src)
                if len(_declaration_cache) < 256:
                    _declaration_cache[key] = (kind, decl)
        if kind == "pointer":
            return "sizeof_pointer", decl or ident
        if kind == "array":
            return "sizeof_array", decl or ident
        if kind == "value":
            return "sizeof_other", decl or ident
        if _TYPEISH_RE.search(ident):
            return "sizeof_type", ident
        return "sizeof_other", ident
    if text.startswith("sizeof"):
        return "sizeof_type", text[:80]
    if _parse_int_literal(text) is not None:
        return "literal", ""
    if _IDENT_ONLY_RE.match(text):
        lowered = text.lower()
        for shape, stems in _SHAPE_STEMS:
            if any(s in lowered for s in stems):
                return shape, text
        return "variable", text
    return "expr", ""


@dataclass
class ArgShapeDeviation:
    """One argument-shape outlier (§3.6)."""

    callee: str
    position: str          # "arg2"
    file: str
    line: int
    enclosing_function: str
    majority_shape: str
    deviant_shape: str
    deviant_arg: str
    detail: str            # declaration text for the type witness
    n: int
    conforming: int
    type_witness: bool = False
    cwe: str = ""
    peer_evidence: PeerEvidence | None = None

    @property
    def ratio(self) -> float:
        return self.conforming / self.n if self.n else 0.0

    @property
    def description(self) -> str:
        witness = (
            f" [type witness: {self.detail}]" if self.type_witness
            else ""
        )
        return (
            f"{self.callee}({self.position}): {self.conforming}/"
            f"{self.n} sites pass a {self.majority_shape} argument; "
            f"this site passes {self.deviant_arg!r} "
            f"({self.deviant_shape}){witness}"
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "callee": self.callee,
            "position": self.position,
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "majority_shape": self.majority_shape,
            "deviant_shape": self.deviant_shape,
            "deviant_arg": self.deviant_arg,
            "n": self.n,
            "conforming": self.conforming,
            "ratio": round(self.ratio, 3),
            "type_witness": self.type_witness,
            "cwe": self.cwe,
        }
        if self.detail:
            d["detail"] = self.detail
        if self.peer_evidence is not None:
            d["peer_evidence"] = self.peer_evidence.to_dict()
        return d


def _argshape_cwe(majority: str, deviant: str) -> str:
    if majority in _SIZEOF_SHAPES or deviant in _SIZEOF_SHAPES:
        return "CWE-467"
    if majority.startswith("stem_") and deviant.startswith("stem_"):
        return "CWE-131"
    if {majority, deviant} & {"literal"}:
        return "CWE-805"
    return "CWE-131"


def _extract_shape_sites(
    source_texts: dict[str, str],
) -> dict[tuple[str, int], list[_ShapeSite]]:
    """Per (callee, position) shape views, one parse per file.

    Per-file failure isolation: an extraction error skips that file
    (counted, logged) instead of aborting the dimension."""
    if not _TS_AVAILABLE:
        return {}
    by_key: dict[tuple[str, int], list[_ShapeSite]] = {}
    failed = 0
    for file_path, source in source_texts.items():
        try:
            _shape_sites_for_file(file_path, source, by_key)
        except Exception:
            failed += 1
            logger.debug("consistency: shape-site extraction failed on "
                         "%s", file_path, exc_info=True)
    if failed:
        logger.warning(
            "consistency: shape-site extraction skipped %d file(s) "
            "that raised — peer groups may be smaller than the "
            "source set", failed,
        )
    return by_key


def _shape_sites_for_file(
    file_path: str,
    source: str,
    by_key: dict[tuple[str, int], list[_ShapeSite]],
) -> None:
    tree, lang = _parse_source_cached(file_path, source)
    if tree is None or lang is None:
        return
    call_types = _CALL_TYPES.get(lang, ())
    if call_types:
        src = source.encode("utf-8", errors="replace")
        line_split = split_lines
        defer_lines = (_CONSISTENCY_TYPE_IMPL(source) is str and str.__len__(source) >= 16 * 1024
                       and line_split is _CONSISTENCY_LINES_IMPL)
        lines_pending = defer_lines
        lines = [] if lines_pending else line_split(source)
        # Repeated sizeof(name) arguments share the same declaration
        # search. Admission is bounded; overflow still searches normally.
        declaration_cache: dict[tuple[int | None, str], tuple[str, str]] = {}
        for node in _walk_descendants(tree.root_node):
            if node.type not in call_types:
                continue
            callee = _callee_name_ts(node, lang, src)
            if not callee or callee in _KEYWORDS or len(callee) < 2:
                continue
            arg_node = node.child_by_field_name("arguments")
            if arg_node is None:
                continue
            enclosing = _find_enclosing_function(node, lang)
            func_name = (
                _get_func_name(enclosing, lang, src)
                if enclosing else "<module>"
            )
            line = _node_line(node)
            snippet = ""
            snippet_len = len
            snippet_pending = (defer_lines and _CONSISTENCY_TYPE_IMPL(line) is int
                               and snippet_len is _CONSISTENCY_LEN_IMPL)
            if not snippet_pending:
                if lines_pending:
                    lines = line_split(source)
                    lines_pending = False
                snippet = (
                    lines[line - 1].strip()[:200]
                    if 1 <= line <= len(lines) else ""
                )
            pos = 0
            for child in arg_node.children:
                if not child.is_named or child.type in {"comment", "keyword_argument"}:
                    continue
                if pos >= _MAX_ARG_POSITIONS:
                    break
                if snippet_pending:
                    if lines_pending:
                        lines = line_split(source)
                        lines_pending = False
                    snippet = (
                        lines[line - 1].strip()[:200]
                        if 1 <= line <= snippet_len(lines) else ""
                    )
                    snippet_pending = False
                arg_text = _node_text(child, src).strip()
                shape, detail = _classify_arg_shape(
                    arg_text, enclosing, src,
                    _declaration_cache=declaration_cache,
                )
                by_key.setdefault((callee, pos), []).append(_ShapeSite(
                    file=file_path,
                    line=line,
                    enclosing_function=func_name,
                    shape=shape,
                    arg_text=arg_text[:80],
                    detail=detail,
                    snippet=snippet,
                ))
                pos += 1


def detect_argument_shape_deviations(
    source_texts: dict[str, str],
    *,
    min_sites: int = ARGSHAPE_MIN_SITES,
    ratio: float = ARGSHAPE_RATIO,
) -> list[ArgShapeDeviation]:
    """Argument-shape consistency comparator (§3.6). See the section
    docstring for shape classes, the type-witness sub-case and bounds.
    """
    deviations: list[ArgShapeDeviation] = []
    for (callee, pos), sites in sorted(_extract_shape_sites(
            source_texts).items()):
        if len(sites) < min_sites:
            continue
        counts: dict[str, int] = {}
        for s in sites:
            counts[s.shape] = counts.get(s.shape, 0) + 1
        majority_shape = max(counts, key=lambda k: counts[k])
        if counts[majority_shape] < len(sites) * CONSISTENCY_RATIO:
            continue
        conforming = [s for s in sites if s.shape == majority_shape]
        if len(conforming) == len(sites) \
                or len(sites) - len(conforming) >= len(conforming):
            continue
        statistical_tier = counts[majority_shape] >= len(sites) * ratio
        for s in sites:
            if s.shape == majority_shape:
                continue
            if s.shape in ("expr", "variable") \
                    and majority_shape in ("expr", "variable"):
                continue  # no signal between the catch-all classes
            witness = (
                s.shape == "sizeof_pointer"
                and majority_shape in ("sizeof_array", "sizeof_deref")
            )
            if not witness and not statistical_tier:
                continue  # 0.9 floor for the statistical shapes
            deviations.append(ArgShapeDeviation(
                callee=callee,
                position=f"arg{pos}",
                file=s.file,
                line=s.line,
                enclosing_function=s.enclosing_function,
                majority_shape=majority_shape,
                deviant_shape=s.shape,
                deviant_arg=s.arg_text,
                detail=s.detail,
                n=len(sites),
                conforming=len(conforming),
                type_witness=witness,
                cwe=_argshape_cwe(majority_shape, s.shape),
                peer_evidence=PeerEvidence(
                    dimension=DIMENSION_ARGUMENT_SHAPE,
                    formation="same_callee",
                    group_key=f"{callee}[arg{pos}]",
                    n=len(sites),
                    conforming=len(conforming),
                    ratio=len(conforming) / len(sites),
                    deviant=PeerExhibit(s.file, s.line, s.snippet),
                    exhibits=[
                        PeerExhibit(c.file, c.line, c.snippet)
                        for c in conforming[:3]
                    ],
                    contract_source=(
                        "type_witness" if witness else "majority"
                    ),
                    provenance=(
                        f"type_witness:{s.detail}" if witness
                        else f"argument_shape:{majority_shape}"
                    ),
                ),
            ))
            if len(deviations) >= _MAX_DEVIATIONS:
                break
        if len(deviations) >= _MAX_DEVIATIONS:
            break
    deviations.sort(
        key=lambda d: (not d.type_witness, d.file, d.line),
    )
    return deviations[:_MAX_DEVIATIONS]


# ── interface-implementor parity (§3.8) ─────────────────────────────
#
# "n implementors of the same interface validate, 1 doesn't." Peer
# groups are NOT formed here — they come from the layered resolver
# (``core.analysis.peer_groups``): dispatch-table members (L2),
# same-type cohorts (L4), route families (L10) and interface slots
# (L7 — ops-struct slot / subclass-override census), the layers whose
# membership is a mechanical fact rather than a naming heuristic.
# The comparator is the existing property-vector majority vote
# (``sibling_analysis.find_asymmetries``) over structural safety
# properties (auth check, null guard, bounds guard, error handling —
# the in-tree property regexes, no project vocabulary). Route-family
# members additionally vote their recorded auth-decorator presence
# as its OWN two-valued property — a decoration fact, deliberately
# NEVER folded into the body-evidence ``auth_check`` vote (see the
# adapter note in :func:`detect_interface_deviations`).
#
# Escalation-only (§3.8): interface members legitimately differ (a
# read-only op skipping the write-permission check is correct), so
# every receipt is detection-grade (``consistency:interface-majority``)
# and promotes only through cross-namespace aggregation. Statistic:
# ≥ 3 implementors with bodies, majority ratio ≥ 0.75, minority
# strictly smaller (``find_asymmetries``' own rule).

DIMENSION_INTERFACE = "interface"

INTERFACE_MIN_GROUP = MIN_GROUP_SITES

# Family-size CEILING at comparator intake — for every formation
# layer (the floors above are mins; until now no max existed at the
# point where groups enter a vote). Both directions: an uncapped
# family turns one hub group into a whole-tree blob where a single
# deviant among hundreds is noise for the N-vs-K vote (and multiplies
# per-member body extraction); too low splits genuinely wide
# interface families. 32 matches the formation layers' own member-cap
# class (route/slot 32, binary/type-cohort 24), so honest producers
# are unaffected — the ceiling is the backstop for producers that do
# not cap. Selection at the ceiling is seeded-random, never a
# sortable prefix: member names are attacker-chosen text, and a
# deterministic cut would let a hostile repo name the deviant past it.
MAX_FAMILY_MEMBERS = 32


def _intake_capped(members: list[Any]) -> tuple[list[Any], bool]:
    """Apply :data:`MAX_FAMILY_MEMBERS` at comparator intake.

    Returns ``(members, capped)`` — order-preserving under the
    ceiling, seeded-random survivors above it (see the constant's
    rationale)."""
    if len(members) <= MAX_FAMILY_MEMBERS:
        return members, False
    import os
    import random as _random

    rnd = _random.Random(os.urandom(16))
    keep = set(rnd.sample(range(len(members)), MAX_FAMILY_MEMBERS))
    return [m for i, m in enumerate(members) if i in keep], True


#: Public spelling of :func:`_intake_capped` — cross-module consumers
#: (the negative-space intake) import the ceiling by this name; the
#: underscore spelling stays as the in-module idiom. Rename the pair
#: together.
intake_capped = _intake_capped

# Peer-group layers whose membership is mechanical (L2 dispatch-site
# extraction, L4 type-cohort index, L10 route families, L7
# interface-slot census). Literal strings by convention here; the
# route and interface-slot entries are pinned against
# ``peer_groups.GROUP_TYPE_ROUTE_FAMILY`` /
# ``interface_slots.GROUP_TYPE_INTERFACE_SLOT`` by test so drift dies
# loudly instead of the frozenset silently missing the layer.
_INTERFACE_GROUP_TYPES = frozenset({
    "dispatch_site", "type_cohort", "route_family", "interface_slot",
})

_ROUTE_FAMILY_GROUP_TYPE = "route_family"

# The route layer's two-valued auth-decoration property (literal for
# the same reason; pinned against peer_groups.ROUTE_AUTH_PROPERTY by
# test). Voted as its own property on route-family groups only — a
# DECORATION fact ("carries the auth decorator"), never a protection
# claim (chain entries do not prove wrapping) and never an input to
# the body-evidence ``auth_check`` vote.
_ROUTE_AUTH_PRESENCE_PROPERTY = "route_auth_decorator_present"

# Property → CWE, per the §3.8 set (auth omission is CWE-862; the
# validation-shaped properties map to the broad input-validation
# class, deliberately NOT added to CONSISTENCY_CWES — this dimension
# is prepass-lead-only and must not widen the CWE dispatch surface).
_INTERFACE_PROPERTY_CWE = {
    "auth_check": "CWE-862",
    _ROUTE_AUTH_PRESENCE_PROPERTY: "CWE-862",
    "null_guard": "CWE-20",
    "bounds_guard": "CWE-20",
    "error_handling": "CWE-20",
}


_INTERFACE_PROPERTY_MAX_ENTRIES = 256
_INTERFACE_PROPERTY_MAX_CHARS = 1_000_000


@dataclass
class InterfacePropertyMemo:
    """Bounded body-only property scans shared within one prepass.

    Keys are exact body strings, so independent family/name resolution
    remains each consumer's responsibility. Returned dicts are isolated:
    route-specific facts must never enter the shared body census.
    """

    properties: dict[str, dict[str, bool]] = field(default_factory=dict)
    retained_chars: int = 0


def _interface_properties(
    body: str, *, _memo: InterfacePropertyMemo | None = None,
) -> dict[str, bool]:
    if (_memo is not None and len(body) <= _INTERFACE_PROPERTY_MAX_CHARS
            and body in _memo.properties):
        return dict(_memo.properties[body])
    from .sibling_analysis import (
        _AUTH_CHECK_RE,
        _BOUNDS_GUARD_RE,
        _ERROR_RETURN_RE,
        _NULL_GUARD_RE,
    )
    props = {
        "auth_check": bool(_AUTH_CHECK_RE.search(body)),
        "null_guard": bool(_NULL_GUARD_RE.search(body)),
        "bounds_guard": bool(_BOUNDS_GUARD_RE.search(body)),
        "error_handling": bool(_ERROR_RETURN_RE.search(body)),
    }
    if (_memo is not None and len(_memo.properties) < _INTERFACE_PROPERTY_MAX_ENTRIES
            and _memo.retained_chars + len(body) <= _INTERFACE_PROPERTY_MAX_CHARS):
        _memo.properties[body] = dict(props)
        _memo.retained_chars += len(body)
    return props


#: Public spelling of :func:`_interface_properties` — cross-module
#: consumers (uniform-absence) import the property census by this
#: name; the underscore spelling stays as the in-module idiom. Rename
#: the pair together.
interface_properties = _interface_properties


@dataclass
class InterfaceDeviation:
    """One implementor lacking a property its interface peers share."""

    group_id: str
    property_name: str
    file: str
    line: int
    enclosing_function: str
    n: int
    conforming: int
    cwe: str
    #: When the family exceeded MAX_FAMILY_MEMBERS at intake, the
    #: ORIGINAL resolved size — the vote ran over a seeded sample of
    #: n members, and the description says so (0 = no sampling).
    sampled_from: int = 0
    peer_evidence: PeerEvidence | None = None

    @property
    def ratio(self) -> float:
        return self.conforming / self.n if self.n else 0.0

    @property
    def description(self) -> str:
        # Decoration facts get decoration wording: the lead claims a
        # DIFFERENCE in decoration, never that the peers perform (or
        # are protected by) an auth check — a recorded decorator may
        # not wrap the registered callable.
        if self.property_name == _ROUTE_AUTH_PRESENCE_PROPERTY:
            base = (
                f"{self.conforming}/{self.n} implementors in "
                f"{self.group_id} carry the auth decorator; "
                f"{self.enclosing_function} does not"
            )
        else:
            base = (
                f"{self.conforming}/{self.n} implementors in "
                f"{self.group_id} perform {self.property_name}; "
                f"{self.enclosing_function} does not"
            )
        if self.sampled_from:
            base += (
                f" (vote over a seeded sample of {self.n} of the "
                f"family's {self.sampled_from} members)"
            )
        return base

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "group_id": self.group_id,
            "property": self.property_name,
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "n": self.n,
            "conforming": self.conforming,
            "ratio": round(self.ratio, 3),
            "cwe": self.cwe,
        }
        if self.sampled_from:
            d["sampled_from"] = self.sampled_from
        if self.peer_evidence is not None:
            d["peer_evidence"] = self.peer_evidence.to_dict()
        return d


def detect_interface_deviations(
    source_texts: dict[str, str],
    peer_groups: list[Any] | None,
    *,
    min_group: int = INTERFACE_MIN_GROUP,
    ratio: float = CONSISTENCY_RATIO,
    _span_memo: FunctionSpanMemo | None = None,
    _property_memo: InterfacePropertyMemo | None = None,
) -> list[InterfaceDeviation]:
    """Interface-implementor parity comparator (§3.8). See the
    section docstring for group sources, properties and bounds."""
    if not peer_groups:
        return []
    from .sibling_analysis import SiblingGroup, find_asymmetries

    spans = (_function_spans(source_texts) if _span_memo is None
             else _function_spans(source_texts, _memo=_span_memo))
    by_key: dict[tuple[str, str], tuple[int, str]] = {}
    by_name: dict[str, tuple[str, int, str]] = {}
    for file_path, name, start, lines in spans:
        body = "\n".join(lines)
        by_key.setdefault((file_path, name), (start, body))
        by_name.setdefault(name, (file_path, start, body))

    deviations: list[InterfaceDeviation] = []
    for group in peer_groups:
        gtype = getattr(group, "sibling_type", "")
        gtype = getattr(gtype, "value", gtype)
        if gtype not in _INTERFACE_GROUP_TYPES:
            continue
        siblings = list(getattr(group, "siblings", []) or [])
        if len(siblings) < min_group:
            continue

        resolved = []
        for s in siblings:
            hit = by_key.get((s.file, s.function))
            if hit is not None:
                resolved.append((s, hit[0], hit[1]))
                continue
            named = by_name.get(s.function)
            if named is not None:
                resolved.append((s, named[1], named[2]))
        if len(resolved) < min_group:
            continue
        # Family-size ceiling (see MAX_FAMILY_MEMBERS): the vote runs
        # over a bounded, unchoosable sample of an oversized family —
        # and every receipt SAYS so (in-band degradation: a reviewer
        # must never read "31/32 conform" as the whole family).
        total_resolved = len(resolved)
        resolved, intake_capped = _intake_capped(resolved)

        def _member_properties(
            s: Any, body: str,
        ) -> dict[str, bool]:
            props = (_interface_properties(body) if _property_memo is None
                     else _interface_properties(body, _memo=_property_memo))
            # Route-family adapter: the L10 layer stamps every
            # member with a two-valued auth-DECORATION fact; it is
            # voted as its own property so a decoration deviant
            # surfaces ("peers carry the auth decorator, this one
            # doesn't"). Deliberately NOT folded into ``auth_check``:
            # chain entries do not prove wrapping (a decorator above
            # the registration decorator protects nothing), so
            # target-authored decorator text must never be able to
            # raise a member's ``auth_check`` and mask a
            # body-evidence lead. Body evidence keeps that vote to
            # itself, in both directions. Truncated/unknown chains
            # were excluded at family formation; a member without
            # the stamp simply does not vote on it.
            if gtype == _ROUTE_FAMILY_GROUP_TYPE:
                sp = getattr(s, "properties", None) or {}
                stamped = sp.get(_ROUTE_AUTH_PRESENCE_PROPERTY)
                if isinstance(stamped, bool):
                    props[_ROUTE_AUTH_PRESENCE_PROPERTY] = stamped
            return props

        from .sibling_analysis import SiblingPath
        voting = SiblingGroup(
            group_id=group.group_id,
            sibling_type=group.sibling_type,
            description=getattr(group, "description", ""),
            siblings=[
                SiblingPath(
                    label=s.function,
                    file=s.file,
                    function=s.function,
                    line=line,
                    properties=_member_properties(s, body),
                )
                for s, line, body in resolved
            ],
        )
        line_of = {s.function: line for s, line, _ in resolved}
        file_of = {s.function: s.file for s, line, _ in resolved}

        for asym in find_asymmetries(voting):
            # Security direction only: the minority LACKS the
            # property the majority performs.
            if str(asym.majority_value).lower() != "true" \
                    or str(asym.minority_value).lower() != "false":
                continue
            if asym.confidence < ratio:
                continue
            def _phrase(fn: str, *, positive: bool) -> str:
                # Decoration wording for the decoration fact (see
                # the InterfaceDeviation.description note).
                if asym.property_name == _ROUTE_AUTH_PRESENCE_PROPERTY:
                    return (f"{fn} carries the auth decorator"
                            if positive else
                            f"{fn} does not carry the auth decorator")
                return (f"{fn} performs {asym.property_name}"
                        if positive else
                        f"{fn} lacks {asym.property_name}")

            conforming_names = sorted(
                line_of.keys() - set(asym.minority_siblings),
            )
            exhibits = [
                PeerExhibit(
                    file_of.get(fn, ""), line_of.get(fn, 0),
                    _phrase(fn, positive=True),
                )
                for fn in conforming_names[:3]
            ]
            family = [
                FamilyMember(
                    file_of.get(fn, ""), fn, line_of.get(fn, 0),
                )
                for fn in conforming_names
            ]
            total = asym.majority_count + asym.minority_count
            for fn in asym.minority_siblings:
                deviations.append(InterfaceDeviation(
                    group_id=group.group_id,
                    property_name=asym.property_name,
                    file=file_of.get(fn, ""),
                    line=line_of.get(fn, 0),
                    enclosing_function=fn,
                    n=total,
                    conforming=asym.majority_count,
                    cwe=_INTERFACE_PROPERTY_CWE.get(
                        asym.property_name, "CWE-20",
                    ),
                    sampled_from=(
                        total_resolved if intake_capped else 0
                    ),
                    peer_evidence=PeerEvidence(
                        dimension=DIMENSION_INTERFACE,
                        formation="interface",
                        group_key=group.group_id,
                        n=total,
                        conforming=asym.majority_count,
                        ratio=asym.confidence,
                        deviant=PeerExhibit(
                            file_of.get(fn, ""), line_of.get(fn, 0),
                            _phrase(fn, positive=False),
                        ),
                        exhibits=exhibits,
                        family=list(family),
                        contract_source="majority",
                        # In-band sampling marker: the vote ran over
                        # a seeded sample of an oversized family.
                        provenance=(
                            f"interface:{gtype}:{asym.property_name}"
                            + (
                                f":sampled{len(resolved)}"
                                f"of{total_resolved}"
                                if intake_capped else ""
                            )
                        ),
                    ),
                ))
                if len(deviations) >= _MAX_DEVIATIONS:
                    break
            if len(deviations) >= _MAX_DEVIATIONS:
                break
        if len(deviations) >= _MAX_DEVIATIONS:
            break
    deviations.sort(key=lambda d: (d.file, d.line, d.property_name))
    return deviations


# ── ordering (A-then-B) consistency (§3.5) ──────────────────────────
#
# "n sites do check-then-use, 1 does use-then-check." Peer group:
# functions calling the same callee *pair* (same-callee-pair sites —
# the census's site index generalised to pairs). Consensus is the
# majority first-occurrence order across the group; the deviant is the
# strict minority. Detection-grade THROUGHOUT (rule-id
# ``consistency:ordering-majority``): call order is often semantically
# forced by data dependencies the comparator cannot see, so a
# consensus-only deviation never promotes alone (design §3.5 —
# catalog-matched orders stay ``transform_sequence`` territory).
#
# Flavors are structural, never claimed beyond their witness:
#
# * ``check-before-use`` — the majority-first callee's return feeds a
#   truth test at the majority sites (census usage == tested);
# * ``toctou-shape`` — check-before-use AND the deviant's two calls
#   share an argument identifier (a mechanical same-resource witness;
#   CWE-367 *shape* only — no race window is proven, so the receipt
#   stays detection-grade and says so);
# * ``init-before-use`` — the majority-first callee is the acquire of
#   a *learned* pair (§3.2 sources; no hardcoded vocabulary);
# * ``sequence`` — order consensus with no stronger witness (CWE-696).
#
# Deviants whose order is data-forced (the deviant's earlier call
# binds a value the later call consumes) are returned with
# ``data_dependent=True`` — the verdict layer maps those to the
# enumerated ``order-data-dependent`` inconclusive reason instead of
# emitting a lead.
#
# Bounds: ≥ ``ORDERING_MIN_GROUP`` functions per pair, consensus ratio
# ≥ ``CONSISTENCY_RATIO``, minority strictly smaller; at most
# ``_MAX_EVENTS_PER_FUNCTION`` call events per function and
# ``_MAX_ORDER_PAIRS`` pairs per run (largest groups first); pairs are
# eligible only when a callee is security-relevant (structural stem
# regex) or the pair is learned.

DIMENSION_ORDERING = "ordering"

ORDERING_MIN_GROUP = MIN_GROUP_SITES
_MAX_EVENTS_PER_FUNCTION = 60
_MAX_ORDER_PAIRS = 300
_MAX_ARG_IDENTS = 12


@dataclass
class _CallEvent:
    """One call, in function order, with the structural facts the
    ordering comparator votes on."""

    callee: str
    line: int
    tested: bool
    lhs_names: frozenset[str]
    arg_idents: frozenset[str]
    snippet: str


def _call_lhs_names(call_node, src: bytes) -> frozenset[str]:
    """Identifiers the call's result is bound to (empty when the call
    is not the RHS of an assignment/declaration)."""
    from .callsite_consistency import (
        _ASSIGN_LHS_FIELDS,
        _TRANSPARENT_TYPES,
        _contains,
        _lhs_identifiers,
    )
    node = call_node
    while node.parent is not None:
        parent = node.parent
        lhs_field = _ASSIGN_LHS_FIELDS.get(parent.type)
        if lhs_field is not None:
            lhs = parent.child_by_field_name(lhs_field)
            if lhs is not None and _contains(lhs, call_node):
                return frozenset()
            return frozenset(
                n for n in _lhs_identifiers(lhs, src) if n and n != "_"
            )
        if parent.type in _TRANSPARENT_TYPES:
            node = parent
            continue
        return frozenset()
    return frozenset()


def _call_arg_idents(call_node: Node, src: bytes) -> frozenset[str]:
    """Identifier tokens inside the call's argument list."""
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return frozenset()
    idents: set[str] = set()
    for n in _walk_descendants(args):
        if n.type in ("identifier", "field_identifier", "name"):
            text = _node_text(n, src)
            if text and text != "_" and text not in _KEYWORDS:
                idents.add(text)
            if len(idents) >= _MAX_ARG_IDENTS:
                break
    return frozenset(idents)


# Operation-local reuse only. Large inputs/results retain the legacy
# re-extraction path rather than extending their memory lifetime between
# dimensions. These are admission limits, never analysis limits.
_SHARED_EVENT_MAX_SOURCE_CHARS = 1_000_000
_SHARED_EVENT_MAX_EVENTS = 4096


@dataclass
class CallEventMemo:
    """Successful call-event extraction shared by one prepass.

    Consumers only read events. Source items include order and exact text;
    changed inputs miss. No trees or source-sized line lists are retained.
    """

    source_items: tuple[tuple[str, str], ...] = ()
    events: dict[tuple[str, str], list[_CallEvent]] | None = None


def _extract_call_events(
    source_texts: dict[str, str],
    *,
    _memo: CallEventMemo | None = None,
) -> dict[tuple[str, str], list[_CallEvent]]:
    """Ordered call events per (file, function), on the shared parse
    cache. Capped at ``_MAX_EVENTS_PER_FUNCTION`` events.

    Per-file failure isolation: an extraction error skips that file
    (counted, logged) instead of aborting the dimension."""
    if not _TS_AVAILABLE:
        return {}
    source_items = None
    if _memo is not None:
        if (len(source_texts) <= _SHARED_EVENT_MAX_EVENTS
                and all(type(path) is str and type(source) is str
                for path, source in source_texts.items())
                and sum(map(len, source_texts.values())) <= _SHARED_EVENT_MAX_SOURCE_CHARS):
            source_items = tuple(source_texts.items())
            if _memo.events is not None and _memo.source_items == source_items:
                return _memo.events
        _memo.events = None
        _memo.source_items = ()
    events: dict[tuple[str, str], list[_CallEvent]] = {}
    failed = 0
    complete = True
    for file_path, source in source_texts.items():
        try:
            complete = _call_events_for_file(file_path, source, events) and complete
        except Exception:
            failed += 1
            logger.debug("consistency: call-event extraction failed on "
                         "%s", file_path, exc_info=True)
    if failed:
        logger.warning(
            "consistency: call-event extraction skipped %d file(s) "
            "that raised — event-based dimensions see a smaller "
            "source set", failed,
        )
    if (_memo is not None and source_items is not None and not failed and complete
            and sum(map(len, events.values())) <= _SHARED_EVENT_MAX_EVENTS):
        _memo.source_items = source_items
        _memo.events = events
    return events


def _call_events_for_file(
    file_path: str,
    source: str,
    events: dict[tuple[str, str], list[_CallEvent]],
) -> bool:
    tree, lang = _parse_source_cached(file_path, source)
    if tree is None or lang is None:
        return False
    call_types = _CALL_TYPES.get(lang, ())
    if not call_types:
        return False
    src = source.encode("utf-8", errors="replace")
    line_split = split_lines
    defer_lines = (_CONSISTENCY_TYPE_IMPL(source) is str and str.__len__(source) >= 16 * 1024
                   and line_split is _CONSISTENCY_LINES_IMPL)
    lines_pending = defer_lines
    lines = [] if lines_pending else line_split(source)
    # One read index per file: the per-site fallback would rebuild a
    # full scope index for every call site, costing more than the
    # per-site walk it replaced.
    read_index = _ScopeReadIndex(tree.root_node, src)
    for node in _walk_descendants(tree.root_node):
        if node.type not in call_types:
            continue
        callee = _callee_name_ts(node, lang, src)
        if not callee or callee in _KEYWORDS or len(callee) < 2:
            continue
        enclosing = _find_enclosing_function(node, lang)
        if enclosing is None:
            continue
        func_name = _get_func_name(enclosing, lang, src)
        key = (file_path, func_name)
        bucket = events.setdefault(key, [])
        if len(bucket) >= _MAX_EVENTS_PER_FUNCTION:
            continue
        line = _node_line(node)
        if lines_pending:
            lines = line_split(source)
            lines_pending = False
        bucket.append(_CallEvent(
            callee=callee,
            line=line,
            tested=_classify_usage_ts(node, lang, src, index=read_index)
            == USAGE_TESTED,
            lhs_names=_call_lhs_names(node, src),
            arg_idents=_call_arg_idents(node, src),
            snippet=(
                lines[line - 1].strip()[:200]
                if 1 <= line <= len(lines) else ""
            ),
        ))
    return True


@dataclass
class OrderingDeviation:
    """One function whose A/B call order contradicts the consensus."""

    first_op: str          # the majority-first callee
    second_op: str         # the majority-second callee
    file: str
    line: int              # deviant's (out-of-order) earlier call line
    enclosing_function: str
    flavor: str            # check-before-use | toctou-shape |
                           #   init-before-use | sequence
    cwe: str
    n: int                 # functions voting on the pair's order
    conforming: int
    data_dependent: bool = False
    peer_evidence: PeerEvidence | None = None

    @property
    def ratio(self) -> float:
        return self.conforming / self.n if self.n else 0.0

    @property
    def description(self) -> str:
        suffix = {
            "toctou-shape": (
                " [TOCTOU shape: both calls share an argument — no "
                "race window proven, detection grade]"
            ),
            "check-before-use": " [majority tests the first call]",
            "init-before-use": " [learned acquire precedes use]",
        }.get(self.flavor, "")
        return (
            f"{self.conforming}/{self.n} functions call "
            f"{self.first_op}() before {self.second_op}(); "
            f"{self.enclosing_function} orders them the other way"
            f"{suffix}"
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "first_op": self.first_op,
            "second_op": self.second_op,
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "flavor": self.flavor,
            "cwe": self.cwe,
            "n": self.n,
            "conforming": self.conforming,
            "ratio": round(self.ratio, 3),
            "data_dependent": self.data_dependent,
        }
        if self.peer_evidence is not None:
            d["peer_evidence"] = self.peer_evidence.to_dict()
        return d


def _first_events(
    evs: list[_CallEvent],
) -> dict[str, _CallEvent]:
    firsts: dict[str, _CallEvent] = {}
    for ev in evs:
        if ev.callee not in firsts:
            firsts[ev.callee] = ev
    return firsts


def detect_ordering_deviations(
    source_texts: dict[str, str],
    *,
    pairs: list[LearnedPair] | None = None,
    min_group: int = ORDERING_MIN_GROUP,
    ratio: float = CONSISTENCY_RATIO,
    _event_memo: CallEventMemo | None = None,
) -> list[OrderingDeviation]:
    """Ordering consistency comparator (§3.5). See the section
    docstring above for flavors, honesty rules and bounds."""
    events = (_extract_call_events(source_texts) if _event_memo is None
              else _extract_call_events(source_texts, _memo=_event_memo))
    if not events:
        return []
    acquires = {p.acquire for p in (pairs or [])}
    learned_pairs = {(p.acquire, p.release) for p in (pairs or [])}

    # Pair census: functions in which both callees appear, keyed by
    # the sorted callee pair.
    firsts_by_func = {
        key: _first_events(evs) for key, evs in events.items()
    }
    group: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for key, firsts in firsts_by_func.items():
        callees = sorted(firsts)
        for i, a in enumerate(callees):
            for b in callees[i + 1:]:
                if not (
                    _SECURITY_CALLEE_RE.search(a)
                    or _SECURITY_CALLEE_RE.search(b)
                    or (a, b) in learned_pairs
                    or (b, a) in learned_pairs
                ):
                    continue
                group.setdefault((a, b), []).append(key)

    candidates = sorted(
        (
            (pair, funcs) for pair, funcs in group.items()
            if len(funcs) >= min_group
        ),
        key=lambda item: (-len(item[1]), item[0]),
    )[:_MAX_ORDER_PAIRS]

    deviations: list[OrderingDeviation] = []
    for (a, b), funcs in candidates:
        a_first: list[tuple[str, str]] = []
        b_first: list[tuple[str, str]] = []
        for key in funcs:
            firsts = firsts_by_func[key]
            ev_a, ev_b = firsts[a], firsts[b]
            if ev_a.line == ev_b.line:
                continue  # same-line composition — no order signal
            (a_first if ev_a.line < ev_b.line else b_first).append(key)
        n = len(a_first) + len(b_first)
        if n < min_group:
            continue
        if len(a_first) == len(b_first):
            continue
        majority, minority = (
            (a_first, b_first) if len(a_first) > len(b_first)
            else (b_first, a_first)
        )
        if not minority or len(majority) < n * ratio:
            continue
        first_op, second_op = (
            (a, b) if majority is a_first else (b, a)
        )

        # Flavor, from structural witnesses only.
        tested_votes = sum(
            1 for key in majority
            if firsts_by_func[key][first_op].tested
        )
        check_flavor = tested_votes * 2 >= len(majority)
        exhibits = []
        for key in majority[:3]:
            firsts = firsts_by_func[key]
            ev_f, ev_s = firsts[first_op], firsts[second_op]
            exhibits.append(PeerExhibit(
                key[0], ev_f.line,
                f"{first_op}() @L{ev_f.line} precedes "
                f"{second_op}() @L{ev_s.line} in {key[1]}",
            ))

        for key in minority:
            firsts = firsts_by_func[key]
            ev_early = firsts[second_op]   # deviant calls this first
            ev_late = firsts[first_op]
            # Data-dependency: the deviant's earlier call binds a name
            # the later call consumes — the observed order is forced.
            data_dep = bool(ev_early.lhs_names & ev_late.arg_idents)
            shared_arg = bool(ev_early.arg_idents & ev_late.arg_idents)
            if check_flavor and shared_arg:
                flavor, cwe = "toctou-shape", "CWE-367"
            elif check_flavor:
                flavor, cwe = "check-before-use", "CWE-696"
            elif first_op in acquires:
                flavor, cwe = "init-before-use", "CWE-908"
            else:
                flavor, cwe = "sequence", "CWE-696"
            deviations.append(OrderingDeviation(
                first_op=first_op,
                second_op=second_op,
                file=key[0],
                line=ev_early.line,
                enclosing_function=key[1],
                flavor=flavor,
                cwe=cwe,
                n=n,
                conforming=len(majority),
                data_dependent=data_dep,
                peer_evidence=PeerEvidence(
                    dimension=DIMENSION_ORDERING,
                    formation="same_callee_pair",
                    group_key=f"{first_op}->{second_op}",
                    n=n,
                    conforming=len(majority),
                    ratio=len(majority) / n,
                    deviant=PeerExhibit(
                        key[0], ev_early.line,
                        f"{second_op}() @L{ev_early.line} precedes "
                        f"{first_op}() @L{ev_late.line} in {key[1]}",
                    ),
                    exhibits=exhibits,
                    contract_source="majority",
                    provenance=f"ordering:{flavor}",
                ),
            ))
            if len(deviations) >= _MAX_DEVIATIONS:
                return deviations
    deviations.sort(key=lambda d: (d.file, d.line))
    return deviations

# ── sanitize-before-sink (§3.3) ─────────────────────────────────────
#
# "n call sites sanitize before the sink, 1 doesn't." Peer group:
# call sites of the same sink, cross-file — the same-sink former the
# design's shared-machinery section plans. The sink and sanitizer
# vocabulary is NEVER hardcoded here: the comparator receives both as
# parameters, assembled by the prepass from the landed vocab
# machinery (operator ``status: sink`` annotations, learned IRIS
# ``sink``/``sanitiser`` specs — the sanitiser reader is the
# suppression-gated tool-corroborated one — and the context-map sink
# catalog, which already merges the taxonomy and the discovered
# wrapper sinks). No vocabulary in → no deviations out.
#
# "Sanitizes-first" per site, on the census's call-event view (the
# ``_extract_call_events`` pass the ordering dimension already
# built): a census-visible sanitizer call dominates the sink arg's
# flow when either
#
# * the sanitizer is applied inline to the sink argument
#   (``sink(escape(x))`` — the sanitizer identifier appears inside
#   the sink's argument list), or
# * an earlier call event in the same enclosing function invokes a
#   sanitizer and shares flow with the sink's arguments (the
#   sanitizer's result binding, or its own argument, appears among
#   the sink's argument identifiers) — the preceding-in-function
#   window approximation the ``api_boundary`` dominating-guard
#   precedent established.
#
# Statistic (§3.3): n ≥ ``MIN_GROUP_SITES`` sites of the same sink,
# sanitize-first ratio ≥ ``CONSISTENCY_RATIO``, minority strictly
# smaller. Escalation-only by default: context may sanitize upstream
# and strength differences can be deliberate, so every receipt is
# detection-grade (``consistency:sanitize-sink-majority``) — EXCEPT
# when the sink convention is operator-annotated (a human-grade
# ``status: sink`` annotation is a registry-grade convention witness)
# AND the majority meets the promote-adjacent floor
# (``RATIO_PROMOTE``): then the deviant carries ``contract_source:
# annotation`` and is promote-capable through the verdict layer.
#
# Premise split with the fail-open channel (§5.1, composition note):
# this dimension's premise is sanitizer-call *presence* dominating
# the sink argument (a contract/majority sweep). Failure-*handling*
# premises — "the sanitizer's return is ignored / its failure falls
# open" — are role machinery and stay fail_open / return-check
# territory: a site that calls the sanitizer but discards its result
# is CONFORMING here (presence is satisfied), and the census's
# acknowledged-discard handoff plus the orchestrator's
# fail_open-adjudicated (file, line) dedup own that case end to end.
# This comparator never binds a security role and never emits a
# fail-open handoff.

DIMENSION_SANITIZE_SINK = "sanitize-sink"

# Promote-adjacent majority floor shared by the §3 dimensions ("≥ 0.9
# for anything promote-adjacent" — stricter than the 0.75 lead floor).
RATIO_PROMOTE = 0.9


@dataclass
class SanitizeSinkDeviation:
    """One same-sink call site lacking the majority's sanitizer."""

    sink: str
    sink_source: str       # "annotation" | "iris_spec" | "context_map"
    file: str
    line: int
    enclosing_function: str
    n: int
    conforming: int
    cwe: str = ""          # per sink class, from the sink catalog
    annotated: bool = False   # human-grade operator-annotated sink
    peer_evidence: PeerEvidence | None = None

    @property
    def ratio(self) -> float:
        return self.conforming / self.n if self.n else 0.0

    @property
    def registry_grade(self) -> bool:
        """Operator-annotated convention at the promote-adjacent
        majority floor (§3.3's only promote-capable shape)."""
        return self.annotated and self.ratio >= RATIO_PROMOTE

    @property
    def description(self) -> str:
        graded = f" [{self.cwe}]" if self.cwe else ""
        witness = (
            " [operator-annotated sink convention]" if self.annotated
            else ""
        )
        return (
            f"{self.conforming}/{self.n} call sites of {self.sink}() "
            f"sanitize the argument first; this site passes it "
            f"unsanitized{graded}{witness}"
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "sink": self.sink,
            "sink_source": self.sink_source,
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "n": self.n,
            "conforming": self.conforming,
            "ratio": round(self.ratio, 3),
        }
        d["cwe"] = self.cwe
        d["annotated"] = self.annotated
        if self.peer_evidence is not None:
            d["peer_evidence"] = self.peer_evidence.to_dict()
        return d


def _dominating_sanitizer(
    events: list[_CallEvent],
    sink_ev: _CallEvent,
    sanitizers: frozenset[str] | set[str],
) -> tuple[str, int] | None:
    """(sanitizer, line) dominating *sink_ev*'s argument flow, or
    None. See the section docstring for the two accepted shapes."""
    inline = sink_ev.arg_idents & sanitizers
    if inline:
        return sorted(inline)[0], sink_ev.line
    for ev in events:
        if ev.line > sink_ev.line or ev is sink_ev:
            continue
        if ev.callee not in sanitizers:
            continue
        if (ev.lhs_names & sink_ev.arg_idents) \
                or (ev.arg_idents & sink_ev.arg_idents):
            return ev.callee, ev.line
    return None


def detect_sanitize_sink_deviations(
    source_texts: dict[str, str],
    sinks: dict[str, dict[str, Any]],
    sanitizers: frozenset[str] | set[str],
    *,
    min_sites: int = MIN_GROUP_SITES,
    ratio: float = CONSISTENCY_RATIO,
    _event_memo: CallEventMemo | None = None,
) -> list[SanitizeSinkDeviation]:
    """Sanitize-before-sink comparator (§3.3).

    *sinks*: ``{name: {"source": ..., "cwe": ..., "registry": bool}}``
    — assembled by the prepass from the learned surfaces;
    ``registry`` is True only for human-grade operator annotations.
    *sanitizers*: learned sanitizer names (IRIS ``sanitiser`` role,
    tool-corroborated reader). Both empty ⇒ no deviations — the
    comparator carries no vocabulary of its own.
    """
    if not sinks or not sanitizers:
        return []
    events = (_extract_call_events(source_texts) if _event_memo is None
              else _extract_call_events(source_texts, _memo=_event_memo))
    if not events:
        return []
    sanitizer_set = frozenset(sanitizers)

    # Same-sink peer groups across every function's event stream.
    by_sink: dict[str, list[tuple[tuple[str, str], _CallEvent,
                                  tuple[str, int] | None]]] = {}
    for key, evs in events.items():
        for ev in evs:
            if ev.callee not in sinks or ev.callee in sanitizer_set:
                continue
            dom = _dominating_sanitizer(evs, ev, sanitizer_set)
            by_sink.setdefault(ev.callee, []).append((key, ev, dom))

    # Keep only the short exhibit text, not a source-sized split-line
    # cache. Multiple sinks/sites can cite the same sanitizer line.
    # Lifetime is this comparison over the supplied source strings.
    exhibit_snippets: dict[tuple[str, int], str] = {}

    def _exhibit_snippet(fp: str, line: int) -> str:
        key = (fp, line)
        if key not in exhibit_snippets:
            source = source_texts.get(fp, "")
            if (_CONSISTENCY_TYPE_IMPL(source) is str and str.__len__(source) >= 16 * 1024
                    and _CONSISTENCY_TYPE_IMPL(line) is int
                    and split_lines is _CONSISTENCY_LINES_IMPL and len is _CONSISTENCY_LEN_IMPL):
                exhibit_snippets[key] = (
                    slice_text(source, line, line).strip()[:200] if line >= 1 else ""
                )
            else:
                lines = split_lines(source)
                exhibit_snippets[key] = (
                    lines[line - 1].strip()[:200]
                    if 1 <= line <= len(lines) else ""
                )
        return exhibit_snippets[key]

    deviations: list[SanitizeSinkDeviation] = []
    for sink_name, sites in sorted(by_sink.items()):
        n = len(sites)
        if n < min_sites:
            continue
        conforming = [s for s in sites if s[2] is not None]
        deviants = [s for s in sites if s[2] is None]
        if not deviants or len(conforming) < n * ratio \
                or len(deviants) >= len(conforming):
            continue
        meta = sinks[sink_name]
        annotated = bool(meta.get("registry"))
        exhibits = []
        for (fp, _fn), _ev, dom in conforming[:3]:
            if dom is None:
                continue
            san_name, san_line = dom
            snippet = _exhibit_snippet(fp, san_line)
            exhibits.append(PeerExhibit(
                fp, san_line,
                snippet or f"{san_name}() dominates {sink_name}()",
            ))
        promote = annotated and (len(conforming) / n) >= RATIO_PROMOTE
        for (fp, fn), ev, _dom in deviants:
            deviations.append(SanitizeSinkDeviation(
                sink=sink_name,
                sink_source=str(meta.get("source") or ""),
                file=fp,
                line=ev.line,
                enclosing_function=fn,
                n=n,
                conforming=len(conforming),
                cwe=str(meta.get("cwe") or ""),
                annotated=annotated,
                peer_evidence=PeerEvidence(
                    dimension=DIMENSION_SANITIZE_SINK,
                    formation="same_sink",
                    group_key=sink_name,
                    n=n,
                    conforming=len(conforming),
                    ratio=len(conforming) / n,
                    deviant=PeerExhibit(fp, ev.line, ev.snippet),
                    exhibits=exhibits,
                    contract_source=(
                        "annotation" if promote else "majority"
                    ),
                    provenance=(
                        f"sink:{meta.get('source') or ''}"
                    ),
                ),
            ))
            if len(deviations) >= _MAX_DEVIATIONS:
                break
        if len(deviations) >= _MAX_DEVIATIONS:
            break
    deviations.sort(key=lambda d: (not d.annotated, d.file, d.line))
    return deviations

# ── bounds/null-guard presence (§3.4) ───────────────────────────────
#
# "n access sites guard, 1 doesn't." Two site-level legs, both on the
# shared function-span pass (this is the *site*-level complement of
# the function-level ``check_semantic_consistency`` vote phase 0
# un-orphaned):
#
# * **same-callee null-guard** — sites that capture the same callee's
#   result and later dereference the binding (``->`` / ``[`` /
#   unary ``*``); guarded = an identifier-bound null check between
#   the capture and the first dereference. CWE-476.
# * **same-field bounds-guard** — subscripted accesses to the same
#   field (``base->field[idx]`` with an identifier index); guarded =
#   an identifier-bound comparison on the index anywhere between the
#   function head and the access (loop bounds count — a ``for (i = 0;
#   i < n; …)`` header is the dominating check). CWE-125.
#
# Both guard decisions are the preceding-in-function window
# approximation of CFG dominance the ``api_boundary`` precedent
# established; the identifier binding (the check must name the very
# binding/index) is what keeps it honest. Statistic: n ≥
# ``MIN_GROUP_SITES``, ratio ≥ ``CONSISTENCY_RATIO``, minority
# strictly smaller.
#
# The comparator only *detects*; the verdict layer
# (``consistency_verify.guard_presence_verdict``) then
#
# * distinguishes guard-elsewhere (caller-guarded) deviants from
#   genuinely-unguarded ones when the guard target derives from a
#   function parameter — a depth-3 caller walk per the
#   resource_bounds precedent, receipt naming the searched set;
# * hands the deviant's own dominating guards to the ``condition_smt``
#   sufficiency checker — a feasible unguarded path upgrades the
#   statistical outlier to a witnessed finding, infeasible refutes it.

DIMENSION_GUARD_PRESENCE = "guard-presence"

GUARD_KIND_NULL = "null"
GUARD_KIND_BOUNDS = "bounds"

_CAPTURE_CALL_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w{1,})\s*\(",
)
_FIELD_SUBSCRIPT_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)\s*\[\s*"
    r"([A-Za-z_]\w*)\s*\]",
)

# Lookahead window (lines) for the null leg's capture→dereference
# scan. Unbounded scans made the leg quadratic in function-body
# length; a deref further than this from its capture is skipped
# (fewer candidates — never a wrong verdict).
_GUARD_SCAN_WINDOW = 400

# Both sides of a relational/equality comparison — the precomputed,
# per-body form of _bounds_guard_re (which was re-run over every
# earlier line per subscript site: quadratic in body length).
_CMP_LEFT_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(?:[<>]=?|[!=]=)")
_CMP_RIGHT_RE = re.compile(r"(?:[<>]=?|[!=]=)\s*([A-Za-z_]\w*)\b")


def _comparison_table(
    body: list[str],
) -> dict[str, list[tuple[int, int]]]:
    """ident → ordered [(line offset, match end)] where the ident sits
    on either side of a comparison operator. Maximal-identifier
    capture gives the same matches as ``_bounds_guard_re(ident)``."""
    table: dict[str, list[tuple[int, int]]] = {}
    for j, line in enumerate(body):
        for m in _CMP_LEFT_RE.finditer(line):
            table.setdefault(m.group(1), []).append((j, m.end()))
        for m in _CMP_RIGHT_RE.finditer(line):
            table.setdefault(m.group(1), []).append((j, m.end()))
    return table


def _first_comparison_before(
    entries: list[tuple[int, int]],
    idx: int,
    cutoff: int,
) -> int | None:
    """First line offset (ascending) with a comparison strictly before
    line *idx*, or on *idx* ending at or before column *cutoff*."""
    for j, end in entries:
        if j > idx:
            return None
        if j < idx or end <= cutoff:
            return j
    return None


def _null_guard_re(name: str) -> re.Pattern[str]:
    """Identifier-bound null-check shapes (C-family + Python/Go)."""
    n = re.escape(name)
    return re.compile(
        rf"(?:\bif\s*\(\s*!\s*{n}\b"
        rf"|\b{n}\s*[!=]=\s*(?:NULL|nullptr|nil|None|0)\b"
        rf"|\b(?:NULL|nullptr|nil|None)\s*[!=]=\s*{n}\b"
        rf"|\bif\s*\(\s*{n}\s*\)"
        rf"|\b{n}\s+is\s+(?:not\s+)?None\b"
        rf"|\bif\s+not\s+{n}\b)",
    )


def _bounds_guard_re(name: str) -> re.Pattern[str]:
    """Identifier-bound comparison on the index."""
    n = re.escape(name)
    return re.compile(
        rf"(?:\b{n}\s*(?:[<>]=?|[!=]=)|(?:[<>]=?|[!=]=)\s*{n}\b)",
    )


def _params_of(body: list[str]) -> frozenset[str]:
    """Identifier set of the function's parameter list (the signature
    header up to the opening brace / colon)."""
    header_lines: list[str] = []
    for line in body[:5]:
        header_lines.append(line)
        if "{" in line or line.rstrip().endswith(":"):
            break
    header = " ".join(header_lines)
    start = header.find("(")
    if start < 0:
        return frozenset()
    depth = 0
    end = -1
    for i, ch in enumerate(header[start:], start):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end < 0:
        end = len(header)
    idents = re.findall(r"[A-Za-z_]\w*", header[start:end])
    return frozenset(i for i in idents if i not in _KEYWORDS)


@dataclass
class GuardPresenceDeviation:
    """One access site lacking the guard its peers apply (§3.4)."""

    kind: str              # GUARD_KIND_NULL | GUARD_KIND_BOUNDS
    group_key: str         # callee (null leg) | field (bounds leg)
    guard_target: str      # the binding / index the check must name
    file: str
    line: int              # access line
    enclosing_function: str
    n: int
    conforming: int
    cwe: str = ""
    param_derived: bool = False  # guard target traced to a parameter
    deviant_guards: list[Any] = field(default_factory=list)
    peer_evidence: PeerEvidence | None = None

    @property
    def ratio(self) -> float:
        return self.conforming / self.n if self.n else 0.0

    @property
    def description(self) -> str:
        what = (
            "null-check the result before dereferencing"
            if self.kind == GUARD_KIND_NULL
            else "bound the index before subscripting"
        )
        return (
            f"{self.conforming}/{self.n} access sites of "
            f"{self.group_key} {what}; this site accesses "
            f"{self.guard_target!r} unguarded [{self.cwe}]"
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "kind": self.kind,
            "group_key": self.group_key,
            "guard_target": self.guard_target,
            "file": self.file,
            "line": self.line,
            "enclosing_function": self.enclosing_function,
            "n": self.n,
            "conforming": self.conforming,
        }
        d["ratio"] = round(self.ratio, 3)
        d["cwe"] = self.cwe
        d["param_derived"] = self.param_derived
        if self.deviant_guards:
            d["deviant_guards"] = [
                g.to_dict() if hasattr(g, "to_dict") else str(g)
                for g in self.deviant_guards
            ]
        if self.peer_evidence is not None:
            d["peer_evidence"] = self.peer_evidence.to_dict()
        return d


@dataclass
class _AccessSite:
    """One capture-deref / field-subscript access view."""

    file: str
    line: int              # access line (1-based)
    enclosing_function: str
    guard_target: str
    guarded: bool
    guard_line: int        # 0 when unguarded
    param_derived: bool
    snippet: str


def _dominating_guards_for_line(
    source_texts: dict[str, str], file_path: str, line: int,
) -> list[Any]:
    """The deviant's own dominating guard conditions, for the SMT
    escalation — extracted by the condition machinery (the guards
    that DO enclose the access, whose conjunction the solver tests)."""
    source = source_texts.get(file_path)
    if not source:
        return []
    try:
        from .condition_extraction import extract_sink_guards
        sink_guards = extract_sink_guards(
            source, file_path, sink_lines=[line],
        )
    except Exception:
        logger.debug("guard presence: guard extraction failed",
                     exc_info=True)
        return []
    guards: list[Any] = []
    for sg in sink_guards:
        guards.extend(sg.guards)
    return guards


def _null_leg_sites(
    spans: list[tuple[str, str, int, list[str]]],
    deadline: float | None = None,
) -> dict[str, list[_AccessSite]]:
    """Same-callee capture-then-dereference sites.

    The capture→deref scan is capped at ``_GUARD_SCAN_WINDOW`` lines
    (the unbounded scan was quadratic in body length); *deadline*
    (``time.monotonic()`` epoch) stops the walk early with whatever
    was collected."""
    by_callee: dict[str, list[_AccessSite]] = {}
    for file_path, name, start, body in spans:
        if deadline is not None and time.monotonic() > deadline:
            break
        for idx, line in enumerate(body):
            for m in _CAPTURE_CALL_RE.finditer(line):
                binding, callee = m.group(1), m.group(2)
                if callee in _KEYWORDS or binding in _KEYWORDS:
                    continue
                b = re.escape(binding)
                deref_re = re.compile(
                    rf"(?:\b{b}\s*->|\b{b}\s*\[|\*\s*{b}\b)",
                )
                guard_re = _null_guard_re(binding)
                deref_idx = -1
                lookahead_end = min(
                    len(body), idx + 1 + _GUARD_SCAN_WINDOW,
                )
                for j in range(idx + 1, lookahead_end):
                    if deref_re.search(body[j]):
                        deref_idx = j
                        break
                if deref_idx < 0:
                    continue
                guarded, guard_line = False, 0
                for j in range(idx + 1, deref_idx + 1):
                    if guard_re.search(body[j]):
                        guarded, guard_line = True, start + j
                        break
                by_callee.setdefault(callee, []).append(_AccessSite(
                    file=file_path,
                    line=start + deref_idx,
                    enclosing_function=name,
                    guard_target=binding,
                    guarded=guarded,
                    guard_line=guard_line,
                    param_derived=False,  # local capture — a caller
                                          # cannot guard it
                    snippet=body[deref_idx].strip()[:200],
                ))
                break  # one capture per line is plenty
    return by_callee


def _bounds_leg_sites(
    spans: list[tuple[str, str, int, list[str]]],
    deadline: float | None = None,
) -> dict[str, list[_AccessSite]]:
    """Same-field subscripted-access sites.

    Guard lookup rides a per-body comparison table instead of
    re-scanning every earlier line per site (the re-scan was quadratic
    in body length); *deadline* stops the walk early with whatever was
    collected. Same-line comparisons count only when they precede the
    access (a for-header bound), not the subscript expression itself."""
    by_field: dict[str, list[_AccessSite]] = {}
    for file_path, name, start, body in spans:
        if deadline is not None and time.monotonic() > deadline:
            break
        params = _params_of(body)
        seen_lines: set[tuple[str, int]] = set()
        cmp_table = _comparison_table(body)
        for idx, line in enumerate(body):
            for m in _FIELD_SUBSCRIPT_RE.finditer(line):
                base, fld, index = m.group(1), m.group(2), m.group(3)
                if index in _KEYWORDS or fld in _KEYWORDS:
                    continue
                if (fld, start + idx) in seen_lines:
                    continue
                seen_lines.add((fld, start + idx))
                guard_j = _first_comparison_before(
                    cmp_table.get(index, []), idx, m.start(),
                )
                guarded = guard_j is not None
                guard_line = start + guard_j if guard_j is not None else 0
                by_field.setdefault(fld, []).append(_AccessSite(
                    file=file_path,
                    line=start + idx,
                    enclosing_function=name,
                    guard_target=index,
                    guarded=guarded,
                    guard_line=guard_line,
                    param_derived=(
                        index in params or base in params
                    ),
                    snippet=line.strip()[:200],
                ))
    return by_field


def detect_guard_presence_deviations(
    source_texts: dict[str, str],
    *,
    min_sites: int = MIN_GROUP_SITES,
    ratio: float = CONSISTENCY_RATIO,
    budget_s: float | None = None,
    _span_memo: FunctionSpanMemo | None = None,
) -> list[GuardPresenceDeviation]:
    """Bounds/null-guard presence comparator (§3.4). See the section
    docstring for legs, dominance approximation and bounds.

    *budget_s* (wall seconds, ``None`` = unbounded) is checked per
    function span inside the site extraction and per peer group here
    — on overrun the comparator returns what it has instead of
    stalling the prepass."""
    deadline = (
        time.monotonic() + budget_s if budget_s is not None else None
    )
    spans = (_function_spans(source_texts) if _span_memo is None
             else _function_spans(source_texts, _memo=_span_memo))
    if not spans:
        return []
    deviations: list[GuardPresenceDeviation] = []

    legs = (
        (GUARD_KIND_NULL, "CWE-476", "same_callee",
         _null_leg_sites(spans, deadline)),
        (GUARD_KIND_BOUNDS, "CWE-125", "same_field",
         _bounds_leg_sites(spans, deadline)),
    )
    for kind, cwe, formation, groups in legs:
        for group_key, sites in sorted(groups.items()):
            if deadline is not None and time.monotonic() > deadline:
                return deviations
            n = len(sites)
            if n < min_sites:
                continue
            conforming = [s for s in sites if s.guarded]
            deviants = [s for s in sites if not s.guarded]
            if not deviants or len(conforming) < n * ratio \
                    or len(deviants) >= len(conforming):
                continue
            exhibits = [
                PeerExhibit(
                    s.file, s.guard_line,
                    f"{s.enclosing_function} guards "
                    f"{s.guard_target!r} at L{s.guard_line} before "
                    f"the access at L{s.line}",
                )
                for s in conforming[:3]
            ]
            for s in deviants:
                deviations.append(GuardPresenceDeviation(
                    kind=kind,
                    group_key=group_key,
                    guard_target=s.guard_target,
                    file=s.file,
                    line=s.line,
                    enclosing_function=s.enclosing_function,
                    n=n,
                    conforming=len(conforming),
                    cwe=cwe,
                    param_derived=s.param_derived,
                    deviant_guards=_dominating_guards_for_line(
                        source_texts, s.file, s.line,
                    ),
                    peer_evidence=PeerEvidence(
                        dimension=DIMENSION_GUARD_PRESENCE,
                        formation=formation,
                        group_key=group_key,
                        n=n,
                        conforming=len(conforming),
                        ratio=len(conforming) / n,
                        deviant=PeerExhibit(s.file, s.line, s.snippet),
                        exhibits=exhibits,
                        contract_source="majority",
                        provenance=f"guard_presence:{kind}",
                    ),
                ))
                if len(deviations) >= _MAX_DEVIATIONS:
                    break
            if len(deviations) >= _MAX_DEVIATIONS:
                break
        if len(deviations) >= _MAX_DEVIATIONS:
            break
    deviations.sort(key=lambda d: (d.file, d.line, d.group_key))
    return deviations
