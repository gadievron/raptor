"""ptr_lifecycle channel — stale-pointer / field-parity lifecycle census.

Target class (CWE-825/672/416, the peeloff shape): a lifecycle event
on an object (free, release, re-target) leaves a previously-taken
alias — a cached pointer in another struct field or a long-lived
local — pointing at the old referent; a later read through the alias
is a UAF/stale-use that flow tools miss because the alias hop breaks
the dataflow. Substrate: the field-access census
(:mod:`core.audit.field_census`).

Two legs, two epistemologies:

* **Leg A — field-assignment-parity** (statistical): "N sibling
  fields of the same object graph are re-targeted from the same
  source; one field that is read elsewhere is not re-assigned."
  Emits a :class:`~core.audit.peer_evidence.PeerEvidence` (dimension
  ``field-parity``) — which lands under the **consistency namespace**
  by construction (``consistency:field-parity-majority``),
  detection-grade, aggregation-eligible. Deliberate: parity alone is
  a majority statistic, so the single-namespace self-corroboration
  firewall must apply to it. ``peer_evidence.py`` is imported, never
  changed.
* **Leg B — stale-alias census** (structural, own ``ptr_lifecycle``
  namespace, promote-capable): alias edge + lifecycle event + live
  alias + post-event read, all four receipts present.

Escalators: entry-reachability (standard, escalator-not-gate);
dark_verify — CWE-416 is dark-verify-eligible (``cwe_dispatch``), so
a confirmed stale-alias claiming CWE-416 can earn a dynamic receipt
through the existing witness pipeline; typestate corroborates as an
independent namespace.

Boundary declarations: single-binding intra-function UAF stays with
the existing CWE-416 chain (smt check-early-release, cocci
use_after_free, CodeQL); ``cross_function_verify.incomplete_cleanup``
stays the adjudicator for LLM cleanup hypotheses; this channel owns
only the alias-hop class neither covers.

Verdict discipline follows ``fail_open`` / ``consistency``: confirmed
/ refuted / inconclusive-with-reason, never a guess. No LLM calls, no
subprocesses.
"""

from __future__ import annotations

import logging
import re
import time
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Any

from .field_census import (
    RHS_FROM_FIELD,
    RHS_LITERAL_NULL,
    FieldCensus,
    FunctionSpan,
    build_field_census,
)
from .peer_evidence import PeerEvidence, PeerExhibit
from core.source.lines import slice_source_lines, split_lines

logger = logging.getLogger(__name__)

_ALIAS_LINES_IMPL = split_lines
_ALIAS_TYPE_IMPL = type

# Rule-id namespace (own, structural — leg B).
RULE_STALE_ALIAS = "ptr_lifecycle:stale-alias"

# Detection-grade variant (naming-stem-only event vocabulary or a
# degraded census) — may not promote alone; participates in
# _aggregate_channel_confirmations.
DETECTION_VARIANT_SUFFIX = "-naming"

# Leg A emits under the consistency namespace by construction.
DIMENSION_FIELD_PARITY = "field-parity"

# CWE families the channel joins via the fallback chain. CWE-825 /
# CWE-672 are channel-owned (no other dispatch entry); the CWE-416
# membership is additive to the existing rich entry. CWE-416 is the
# dark-verify escalator carrier: confirmed stale-alias hypotheses in
# that family are witness-eligible through the existing pipeline.
PTR_LIFECYCLE_CWES = frozenset({"CWE-825", "CWE-672", "CWE-416"})
DARK_VERIFY_CWE = "CWE-416"

# Enumerated inconclusive reasons (each a distinct tested string).
REASON_CENSUS_INCOMPLETE = "census-incomplete"
REASON_ALIAS_ESCAPES = "alias-escapes"
REASON_EVENT_VOCAB_UNBOUND = "event-vocab-unbound"
REASON_LANGUAGE_UNSUPPORTED = "language-unsupported"
REASON_HYPOTHESIS_UNBINDABLE = "hypothesis-unbindable"

INCONCLUSIVE_REASONS = frozenset({
    REASON_CENSUS_INCOMPLETE,
    REASON_ALIAS_ESCAPES,
    REASON_EVENT_VOCAB_UNBOUND,
    REASON_LANGUAGE_UNSUPPORTED,
    REASON_HYPOTHESIS_UNBINDABLE,
})

# SEED SET — universal deallocator exemplars (libc + kernel), the
# registry-grade Tier-A-style vocabulary. Project/library free verbs
# (BIO_free, X_destroy, ...) arrive via the learned DomainVocabulary
# (deallocators / refcount_puts) or match the naming stem at
# detection grade only. Do not grow this tuple — teach the study
# loop / pack instead (SEED_SET_CAP discipline).
_SEED_DEALLOCATORS = (
    "free", "kfree", "vfree", "kvfree", "kfree_rcu",
    "kfree_sensitive", "g_free",
)

# Naming-stem fallback: recognisably free-shaped project names.
# Matches select the -naming detection variant, never registry grade.
_NAMING_STEM_RE = re.compile(
    r"\A\w+_(?:free|destroy|release|put|teardown)\w*\Z",
)

_RCU_SAFE_EVENT_RE = re.compile(r"_rcu\Z")
_RCU_DEREF_RE = re.compile(r"\brcu_dereference\w*\s*\(")

# Hypothesis shapes asserting the alias-hop class. Plain
# "use-after-free" phrasing deliberately does NOT dispatch here — the
# existing CWE-416 chain owns the single-binding class.
_PTR_LIFECYCLE_HYPOTHESIS_RE = re.compile(
    r"(?:(?:stale|dangling|cached)\W{0,20}(?:pointer|reference|handle|alias)"
    r"|outliv\w+"
    r"|freed.{0,40}(?:still|later).{0,20}(?:read|used|deref)"
    r"|not\s+(?:re)?assigned.{0,40}(?:sibling|other\s+field)"
    r"|peel.?off"
    r"|alias.{0,40}(?:freed|released|old\s+referent))",
    re.IGNORECASE | re.DOTALL,
)

_BACKTICK_IDENT_RE = re.compile(r"`([A-Za-z_][\w.>-]*)\s*(?:\(\s*\))?`")
_IDENT_RE = re.compile(r"\b([A-Za-z_]\w{2,})\b")

_HYPOTHESIS_STOPWORDS = frozenset({
    "the", "and", "for", "not", "with", "when", "after", "stale",
    "dangling", "cached", "pointer", "reference", "handle", "alias",
    "freed", "free", "released", "release", "still", "later", "read",
    "used", "deref", "sibling", "other", "field", "assigned",
    "reassigned", "this", "that", "struct", "error", "path", "left",
    "old", "referent", "outlives", "peeloff", "function", "int",
    "void", "char",
})

# Standing pre-pass caps.
PREPASS_BUDGET_S = 20.0
MAX_PARITY_DEVIATIONS = 20
MAX_ALIAS_CANDIDATES = 50
MAX_LEADS = 20

# Leg A cluster threshold (§3.1).
PARITY_MIN_CLUSTER = 3


def is_ptr_lifecycle_hypothesis(text: str) -> bool:
    """True when the hypothesis asserts the alias-hop stale-pointer
    shape (stale/dangling/cached pointer, sibling field not
    re-assigned, peeloff)."""
    return bool(text) and bool(_PTR_LIFECYCLE_HYPOTHESIS_RE.search(text))


def ptr_lifecycle_applicable(cwe: str) -> bool:
    """True when the CWE belongs to the alias-hop lifecycle family."""
    norm = (cwe or "").upper().strip()
    if norm and not norm.startswith("CWE-"):
        norm = f"CWE-{norm}"
    return norm in PTR_LIFECYCLE_CWES


def is_detection_rule_id(rule_id: str) -> bool:
    """True for the detection-grade ``-naming`` variants — they may
    not promote alone but participate in channel aggregation."""
    return rule_id.startswith("ptr_lifecycle:") and rule_id.endswith(
        DETECTION_VARIANT_SUFFIX,
    )


# ── event vocabulary (seeds < pack < learned; graded) ───────────────


@lru_cache(maxsize=8)
def _seed_set() -> frozenset[str]:
    return frozenset(_SEED_DEALLOCATORS)


def _event_vocab_source(verb: str, vocab: Any = None) -> str | None:
    """Grade the lifecycle-event verb: ``learned`` (DomainVocabulary
    deallocators / refcount_puts — registry), ``seed`` (universal
    exemplar — registry), ``naming`` (stem match — detection), or
    None (not a recognised lifecycle verb)."""
    learned = (
        set(getattr(vocab, "deallocators", None) or ())
        | set(getattr(vocab, "refcount_puts", None) or ())
    )
    if verb in learned:
        return "learned"
    if verb in _seed_set():
        return "seed"
    if _NAMING_STEM_RE.match(verb):
        return "naming"
    return None


@lru_cache(maxsize=32)
def _event_call_re(names: tuple[str, ...]) -> re.Pattern:
    # Group 2 is the base identifier of the event argument; group 3
    # captures a trailing member chain (``->scratch`` / ``.scratch``)
    # so field-expression events bind to the FIELD actually released,
    # not the whole base object.
    alts = "|".join(
        re.escape(n) for n in sorted(names, key=len, reverse=True)
    )
    # The optional '&' gates its own trailing whitespace — the naive
    # ``\s*&?\s*`` pair was quadratic on a release call followed by
    # a whitespace run.
    # The releaser-name head and the member chain are bounded: with
    # unbounded spans, one long stem-repeating word (or a hostile
    # ``a.a.a...`` chain) costs every split of the run — quadratic
    # in hostile source length. Real identifiers sit far inside 256
    # chars and real member chains far inside 32 links.
    return re.compile(
        r"\b(" + alts + r"|\w{1,256}?_(?:free|destroy|release|put|teardown)\w*"
        r")\s*\(\s*(?:&\s*)?([A-Za-z_]\w*)"
        r"((?:\s*(?:->|\.)\s*[A-Za-z_]\w*){0,32})"
    )


# ── receipts ────────────────────────────────────────────────────────


@dataclass
class AliasEvidence:
    """Aggregate leg-B verdict for one stale-alias claim: the four
    structural receipts (alias edge, lifecycle event, live-alias
    invalidation search, post-event reads)."""

    outcome: str                    # confirmed | refuted | inconclusive
    reason: str
    rule_id: str = RULE_STALE_ALIAS
    cwe: str = DARK_VERIFY_CWE
    owner: dict[str, Any] | None = None
    alias: dict[str, Any] | None = None
    event: dict[str, Any] | None = None
    post_event_reads: list[dict[str, Any]] = field(default_factory=list)
    invalidation_search: dict[str, Any] | None = None
    census_tier: str = ""
    reachability: dict[str, Any] | None = None
    corroboration: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "outcome": self.outcome,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "cwe": self.cwe,
            "census_tier": self.census_tier,
        }
        if self.owner is not None:
            d["owner"] = self.owner
        if self.alias is not None:
            d["alias"] = self.alias
        if self.event is not None:
            d["event"] = self.event
        if self.post_event_reads:
            d["post_event_reads"] = self.post_event_reads[:3]
        if self.invalidation_search is not None:
            d["invalidation_search"] = self.invalidation_search
        if self.reachability is not None:
            d["reachability"] = self.reachability
        if self.corroboration:
            d["corroboration"] = [
                c.to_dict() if hasattr(c, "to_dict") else c
                for c in self.corroboration
            ]
        return d


def _inconclusive(reason: str, detail: str = "",
                  census_tier: str = "") -> AliasEvidence:
    return AliasEvidence(
        outcome="inconclusive",
        reason=f"{reason}: {detail}" if detail else reason,
        census_tier=census_tier,
    )


@dataclass
class FieldParityDeviation:
    """One leg-A deviation: a same-source re-target cluster missing a
    provenance-linked, read-elsewhere sibling field."""

    file: str
    function: str
    line: int
    field: str
    cluster_fields: tuple[str, ...]
    src_owner: str
    dst_owner: str
    description: str
    peer_evidence: PeerEvidence


# ── leg A: field-assignment parity ──────────────────────────────────


def detect_field_parity_deviations(
    census: FieldCensus,
    *,
    min_cluster: int = PARITY_MIN_CLUSTER,
    max_deviations: int = MAX_PARITY_DEVIATIONS,
) -> list[FieldParityDeviation]:
    """Cluster same-function writes whose rhs-provenance shares a
    source object; report graph fields that are read elsewhere but
    absent from the cluster.

    Owner linkage is by base-identifier name (the census does not
    resolve types) — a deliberate approximation for a detection-grade
    majority statistic; every receipt names the exact sites.
    """
    # (file, function, dst_owner, src_owner) → {field: FieldWrite}
    from_field_prefix = f"{RHS_FROM_FIELD}:"
    clusters: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for rec in census.fields.values():
        for w in rec.writes:
            if not w.rhs_class.startswith(from_field_prefix):
                continue
            src_expr = w.rhs_class.split(":", 1)[1]
            src_owner = src_expr.split(".", 1)[0]
            if not (w.function and w.owner and src_owner):
                continue
            key = (w.file, w.function, w.owner, src_owner)
            writes = clusters.get(key)
            if writes is None:
                writes = {}
                clusters[key] = writes
            writes[rec.field] = w

    deviations: list[FieldParityDeviation] = []
    ordered_fields = None
    for (file_path, function, dst, src), writes in sorted(
        clusters.items(),
    ):
        if len(writes) < min_cluster:
            continue
        cluster_fields = tuple(sorted(writes))
        cluster_owners = (dst, src)
        cluster_location = (file_path, function)
        if ordered_fields is None or type(census.fields) is not dict:
            ordered_fields = sorted(census.fields.items())
        for name, rec in ordered_fields:
            if name in writes:
                continue
            # (b) provenance link: the field lives on the replaced
            # graph — an access with the cluster's dst or src owner.
            linked = False
            for site in rec.writes:
                if site.owner in cluster_owners:
                    linked = True
                    break
            if not linked:
                for read_site in rec.reads:
                    if read_site.owner in cluster_owners:
                        linked = True
                        break
            if not linked:
                continue
            # (a) read sites elsewhere (the accessor-returns-it shape).
            deviant_site = None
            for read in rec.reads:
                if (read.file, read.function) != cluster_location:
                    deviant_site = read
                    break
            if deviant_site is None:
                continue
            exhibits = [
                PeerExhibit(file=w.file, line=w.line, snippet=w.code)
                for w in islice(writes.values(), 3)
            ]
            n = len(writes) + 1
            pe = PeerEvidence(
                dimension=DIMENSION_FIELD_PARITY,
                formation="cluster",
                group_key=f"{dst}<-{src}",
                n=n,
                conforming=len(writes),
                ratio=len(writes) / n,
                deviant=PeerExhibit(
                    file=deviant_site.file,
                    line=deviant_site.line,
                    snippet=deviant_site.code,
                ),
                exhibits=exhibits,
                contract_source="majority",
                provenance=(
                    f"cluster:{file_path}:{function}:"
                    f"{len(writes)}fields"
                ),
            )
            deviations.append(FieldParityDeviation(
                file=file_path,
                function=function,
                line=next(iter(writes.values())).line,
                field=name,
                cluster_fields=cluster_fields,
                src_owner=src,
                dst_owner=dst,
                description=(
                    f"{len(writes)} sibling fields of `{dst}` "
                    f"({', '.join(cluster_fields)}) are re-targeted "
                    f"from `{src}` in {function}; `{name}` is read "
                    f"elsewhere ({deviant_site.file}:"
                    f"{deviant_site.line}) but not re-assigned"
                ),
                peer_evidence=pe,
            ))
            if len(deviations) >= max_deviations:
                return deviations
    return deviations


# ── leg B: stale-alias census ───────────────────────────────────────


def _candidate_identifiers(hypothesis: str) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for regex in (_BACKTICK_IDENT_RE, _IDENT_RE):
        for m in regex.finditer(hypothesis):
            name = m.group(1).split("->")[-1].split(".")[-1]
            if name.lower() in _HYPOTHESIS_STOPWORDS or name in seen:
                continue
            seen.add(name)
            ordered.append(name)
    return ordered


def _language_supported(file_path: str) -> bool:
    try:
        from core.inventory.languages import detect_language
        lang = detect_language(file_path)
    except Exception:
        lang = None
    if lang is not None:
        return lang in ("c", "cpp")
    return Path(file_path).suffix in (
        ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp",
    )


def _entry_reachability(
    inventory: dict[str, Any] | None,
    context: Any,
    file_path: str,
    function_name: str,
) -> dict[str, Any] | None:
    """Standard outcome-gated escalator (the fail-open walk):
    reachability decides ``finding`` vs ``suspicious``, never the
    verdict itself."""
    if context is None:
        return None
    try:
        from .fail_open_verify import _entry_reachability as _fo_reach
    except ImportError:
        return None
    try:
        return _fo_reach(context, inventory, file_path, function_name)
    except Exception:
        logger.debug("ptr_lifecycle: reachability escalator failed",
                     exc_info=True)
        return None


@dataclass
class _AliasEdge:
    kind: str            # "field" | "local"
    name: str            # alias field name or local variable name
    owner: str           # aliased owner base (the freed object)
    owner_field: str     # field of the owner that was aliased
    file: str = ""
    line: int = 0
    code: str = ""
    holder: str = ""     # for field aliases: the holding owner base
    function: str = ""   # assignment occurrence, not a global field identity


def _alias_edges_for_owner(
    census: FieldCensus,
    owner: str,
) -> list[_AliasEdge]:
    """Alias edges whose SOURCE is a field of *owner*: field-to-field
    copies (``child->port = obj->port``) and local alias assignments
    (``p = obj->port``)."""
    edges: list[_AliasEdge] = []
    prefix = f"{RHS_FROM_FIELD}:{owner}."
    for rec in census.fields.values():
        edges.extend(_AliasEdge(
                    kind="field",
                    name=rec.field,
                    owner=owner,
                    owner_field=w.rhs_class.split(".", 1)[1],
                    file=w.file,
                    line=w.line,
                    code=w.code,
                    holder=w.owner,
                    function=w.function,
                ) for w in rec.writes if w.rhs_class.startswith(prefix))
        edges.extend(_AliasEdge(
                    kind="local",
                    name=r.context.split(":", 1)[1],
                    owner=owner,
                    owner_field=rec.field,
                    file=r.file,
                    line=r.line,
                    code=r.code,
                    function=r.function,
                ) for r in rec.reads if r.owner == owner and \
                    r.context.startswith("alias_assign:"))
    return edges


def _edges_for_event(
    census: FieldCensus,
    event: dict[str, Any],
) -> list[_AliasEdge]:
    """Alias edges staled by *event*, with field-precision binding.

    ``free(conn->scratch)`` releases the referent of ONE field — an
    alias taken from a DIFFERENT conn field (``p = conn->other``)
    still points at a live object, and adjudicating it as staled
    minted confirmed UAF claims on live pointers. When the event
    argument is a member expression, only edges sourced from that
    exact field qualify; a whole-object event (``free(conn)``) keeps
    the every-field binding.
    """
    edges = _alias_edges_for_owner(census, event["target"])
    target_field = event.get("target_field")
    if target_field:
        edges = [e for e in edges if e.owner_field == target_field]
    return edges


_EVENT_CHAIN_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
_EVENT_SPACE_RE = re.compile(r"\s+")


def _find_events(
    segment_lines: list[str],
    start_line: int,
    vocab: Any,
) -> list[dict[str, Any]]:
    """Lifecycle-event call sites (deallocator vocab, graded) inside
    one function segment."""
    names = tuple(sorted(
        _seed_set()
        | set(getattr(vocab, "deallocators", None) or ())
        | set(getattr(vocab, "refcount_puts", None) or ()),
    ))
    pattern = _event_call_re(names)
    events: list[dict[str, Any]] = []
    for offset, text in enumerate(segment_lines):
        native_line = type(text) is str
        if native_line and "(" not in text:
            continue
        site_code: str | None = None
        for m in pattern.finditer(text):
            verb, target = m.group(1), m.group(2)
            source = _event_vocab_source(verb, vocab)
            if source is None:
                continue
            # A member-expression argument (``free(conn->scratch)``)
            # releases the FIELD's referent, not the base object:
            # record which field so edge matching can require it.
            chain_text = m.group(3) or ""
            chain = _EVENT_CHAIN_IDENT_RE.findall(chain_text)
            site: dict[str, Any] = {
                "verb": verb,
                "target": target,
                "target_field": chain[-1] if chain else None,
                "target_expr": _EVENT_SPACE_RE.sub("", target + chain_text),
                "line": start_line + offset,
                "code": site_code if site_code is not None else text.strip()[:200],
                "vocab_source": source,
            }
            events.append(site)
            if native_line:
                site_code = site["code"]
    return events



@dataclass
class _SourceSyntax:
    raw: bytes
    tree: Any
    calls: dict[int, list[Any]]
    definitions: dict[str, list[tuple[Any, tuple[str, ...] | None]]]
    identifiers: dict[tuple[int, int], list[Any]]
    declarators: set[tuple[int, int]]
    invalid_functions: set[tuple[int, int]]
    line_offset: int = 0
    # Exact function span/name keys prevent overload donors and avoid an
    # all-file assignment scan for each candidate edge. Values retain count,
    # sole-copy field line, identity flag and latest assignment byte offset.
    local_assignments: dict[tuple[int, int, str], tuple[int, int, bool, int]] = field(default_factory=dict)
    field_assignments: dict[
        tuple[int, int, str, str, int], tuple[int, str, str, bool],
    ] = field(default_factory=dict)
    overlapping_captures: set[tuple[int, int, str, str, int]] = field(default_factory=set)
    binding_sites: dict[tuple[int, int, str], set[tuple[int, int]]] = field(default_factory=dict)
    name_mutations: dict[tuple[int, int, str], tuple[int, int]] = field(default_factory=dict)


def _declarator_identifier(node: Any) -> Any:
    while node is not None:
        if node.type == "identifier":
            return node
        node = node.child_by_field_name("declarator")
    return None


def _direct_field_parts(node: Any, raw: bytes) -> tuple[str, str] | None:
    """A direct member value, allowing only grouping parentheses."""
    while node is not None and node.type == "parenthesized_expression":
        values = [child for child in node.named_children if child.type != "comment"]
        if len(values) != 1:
            return None
        node = values[0]
    if node is None or node.type != "field_expression":
        return None
    owner = node.child_by_field_name("argument")
    member = node.child_by_field_name("field")
    if (owner is None or owner.type != "identifier" or member is None
            or member.type not in ("identifier", "field_identifier")):
        return None
    return (raw[owner.start_byte:owner.end_byte].decode("utf-8"),
            raw[member.start_byte:member.end_byte].decode("utf-8"))


def _capture_has_source_write_parent(
    node: Any, source: tuple[str, str], raw: bytes,
) -> bool:
    """A containing assignment stores after evaluating its capture RHS.

    Its start line may precede the capture, so the census line ordering
    cannot exclude it. Unknown indirect targets or excessive nesting also
    leave the source value unresolved; this is not a path or alias proof.
    """
    current = node.parent
    for _ in range(64):
        if current is None or current.type == "function_definition":
            return False
        if current.type == "assignment_expression":
            target = current.child_by_field_name("left")
            parts = _direct_field_parts(target, raw)
            if parts == source:
                return True
            if parts is None and (target is None or target.type != "identifier"):
                return True
        current = current.parent
    return True


def _build_source_syntax_index(
    source: str, file_path: str, *, line_offset: int = 0,
) -> _SourceSyntax | None:
    """One ephemeral index per file/operation, never a new global cache."""
    from .callsite_consistency import _parse_source_cached
    try:
        tree, _ = _parse_source_cached(file_path, source)
    except Exception:
        return None
    if tree is None:
        return None
    raw = source.encode("utf-8")
    index = _SourceSyntax(raw, tree, {}, {}, {}, set(), set(), line_offset)
    text = lambda node: raw[node.start_byte:node.end_byte].decode("utf-8")
    stack: list[tuple[Any, tuple[int, int] | None]] = [(tree.root_node, None)]
    while stack:
        node, owner = stack.pop()
        if node.type == "function_definition":
            owner = (node.start_point[0] + 1 + line_offset,
                     node.end_point[0] + 1 + line_offset)
            if node.has_error:
                index.invalid_functions.add(owner)
            decl = node.child_by_field_name("declarator")
            name = _declarator_identifier(decl)
            current = decl
            while current is not None and current.type != "function_declarator":
                current = current.child_by_field_name("declarator")
            plist = current.child_by_field_name("parameters") if current is not None else None
            params: list[str] = []
            complete = plist is not None
            if plist is not None:
                for parameter in plist.named_children:
                    if parameter.type == "comment":
                        continue
                    identifier = _declarator_identifier(parameter.child_by_field_name("declarator"))
                    if parameter.type != "parameter_declaration" or identifier is None:
                        complete = False
                        break
                    params.append(text(identifier))
            if name is not None:
                index.definitions.setdefault(text(name), []).append(
                    (node, tuple(params) if complete else None))
        if node.type in ("assignment_expression", "init_declarator"):
            left = node.child_by_field_name(
                "left" if node.type == "assignment_expression" else "declarator")
            right = node.child_by_field_name(
                "right" if node.type == "assignment_expression" else "value")
            capture = _direct_field_parts(left, raw)
            if owner is not None and capture is not None and right is not None:
                value_parts = _direct_field_parts(right, raw)
                direct = (value_parts is not None
                          and any(child.type == "=" for child in node.children))
                capture_key = (*owner, *capture, node.start_point[0] + 1 + line_offset)
                previous_capture = index.field_assignments.get(capture_key)
                index.field_assignments[capture_key] = (
                    1 if previous_capture is None else previous_capture[0] + 1,
                    *(value_parts or ("", "")), direct,
                )
                if value_parts is not None and _capture_has_source_write_parent(
                        node, value_parts, raw):
                    index.overlapping_captures.add(
                        (*owner, *value_parts, node.start_point[0] + 1 + line_offset))
            identifier = _declarator_identifier(left)
            if owner is not None and identifier is not None and right is not None:
                value = right
                while value.type == "parenthesized_expression" and len(value.named_children) == 1:
                    value = value.named_children[0]
                identity = (value.type == "field_expression"
                            and raw[left.end_byte:right.start_byte].strip() == b"=")
                local_source = _direct_field_parts(value, raw)
                if local_source is not None and _capture_has_source_write_parent(
                        node, local_source, raw):
                    index.overlapping_captures.add(
                        (*owner, *local_source, value.start_point[0] + 1 + line_offset))
                key = (*owner, text(identifier))
                previous = index.local_assignments.get(key)
                end = right.end_byte
                index.local_assignments[key] = (
                    1 if previous is None else previous[0] + 1,
                    value.start_point[0] + 1 + line_offset,
                    identity, end if previous is None else max(previous[3], end),
                )
                mutation = (right.end_point[0] + 1 + line_offset, end)
                index.name_mutations[key] = max(index.name_mutations.get(key, (0, 0)), mutation)
        if node.type == "call_expression":
            index.calls.setdefault(node.start_point[0] + 1 + line_offset, []).append(node)
        if node.type.endswith("declarator") or node.type == "parameter_declaration":
            identifier = _declarator_identifier(node)
            if identifier is not None:
                index.declarators.add((identifier.start_byte, identifier.end_byte))
        if node.type == "identifier":
            if node.parent is not None and node.parent.type == "declaration":
                index.declarators.add((node.start_byte, node.end_byte))
            if owner is not None:
                index.identifiers.setdefault(owner, []).append(node)
                key = (*owner, text(node))
                position = (node.start_byte, node.end_byte)
                if position in index.declarators:
                    index.binding_sites.setdefault(key, set()).add(position)
                parent = node.parent
                if parent is not None and (
                        parent.type == "update_expression"
                        or (parent.type == "pointer_expression"
                            and raw[parent.start_byte:node.start_byte].strip() == b"&")):
                    line = parent.end_point[0] + 1 + line_offset
                    index.name_mutations[key] = max(
                        index.name_mutations.get(key, (0, 0)), (line, parent.end_byte))
        stack.extend((child, owner) for child in reversed(node.named_children))
    return index


def _bound_events(
    events: list[dict[str, Any]], syntax: _SourceSyntax | None,
) -> list[dict[str, Any]]:
    """Bind custom multiargument wrappers only through a direct seed call.

    Known unary/seed contracts retain their existing conventions. Custom
    multiargument names are not parameter contracts: a unique same-file
    trivial wrapper can prove its formal-to-actual release argument;
    unknown/complex/ambiguous shapes remain inconclusive, never guessed.
    """
    if syntax is None:
        return []
    raw = syntax.raw
    text = lambda node: raw[node.start_byte:node.end_byte].decode("utf-8")

    def callee_name(node):
        value = text(node)
        if node.type == "identifier":
            return value
        if (node.type == "qualified_identifier" and value in ("std::free", "::free")
                and not syntax.definitions.get("free")):
            # Exact existing free contract, not arbitrary namespace/member
            # spelling. A same-file definition makes this conservative.
            return "free"
        return None

    out = []
    for event in events:
        matching = []
        for call in syntax.calls.get(event["line"], ()):
            fn = call.child_by_field_name("function")
            if fn is not None and callee_name(fn) == event["verb"]:
                matching.append(call)
        if len(matching) != 1:
            continue
        call = matching[0]
        arguments = call.child_by_field_name("arguments")
        if arguments is None or call.has_error:
            continue
        args = [n for n in arguments.named_children if n.type != "comment"]
        if event["vocab_source"] == "seed" or len(args) == 1:
            out.append(event)
            continue
        owners = syntax.definitions.get(event["verb"], ())
        if len(owners) != 1:
            continue
        owner, params = owners[0]
        if params is None or len(params) != len(args) or owner.has_error:
            continue
        body = owner.child_by_field_name("body")
        if body is None:
            continue
        statements = [n for n in body.named_children if n.type != "comment"]
        if len(statements) != 1 or statements[0].type != "expression_statement":
            continue
        expressions = statements[0].named_children
        if len(expressions) != 1 or expressions[0].type != "call_expression":
            continue
        release = expressions[0]
        fn = release.child_by_field_name("function")
        released = release.child_by_field_name("arguments")
        if (fn is None or callee_name(fn) not in _seed_set()
                or released is None or not released.named_children):
            continue
        formal = released.named_children[0]
        if formal.type != "identifier" or text(formal) not in params:
            continue
        argument_index = params.index(text(formal))
        actual = text(args[argument_index])
        target = re.fullmatch(
            r"\s*(?:&\s*)?([A-Za-z_]\w*)((?:\s*(?:->|\.)\s*[A-Za-z_]\w*){0,32})\s*",
            actual,
        )
        if target is None:
            continue
        chain = _EVENT_CHAIN_IDENT_RE.findall(target.group(2))
        bound = dict(event)
        bound.update(target=target.group(1),
                     target_field=chain[-1] if chain else None,
                     target_expr=_EVENT_SPACE_RE.sub("", target.group(1) + target.group(2)),
                     release_argument_index=argument_index,
                     release_binding={"kind": "same-file-direct-seed-wrapper",
                                      "callee_line": owner.start_point[0] + 1 + syntax.line_offset,
                                      "parameter": text(formal), "seed": text(fn)})
        out.append(bound)
    return out


def _invalidation_receipt(
    edge: _AliasEdge,
    event_line: int,
    function_span: Any,
    lines: list[str],
    source_texts: dict[str, str],
    census: FieldCensus,
) -> dict[str, Any] | None:
    """Search for an invalidating write to the alias after the event:
    in the event function's remainder, then census-wide NULL writes to
    the alias field on the same holder (the invalidate-in-helper
    shape — the census records carry cross-function writes, so no
    callee-body walk runs). Returns the receipt when found
    (→ refuted), else None (alias live)."""
    if edge.kind == "field":
        # The NULL write must hit the ALIAS-HOLDING base: an
        # unconstrained `\w+->field = NULL` match let a write to any
        # same-named field — most idiomatically the post-free
        # `obj->port = NULL;` on the freed SOURCE — refute the edge on
        # the still-dangling `child->port` (the census arm below has
        # always required ``w.owner == edge.holder``; this arm was
        # missing the same constraint). An edge without a recorded
        # holder cannot be attributed, so it earns no same-function
        # receipt (alias stays live — inconclusive, never refuted).
        if not edge.holder:
            pattern = None
        else:
            pattern = re.compile(
                rf"\b{re.escape(edge.holder)}\s*->\s*"
                rf"{re.escape(edge.name)}\s*=\s*"
                rf"(?:NULL|nullptr|0)\b",
            )
    else:
        pattern = re.compile(
            rf"\b{re.escape(edge.name)}\s*=\s*(?:NULL|nullptr|0)\b",
        )
    if pattern is not None:
        for offset in range(event_line - function_span.start,
                            len(lines)):
            text = lines[offset]
            if type(text) is str and "=" not in text:
                continue
            if pattern.search(text):
                return {
                    "kind": "null-write",
                    "line": function_span.start + offset,
                    "code": lines[offset].strip()[:200],
                }
    # Census-wide NULL writes to the alias field on the same holder
    # (invalidate-in-helper).
    if edge.kind == "field":
        rec = census.fields.get(edge.name)
        for w in (rec.writes if rec else []):
            if w.owner == edge.holder and \
                    w.rhs_class == RHS_LITERAL_NULL and \
                    w.line != edge.line:
                return {
                    "kind": "null-write",
                    "file": w.file,
                    "line": w.line,
                    "code": w.code,
                }
    del source_texts  # unused: census records already carry the
    # cross-function null-writes this search consumes
    return None


_FieldWriteIndex = dict[
    tuple[str, str, str, str], tuple[tuple[int, ...], dict[int, int]],
]


def _build_field_write_index(census: FieldCensus) -> _FieldWriteIndex:
    """One operation-local ordered index; never rescan writes per alias.

    File/function/holder/field groups retain duplicate line counts. Reads
    query their exact event span with bisect, so overloads cannot donate
    writes or reads. Census line-only coordinates never imply within-line
    ordering: duplicate captures and same-line replacements remain unknown.
    """
    groups: dict[tuple[str, str, str, str], dict[int, int]] = {}
    for record in census.fields.values():
        for write in record.writes:
            key = (write.file, write.function, write.owner, record.field)
            counts = groups.setdefault(key, {})
            counts[write.line] = counts.get(write.line, 0) + 1
    return {key: (tuple(sorted(counts)), counts)
            for key, counts in groups.items()}


def _post_event_reads(
    census: FieldCensus,
    edge: _AliasEdge,
    function_span: Any,
    event_line: int,
    *, write_index: _FieldWriteIndex | None = None,
) -> list[dict[str, Any]]:
    """Read sites of the alias after the event: census reads of the
    same holder in the event function after the event line. An
    accessor occurrence in another function is not a same-object
    post-release invocation receipt."""
    if edge.kind == "local":
        return []  # local aliases are read within the function only
    rec = census.fields.get(edge.name)
    if rec is None:
        return []
    # A read of a freshly overwritten field is not a read of the captured
    # alias. Without a path proof, any matching intervening write (including
    # NULL and conditional writes) ends the receipted value's lifetime.
    # Same-line ordering is ambiguous and therefore cannot donate a read.
    if write_index is None:
        # Compatibility for direct helper callers. Public operations build
        # once and pass the same index to every candidate adjudication.
        write_index = _build_field_write_index(census)
    lines, counts = write_index.get(
        (edge.file, function_span.name, edge.holder, edge.name), ((), {}))
    start = bisect_left(lines, function_span.start)
    end = bisect_right(lines, function_span.end, lo=start)
    after_capture = bisect_right(lines, edge.line, lo=start, hi=end)
    cutoff = lines[after_capture] if after_capture < end else function_span.end + 1
    if not function_span.start <= edge.line <= function_span.end or counts.get(edge.line) != 1:
        cutoff = edge.line
    out: list[dict[str, Any]] = []
    for r in rec.reads:
        if (r.file == edge.file and r.function == function_span.name
                and r.owner == edge.holder
                and function_span.start <= event_line < r.line <= function_span.end
                and r.line < cutoff):
            out.append({
                "file": r.file,
                "line": r.line,
                "function": r.function,
                "context": r.context,
                "code": r.code,
            })
            if len(out) == 3:
                break
    return out


def _local_post_event_reads(
    edge: _AliasEdge,
    lines: list[str],
    function_span: Any,
    event_line: int,
    *, file_path: str = "ptr-local-read.c", syntax: _SourceSyntax | None = None,
) -> list[dict[str, Any]] | None:
    if event_line < function_span.start or event_line >= function_span.end:
        return []
    if syntax is None:
        # Compatibility for direct helper users; public paths pass the one
        # whole-file index and never parse separate function fragments.
        syntax = _build_source_syntax_index(
            "\n".join(lines), file_path, line_offset=function_span.start - 1,
        )
    key = (function_span.start, function_span.end)
    if syntax is None or key in syntax.invalid_functions or key not in syntax.identifiers:
        return None
    raw = syntax.raw
    matches = []
    for node in syntax.identifiers[key]:
        if raw[node.start_byte:node.end_byte].decode("utf-8") != edge.name:
            continue
        line = node.start_point[0] + 1 + syntax.line_offset
        if line <= event_line or (node.start_byte, node.end_byte) in syntax.declarators:
            continue
        parent = node.parent
        if parent is not None and parent.type == "assignment_expression":
            left = parent.child_by_field_name("left")
            right = parent.child_by_field_name("right")
            if (left is not None and right is not None and left.type == "identifier"
                    and left.start_byte == node.start_byte and left.end_byte == node.end_byte
                    and raw[left.end_byte:right.start_byte].strip() == b"="):
                continue
        # Keep the exact earliest-three ordering without retaining every
        # discarded match from a large, already indexed function.
        matches.append((line, node.start_byte))
        matches.sort()
        del matches[3:]
    return [{"line": line, "function": function_span.name, "context": "expr",
             "code": lines[line - function_span.start].strip()[:200]}
            for line, _ in sorted(matches)[:3]]


def _local_alias_escapes(
    edge: _AliasEdge,
    lines: list[str],
    function_span: Any,
    event_line: int,
    known_functions: set[str],
) -> str | None:
    """A local alias handed to an out-of-census callee between assign
    and event may transfer ownership — mirror of the consistency
    ``ownership-unresolved`` convention."""
    # The argument span before the alias is bounded: unbounded, a
    # line repeating the callee head inside the span re-scans the
    # rest from every occurrence — quadratic. The alias sits within
    # a real argument list, far inside 500 chars.
    call_re = re.compile(
        rf"\b([A-Za-z_]\w*)\s*\([^)]{{0,500}}\b{re.escape(edge.name)}\b",
    )
    # Clamp both ends: an alias edge recorded OUTSIDE this function's
    # span (the census matches edges to events by field name, so a
    # cross-function pairing is possible) yields a NEGATIVE start
    # offset — Python then indexes from the END of the segment and,
    # past -len(lines), raises IndexError. That single IndexError
    # aborted the whole census/prepass block in production (silently,
    # at debug level), taking the lock_region prepass down with it.
    start_off = max(edge.line - function_span.start + 1, 0)
    end_off = min(event_line - function_span.start, len(lines))
    for offset in range(start_off, end_off):
        text = lines[offset]
        if type(text) is str and "(" not in text:
            continue
        m = call_re.search(text)
        if m and m.group(1) not in known_functions and \
                _event_vocab_source(m.group(1)) is None:
            return (
                f"`{edge.name}` passed to {m.group(1)}() at line "
                f"{function_span.start + offset} before the event"
            )
    return None


def _grade(vocab_source: str, census: FieldCensus) -> str:
    """Registry rule-id when the event verb is learned/seed
    (registry vocabulary) AND the census is full-tier; naming-only
    verbs select the ``-naming`` detection variant."""
    if vocab_source in ("learned", "seed") and not census.degraded:
        return RULE_STALE_ALIAS
    return RULE_STALE_ALIAS + DETECTION_VARIANT_SUFFIX


def _alias_segment(source: str, span: Any) -> list[str]:
    """Extract one native census span without preparing unrelated rows."""
    if (_ALIAS_TYPE_IMPL(source) is str and str.__len__(source) >= 16 * 1024
            and split_lines is _ALIAS_LINES_IMPL and _ALIAS_TYPE_IMPL(span) is FunctionSpan
            and _ALIAS_TYPE_IMPL(span.start) is int and _ALIAS_TYPE_IMPL(span.end) is int
            and span.start > 0 and span.end >= span.start):
        return slice_source_lines(source, span.start, span.end)
    # Split before reading adapter coordinates, as the eager caller did.
    lines = split_lines(source)
    return lines[span.start - 1:span.end]


def _adjudicate_alias(
    census: FieldCensus,
    source_texts: dict[str, str],
    file_path: str,
    function_span: Any,
    event: dict[str, Any],
    edge: _AliasEdge,
    *,
    inventory: dict[str, Any] | None = None,
    context: Any = None,
    syntax: _SourceSyntax | None = None,
    field_write_index: _FieldWriteIndex | None = None,
) -> AliasEvidence:
    """Adjudicate one (event, alias-edge) pair."""
    if edge.kind == "local" and (
            edge.file != file_path
            or not function_span.start <= edge.line < event["line"] <= function_span.end):
        return _inconclusive(
            REASON_HYPOTHESIS_UNBINDABLE,
            "local alias assignment is outside this function or not before the event",
            census_tier=census.tier,
        )
    if edge.kind == "field" and (
            edge.file != file_path or edge.function != function_span.name
            or not function_span.start <= edge.line < event["line"] <= function_span.end):
        return _inconclusive(
            REASON_HYPOTHESIS_UNBINDABLE,
            "field alias assignment is not bound before this event in this invocation",
            census_tier=census.tier,
        )
    segment = _alias_segment(source_texts.get(file_path, ""), function_span)

    if syntax is not None and (
            function_span.start, function_span.end,
            edge.owner, edge.owner_field, edge.line) in syntax.overlapping_captures:
        return _inconclusive(
            REASON_HYPOTHESIS_UNBINDABLE,
            "alias capture is inside an overlapping or unresolved source write; "
            "assignment start lines do not establish the released value",
            census_tier=census.tier,
        )

    # 6c parity: rcu-safe deferred free of an rcu-read alias refutes.
    if _RCU_SAFE_EVENT_RE.search(event["verb"]):
        assign_idx = edge.line - function_span.start
        if 0 <= assign_idx < len(segment) and \
                _RCU_DEREF_RE.search(segment[assign_idx]):
            return AliasEvidence(
                outcome="refuted",
                reason=(
                    f"{event['verb']}() at line {event['line']} is the "
                    f"rcu-safe deferred free of an rcu-read alias — "
                    f"the grace period covers the read"
                ),
                census_tier=census.tier,
                event=event,
                alias=_alias_dict(edge),
            )

    if edge.kind == "local":
        if syntax is None:
            return _inconclusive(
                REASON_HYPOTHESIS_UNBINDABLE, "local assignment syntax unavailable",
                census_tier=census.tier,
            )
        key = (function_span.start, function_span.end, edge.name)
        assignment = syntax.local_assignments.get(key)
        if (assignment is None or assignment[:3] != (1, edge.line, True)
                or len(syntax.binding_sites.get(key, ())) != 1
                or syntax.name_mutations.get(key, (0, 0))[1] > assignment[3]):
            return _inconclusive(
                REASON_HYPOTHESIS_UNBINDABLE,
                "local assignment is not a unique direct field-identity copy; "
                "call arguments and value transformations do not establish pointer identity",
                census_tier=census.tier,
            )

    if edge.kind == "field":
        if syntax is None:
            return _inconclusive(
                REASON_HYPOTHESIS_UNBINDABLE, "field assignment syntax unavailable",
                census_tier=census.tier,
            )
        capture_key = (function_span.start, function_span.end,
                       edge.holder, edge.name, edge.line)
        if syntax.field_assignments.get(capture_key) != (
                1, edge.owner, edge.owner_field, True):
            return _inconclusive(
                REASON_HYPOTHESIS_UNBINDABLE,
                "field alias assignment is not a unique direct field-identity copy; "
                "address-of and value transformations do not establish pointer identity",
                census_tier=census.tier,
            )

    # Lexical name equality cannot bridge a shadowed/rebound holder or
    # source owner. No whole-program alias/escape proof is invented here.
    if syntax is None:
        return _inconclusive(
            REASON_HYPOTHESIS_UNBINDABLE, "name binding syntax unavailable",
            census_tier=census.tier,
        )
    for name in {edge.owner, edge.holder} - {""}:
        key = (function_span.start, function_span.end, name)
        if (len(syntax.binding_sites.get(key, ())) != 1
                or syntax.name_mutations.get(key, (0, 0))[0] >= edge.line):
            return _inconclusive(
                REASON_HYPOTHESIS_UNBINDABLE,
                "alias source or holder has unresolved shadowing, reassignment or address escape",
                census_tier=census.tier,
            )

    # A field release must still refer to the value copied into the alias.
    # Replacing the source field before free(source->field) releases the new
    # value, not the captured one. Line-only coordinates cannot order a
    # replacement on the capture or release line, so those remain unknown.
    if event.get("target_field") == edge.owner_field:
        writes = field_write_index
        if writes is None:
            writes = _build_field_write_index(census)
        lines, _ = writes.get(
            (edge.file, function_span.name, edge.owner, edge.owner_field),
            ((), {}),
        )
        same_capture_field = (edge.kind == "field"
                              and edge.holder == edge.owner
                              and edge.name == edge.owner_field)
        first = (bisect_right(lines, edge.line) if same_capture_field
                 else bisect_left(lines, edge.line))
        last = bisect_right(lines, event["line"], lo=first)
        if first < last:
            return _inconclusive(
                REASON_HYPOTHESIS_UNBINDABLE,
                "source field was rewritten between alias capture and release; "
                "the released value is not bound to the captured alias",
                census_tier=census.tier,
            )

    # Field NULL writes are subject to the same ordered value boundary as
    # every other field write below. An unrelated/later NULL occurrence is
    # not a refutation. Preserve the existing local-alias null scope.
    invalidation = (_invalidation_receipt(
        edge, event["line"], function_span, segment, source_texts,
        census,
    ) if edge.kind == "local" else None)
    if invalidation is not None:
        return AliasEvidence(
            outcome="refuted",
            reason=(
                f"alias `{edge.name}` is invalidated after the "
                f"{event['verb']}() event ({invalidation['kind']} at "
                f"line {invalidation['line']})"
            ),
            census_tier=census.tier,
            event=event,
            alias=_alias_dict(edge),
            invalidation_search=invalidation,
        )

    if edge.kind == "local":
        known = {
            s.name for spans in census.functions.values() for s in spans
        } or {s.name for s in _census_spans(census, source_texts)}
        escape = _local_alias_escapes(
            edge, segment, function_span, event["line"], known,
        )
        if escape:
            return _inconclusive(
                REASON_ALIAS_ESCAPES, escape, census_tier=census.tier,
            )
        reads = _local_post_event_reads(
            edge, segment, function_span, event["line"], file_path=file_path, syntax=syntax,
        )
        if reads is None:
            return _inconclusive(
                REASON_CENSUS_INCOMPLETE, "local read syntax unavailable",
                census_tier=census.tier,
            )
    else:
        reads = _post_event_reads(
            census, edge, function_span, event["line"],
            write_index=field_write_index,
        )
    if not reads and edge.kind == "field":
        return _inconclusive(
            REASON_HYPOTHESIS_UNBINDABLE,
            "no same-holder post-event read in this invocation; other-function "
            "occurrences have no bound same-object call or escape path, "
            "and overwritten field values cannot donate the captured alias read",
            census_tier=census.tier,
        )
    if not reads:
        return AliasEvidence(
            outcome="refuted",
            reason=(
                f"no post-event read of alias `{edge.name}` exists "
                f"after the {event['verb']}() event at line "
                f"{event['line']} — a stale alias nobody reads is "
                f"not a use"
            ),
            census_tier=census.tier,
            event=event,
            alias=_alias_dict(edge),
        )

    rule = _grade(event["vocab_source"], census)
    result = AliasEvidence(
        outcome="confirmed",
        reason=(
            f"`{edge.holder + '->' if edge.holder else ''}{edge.name}` "
            f"aliases {edge.owner}->{edge.owner_field} (assigned at "
            f"{edge.file}:{edge.line}); {event['verb']}() releases "
            f"{event.get('target_expr') or event['target']} at "
            f"{file_path}:{event['line']}; "
            f"the alias has no matching intervening write before the "
            f"observed read at {reads[0].get('file', file_path)}:"
            f"{reads[0]['line']}"
        ),
        rule_id=rule,
        census_tier=census.tier,
        owner={"name": edge.owner, "field": edge.owner_field},
        alias=_alias_dict(edge),
        event={**event, "function": function_span.name,
               "file": file_path},
        post_event_reads=reads,
        # Report the actual bounded search, never a callee-body walk.
        invalidation_search={
            "scope": ("event-function-field-writes-before-read" if edge.kind == "field"
                      else "event-function-remainder+census-null-writes"),
            "found": None,
        },
    )
    result.reachability = _entry_reachability(
        inventory, context, file_path, function_span.name,
    )
    return result


def _alias_dict(edge: _AliasEdge) -> dict[str, Any]:
    return {
        "kind": edge.kind,
        "name": edge.name,
        "holder": edge.holder,
        "assign_site": {
            "file": edge.file,
            "line": edge.line,
            "code": edge.code,
        },
    }


def _census_spans(census: FieldCensus,
                  source_texts: dict[str, str]) -> list[Any]:
    from .field_census import function_spans
    out: list[Any] = []
    for fp, src in source_texts.items():
        spans = census.functions.get(fp)
        if spans is None:
            spans = function_spans(src, fp)
            census.functions[fp] = spans
        out.extend(spans)
    return out


def run_ptr_lifecycle_check(
    target_path: Path,
    file_path: str,
    function_name: str,
    hypothesis: str,
    *,
    inventory: dict[str, Any] | None = None,
    context: Any = None,
    source_texts: dict[str, str] | None = None,
    census: FieldCensus | None = None,
    domain_vocab: Any = None,
    budget_s: float | None = None,
) -> AliasEvidence:
    """Adjudicate one stale-alias hypothesis (leg B).

    The lifecycle event is located in *function_name*; alias edges and
    post-event reads come from the field census (built over the one
    file when no prep census is supplied — O(one file), the fail_open
    cost discipline).
    """
    del budget_s  # phase-2 cross-file expansion parameter
    # Binary checklist rows carry no repo source path; gate before the
    # suffix-based language lookup can leak a meaningless ".0" reason.
    from .fail_open_lang import is_binary_row
    if is_binary_row(file_path):
        return _inconclusive(
            REASON_LANGUAGE_UNSUPPORTED,
            "binary checklist row — ptr-lifecycle reads repo source, "
            "not decompiled output",
        )
    if not _language_supported(file_path):
        return _inconclusive(
            REASON_LANGUAGE_UNSUPPORTED,
            f"no ptr_lifecycle analyzer for {Path(file_path).suffix or 'unknown'}",
        )

    if source_texts is None:
        # Same join class as lock_region: ``file_path`` arrives from
        # gap records (LLM-writable) — contained + capped +
        # fd-checked regular instead of a bare join + raw read.
        from core.source import read_contained

        text = read_contained(Path(target_path), file_path)
        if text is None:
            return _inconclusive(
                REASON_HYPOTHESIS_UNBINDABLE,
                f"could not read {file_path}",
            )
        source_texts = {file_path: text}
    source = source_texts.get(file_path, "")
    if not source:
        return _inconclusive(
            REASON_HYPOTHESIS_UNBINDABLE,
            f"could not read {file_path}",
        )

    if census is None:
        census = build_field_census(source_texts)
    if census.degraded:
        return _inconclusive(
            REASON_CENSUS_INCOMPLETE,
            "census is regex-tier — rhs provenance (the alias-edge "
            "premise) is unavailable; refusing to guess",
            census_tier=census.tier,
        )

    spans = census.functions.get(file_path)
    if spans is None:
        from .field_census import function_spans
        spans = function_spans(source, file_path)
        census.functions[file_path] = spans
    tail = function_name.rsplit(".", 1)[-1]
    span = next((s for s in spans if s.name == tail), None)
    if span is None:
        return _inconclusive(
            REASON_HYPOTHESIS_UNBINDABLE,
            f"function {function_name} not found in {file_path}",
            census_tier=census.tier,
        )

    segment = _alias_segment(source, span)
    syntax = _build_source_syntax_index(source, file_path)
    field_write_index = _build_field_write_index(census)
    events = _bound_events(_find_events(segment, span.start, domain_vocab), syntax)
    if not events:
        return _inconclusive(
            REASON_EVENT_VOCAB_UNBOUND,
            f"no lifecycle call has a supported release-argument "
            f"binding in {function_name}",
            census_tier=census.tier,
        )

    idents = set(_candidate_identifiers(hypothesis))
    ranked = sorted(
        events,
        key=lambda e: (e["target"] not in idents
                       and e["verb"] not in idents),
    )
    fallbacks: list[AliasEvidence] = []
    for event in ranked:
        edges = _edges_for_event(census, event)
        for edge in edges:
            res = _adjudicate_alias(
                census, source_texts, file_path, span, event, edge,
                inventory=inventory, context=context, syntax=syntax,
                field_write_index=field_write_index,
            )
            if res.outcome == "confirmed":
                return res
            fallbacks.append(res)
    if fallbacks:
        # A receipted refutation beats an inconclusive shrug.
        fallbacks.sort(key=lambda r: r.outcome != "refuted")
        return fallbacks[0]
    if census.capped:
        return _inconclusive(
            REASON_CENSUS_INCOMPLETE,
            "census caps were hit — the no-alias-edge conclusion is "
            "not trustworthy on a partial census",
            census_tier=census.tier,
        )
    return _inconclusive(
        REASON_HYPOTHESIS_UNBINDABLE,
        f"no alias edge found for any lifecycle-event target in "
        f"{function_name} "
        f"({', '.join(sorted({e['target'] for e in events}))})",
        census_tier=census.tier,
    )


# ── standing pre-pass ───────────────────────────────────────────────


def run_ptr_lifecycle_prepass(
    source_texts: dict[str, str],
    *,
    census: FieldCensus | None = None,
    domain_vocab: Any = None,
    inventory: dict[str, Any] | None = None,
    context: Any = None,
    budget_s: float = PREPASS_BUDGET_S,
) -> dict[str, Any]:
    """Standing pre-pass: leg-A parity deviations (mechanical entries
    + leads under the consistency namespace) and leg-B stale-alias
    candidates (injected handoff hypotheses — verdicts stay with the
    dispatch channel). Returns ``{"leads", "mechanical", "handoffs",
    "telemetry"}`` (the consistency-prepass shape)."""
    t0 = time.monotonic()
    telemetry: dict[str, Any] = {
        "dimensions": {},
        "inconclusive_reasons": {},
        "budget_exceeded": False,
    }
    leads: list[dict[str, Any]] = []
    mechanical: list[dict[str, Any]] = []
    handoffs: list[dict[str, Any]] = []

    if census is None:
        census = build_field_census(source_texts)

    def _dim(name: str) -> dict[str, int]:
        return telemetry["dimensions"].setdefault(
            name, {"confirmed": 0, "refuted": 0, "inconclusive": 0},
        )

    # Leg A — parity (consistency namespace, detection grade).
    if not census.degraded:
        parity = detect_field_parity_deviations(census)
        counts = _dim(DIMENSION_FIELD_PARITY)
        for dev in parity:
            counts["confirmed"] += 1
            pe = dev.peer_evidence
            mechanical.append({
                "file": dev.file,
                "function": dev.function,
                "detector": "field_parity_deviation",
                "line": dev.line,
                "description": dev.description,
                # The cluster identity (re-target destination <-
                # source) is the grouping key, analogous to the
                # callee grouping of the return census.
                "callee": f"{dev.dst_owner}<-{dev.src_owner}",
                "rule_id": pe.rule_id,
                "cwe": DARK_VERIFY_CWE,
            })
            if len(leads) < MAX_LEADS:
                leads.append({
                    "dimension": DIMENSION_FIELD_PARITY,
                    "callee": dev.field,
                    "file": dev.file,
                    "function": dev.function,
                    "line": dev.line,
                    "rule_id": pe.rule_id,
                    "description": dev.description[:300],
                    "security_relevant": True,
                    "n": pe.n,
                    "conforming": pe.conforming,
                    "ratio": pe.ratio,
                    "contract_source": pe.contract_source,
                    "sites": [
                        f"{e.file}:{e.line} {e.snippet}".strip()
                        for e in pe.exhibits
                    ],
                })

    # Leg B — stale-alias candidates → handoff hypotheses.
    counts = _dim("stale-alias")
    if not census.degraded:
        field_write_index = _build_field_write_index(census)
        candidates = 0
        for file_path in sorted(source_texts):
            if time.monotonic() - t0 > budget_s:
                telemetry["budget_exceeded"] = True
                break
            if not _language_supported(file_path):
                continue
            spans = census.functions.get(file_path)
            if spans is None:
                from .field_census import function_spans
                spans = function_spans(
                    source_texts[file_path], file_path,
                )
                census.functions[file_path] = spans
            lines = split_lines(source_texts[file_path])
            syntax = _build_source_syntax_index(source_texts[file_path], file_path)
            for span in spans:
                if candidates >= MAX_ALIAS_CANDIDATES:
                    break
                segment = lines[span.start - 1:span.end]
                events = _bound_events(
                    _find_events(segment, span.start, domain_vocab), syntax,
                )
                if not events:
                    continue
                candidates += 1
                for event in events:
                    for edge in _edges_for_event(census, event):
                        res = _adjudicate_alias(
                            census, source_texts, file_path, span,
                            event, edge, inventory=inventory,
                            context=context, syntax=syntax,
                            field_write_index=field_write_index,
                        )
                        counts[res.outcome] = (
                            counts.get(res.outcome, 0) + 1
                        )
                        if res.outcome == "inconclusive":
                            key = res.reason.split(":", 1)[0]
                            telemetry["inconclusive_reasons"][key] = (
                                telemetry["inconclusive_reasons"]
                                .get(key, 0) + 1
                            )
                            continue
                        if res.outcome != "confirmed":
                            continue
                        handoffs.append({
                            "file": file_path,
                            "function": span.name,
                            "line": event["line"],
                            "mechanism": (
                                f"stale alias: {res.reason} "
                                f"(field-census receipts attached; "
                                f"CWE-825/416 alias-hop class)"
                            ),
                        })
                        mechanical.append({
                            "file": file_path,
                            "function": span.name,
                            "detector": "stale_alias_candidate",
                            "line": event["line"],
                            "description": res.reason,
                            "callee": event["verb"],
                            "rule_id": res.rule_id,
                            "cwe": DARK_VERIFY_CWE,
                        })
    else:
        telemetry["inconclusive_reasons"][REASON_CENSUS_INCOMPLETE] = 1

    telemetry["census_tier"] = census.tier
    telemetry["wall_time_s"] = round(time.monotonic() - t0, 3)
    return {
        "leads": leads,
        "mechanical": mechanical,
        "handoffs": handoffs,
        "telemetry": telemetry,
    }
