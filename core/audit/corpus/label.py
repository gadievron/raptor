"""Label schema for the /audit calibration corpus.

Each label describes one function with a known ground-truth review
verdict.  Labels are committed as ``.label.json`` files under
``core/audit/corpus/labels/<bug_class>/``.  Source code is never
committed — it is fetched on demand at pinned refs; the URL registry
lives in ``sources.json`` (see ``core.audit.corpus.sources``).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from core.json import load_json
from core.schema_constants import ASSESSMENT_STATUSES, AuditStatus


# Channel tags share the mechanism-token charset (the ``[a-z0-9_]``
# vocabulary attribution's gate markers use). One compiled pattern is
# shared with ``core.audit.corpus.channels`` so the two validators
# cannot drift; both apply it with ``fullmatch`` — ``re.match`` with a
# ``$`` anchor still accepts a trailing newline, which a directory or
# JSON-sourced name can carry.
CHANNEL_RE = re.compile(r"[a-z0-9_]+")


SCHEMA_VERSION = 1

VALID_BUG_CLASSES = frozenset({
    "aliasing", "lifecycle", "variant",
    "auth", "clean", "concurrency", "integer",
    "trap", "uninitialised", "fail_open",
    "consistency",
})

# Label provenance kinds.  ``""`` (default) is a real-world label —
# public provenance lives in cve/fix_commit.  ``synthetic_mutant``
# marks a mutation-generated label (see ``core.audit.corpus.mutation``
# for the spec, the honesty contract, and application mechanics):
# synthetic labels are declared, never laundered — the provenance
# lint's no-cve/fix_commit warning is carved out ONLY on this kind,
# and the runner/history store partition on it so mutant regression
# floors never read as real-bug recall.
VALID_PROVENANCE_KINDS = frozenset({"", "synthetic_mutant"})

# ``suspicious`` labels a REAL defect whose correct grade at the
# pinned tree sits below finding: the flaw is present and must never
# grade clean, but a defense-in-depth mitigation (or a checked
# failure surface) at the pin caps its impact.  Scoring accepts
# ``finding`` too — the suspicious/finding split is verification-
# depth noise, mirroring the leniency that lets a ``finding``
# expectation accept ``suspicious``.
# Derived from the canonical vocabulary: every assessment grade a
# label may expect — ``dark`` (no verification channel) and ``error``
# (transport failure) are run outcomes, never label-able expectations.
VALID_EXPECTED_STATUSES = ASSESSMENT_STATUSES - {AuditStatus.DARK.value}

# How much source the reviewer must be shown for the label's verdict
# to be adjudicable.  ``function`` (default) — the pinned span alone;
# ``peer_set`` — the pinned span plus every peer call site named in
# the rationale (consistency-channel labels); ``file`` — the whole
# containing file.
VALID_EXCERPT_SCOPES = frozenset({
    "function", "peer_set", "file",
})

# Review modes the runner exposes via --mode.  ``run_corpus`` builds
# its argparse choices from this set — labels and runner cannot drift.
VALID_REVIEW_MODES = frozenset({
    "security", "quality",
})

# Length of ``SourcePin.span_sha`` — matches the repo-wide span-hash
# convention (``core.staleness``: SHA-256[:12] over the raw span lines
# joined by ``\n``), the same format /annotate stamps into annotation
# metadata.  One convention means a pin hash and an annotation hash of
# the same span are directly comparable.
SPAN_SHA_LEN = 12

# One .label.json is a small hand-written record.
_MAX_LABEL_BYTES = 8 * 1024 * 1024

_HEX_DIGITS = frozenset("0123456789abcdef")


def compute_span_sha(text: str, line_start: int, line_end: int) -> str:
    """Span hash of ``text``'s 1-indexed inclusive line range.

    Delegates to ``core.staleness.hash_spans_text`` so labels,
    annotations, and the inventory share one hashing primitive.
    Returns ``""`` for an invalid range.
    """
    from core.staleness import hash_spans_text

    return hash_spans_text(text, [(line_start, line_end)])[0]


@dataclass(frozen=True)
class SourcePin:
    """Pinned location of a function in an upstream repository.

    ``span_sha`` (optional) content-addresses the pinned line range:
    the span hash (see ``compute_span_sha``) of lines
    ``line_start..line_end`` of ``file`` at ``sha``.  A pin that
    carries it can be verified byte-for-byte against the pinned tree
    — line-number drift is detected (and often relocated) instead of
    silently reviewing the wrong span.  Older labels omit it; the
    corpus linter's ``--stamp`` backfills it for pins that verify
    (``python3 -m core.audit.corpus.lint``).
    """

    repo: str
    sha: str
    file: str
    line_start: int
    line_end: int
    span_sha: str = ""

    def __post_init__(self) -> None:
        if self.span_sha and (
            len(self.span_sha) != SPAN_SHA_LEN
            or not set(self.span_sha) <= _HEX_DIGITS
        ):
            msg = (
                f"Invalid span_sha {self.span_sha!r}: must be "
                f"{SPAN_SHA_LEN} lowercase hex chars "
                f"(core.staleness span-hash convention)"
            )
            raise ValueError(msg)


@dataclass(frozen=True)
class FunctionLabel:
    """Ground-truth label for one function."""

    function_id: str
    bug_class: str
    expected_status: str
    rationale: str
    source: SourcePin
    labeler: str
    labeled_at: str
    schema_version: int = SCHEMA_VERSION
    cwe: str = ""
    cve: str = ""
    # Public provenance anchor when no CVE exists: the upstream fix
    # commit (URL or sha) proving the flaw is publicly known. The lint
    # warns when a vulnerable-class label carries neither cve nor
    # fix_commit — finding labels need public provenance.
    fix_commit: str = ""
    expected_mechanism: str = ""
    excerpt_scope: str = "function"
    # Provenance kind (see VALID_PROVENANCE_KINDS).  Synthetic mutants
    # additionally require a ``mutation`` spec and a content-addressed
    # parent pin (``source.span_sha``), and must NOT carry cve /
    # fix_commit — synthetic labels are declared, never dressed up
    # with public-provenance anchors they do not have.
    provenance_kind: str = ""
    # Mutation spec (synthetic_mutant only): operator, site, edits,
    # and the content hash of the applied result.  Validated by
    # ``core.audit.corpus.mutation.validate_mutation_spec``; the
    # SourcePin stays the UNMUTATED parent ref by design.
    mutation: dict[str, Any] = field(default_factory=dict)
    expected_mode_results: dict[str, str] = field(default_factory=dict)
    # Optional per-engine exact-rule expectations for the mechanical
    # rule-verification runner (``rule_eval``): engine name -> list of
    # rule ids that should hit this label.  When an engine is pinned
    # here, rule_eval's targeting join uses exact membership for that
    # engine; engines left unpinned fall back to class/CWE targeting.
    # Validation is deliberately lenient — shape only — so labels can
    # pin rules from engines (or rule sets) this checkout doesn't ship.
    expected_rule_hits: dict[str, list[str]] = field(default_factory=dict)
    # Optional audit-channel tag for per-channel micro-corpora (see
    # ``core.audit.corpus.channels``): the pipeline channel this label
    # exercises (e.g. an orchestrator channel or refutation gate name,
    # the same token vocabulary ``expected_mechanism`` draws from).
    # Charset-validated only — channels grow with the pipeline, so no
    # enum is pinned here; the channels loader cross-checks the tag
    # against the label's channel directory.
    channel: str = ""

    def __post_init__(self) -> None:
        if self.bug_class not in VALID_BUG_CLASSES:
            msg = (
                f"Invalid bug_class {self.bug_class!r}; "
                f"must be one of {sorted(VALID_BUG_CLASSES)}"
            )
            raise ValueError(msg)
        if self.expected_status not in VALID_EXPECTED_STATUSES:
            msg = (
                f"Invalid expected_status {self.expected_status!r}; "
                f"must be one of {sorted(VALID_EXPECTED_STATUSES)}"
            )
            raise ValueError(msg)
        if self.excerpt_scope not in VALID_EXCERPT_SCOPES:
            msg = (
                f"Invalid excerpt_scope {self.excerpt_scope!r}; "
                f"must be one of {sorted(VALID_EXCERPT_SCOPES)}"
            )
            raise ValueError(msg)
        if self.provenance_kind not in VALID_PROVENANCE_KINDS:
            msg = (
                f"Invalid provenance_kind {self.provenance_kind!r}; "
                f"must be one of {sorted(VALID_PROVENANCE_KINDS)}"
            )
            raise ValueError(msg)
        if self.provenance_kind == "synthetic_mutant":
            from .mutation import validate_mutation_spec

            spec_errors = validate_mutation_spec(
                self.mutation,
                span=(self.source.line_start, self.source.line_end),
            )
            if spec_errors:
                msg = (
                    "Invalid synthetic_mutant label: "
                    + "; ".join(spec_errors)
                )
                raise ValueError(msg)
            if not self.source.span_sha:
                msg = (
                    "synthetic_mutant label requires a content-"
                    "addressed parent pin (source.span_sha) — "
                    "application must verify the clean upstream span"
                )
                raise ValueError(msg)
            if (
                self.mutation.get("mutated_span_sha")
                == self.source.span_sha
                and self.mutation.get("mutated_line_end")
                == self.source.line_end
            ):
                # Edits are span-contained, so an equal span hash over
                # the unchanged range means the spec is a no-op — a
                # hand-crafted no-op label could declare pristine
                # upstream code carrying a REAL bug as "synthetic".
                msg = (
                    "no-op mutation spec: mutated_span_sha equals the "
                    "parent pin over the same range — a synthetic "
                    "label must introduce its own defect, never "
                    "re-declare upstream code"
                )
                raise ValueError(msg)
            if self.cve.strip() or self.fix_commit.strip():
                msg = (
                    "synthetic_mutant label must not carry cve/"
                    "fix_commit — synthetic provenance is declared, "
                    "never dressed as public provenance"
                )
                raise ValueError(msg)
        elif self.mutation:
            msg = (
                "mutation spec present without "
                "provenance_kind='synthetic_mutant' — a mutated label "
                "must declare its kind"
            )
            raise ValueError(msg)
        for mode, status in self.expected_mode_results.items():
            if mode not in VALID_REVIEW_MODES:
                msg = (
                    f"Invalid expected_mode_results mode {mode!r}; "
                    f"must be one of {sorted(VALID_REVIEW_MODES)}"
                )
                raise ValueError(msg)
            if status not in VALID_EXPECTED_STATUSES:
                msg = (
                    f"Invalid expected_mode_results status {status!r} "
                    f"for mode {mode!r}; "
                    f"must be one of {sorted(VALID_EXPECTED_STATUSES)}"
                )
                raise ValueError(msg)
        if self.channel and not CHANNEL_RE.fullmatch(self.channel):
            msg = (
                f"Invalid channel {self.channel!r}; must fully match "
                f"{CHANNEL_RE.pattern} (lowercase mechanism-token "
                "charset)"
            )
            raise ValueError(msg)
        for engine, rule_ids in self.expected_rule_hits.items():
            if not isinstance(engine, str) or not engine:
                msg = (
                    f"Invalid expected_rule_hits engine {engine!r}; "
                    f"must be a non-empty string"
                )
                raise ValueError(msg)
            if not isinstance(rule_ids, list) or not all(
                isinstance(r, str) and r for r in rule_ids
            ):
                msg = (
                    f"Invalid expected_rule_hits for engine {engine!r}; "
                    f"must be a list of non-empty rule-id strings"
                )
                raise ValueError(msg)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_label(path: Path) -> FunctionLabel:
    """Load a label from a .label.json file."""
    raw = load_json(path, strict=True, max_bytes=_MAX_LABEL_BYTES)
    if raw is None:
        # Strict load_json still soft-returns None for a missing file.
        raise FileNotFoundError(path)
    return FunctionLabel(
        schema_version=raw.get("schema_version", 1),
        function_id=raw["function_id"],
        bug_class=raw["bug_class"],
        expected_status=raw["expected_status"],
        rationale=raw["rationale"],
        source=SourcePin(**raw["source"]),
        labeler=raw["labeler"],
        labeled_at=raw["labeled_at"],
        cwe=raw.get("cwe", ""),
        cve=raw.get("cve", ""),
        fix_commit=raw.get("fix_commit", ""),
        expected_mechanism=raw.get("expected_mechanism", ""),
        excerpt_scope=raw.get("excerpt_scope", "function"),
        provenance_kind=raw.get("provenance_kind", ""),
        mutation=raw.get("mutation", {}),
        expected_mode_results=raw.get("expected_mode_results", {}),
        expected_rule_hits=raw.get("expected_rule_hits", {}),
        channel=raw.get("channel", ""),
    )


def load_all_labels(
    corpus_dir: Path | None = None,
    bug_class: str | None = None,
) -> list[FunctionLabel]:
    """Load all labels from the corpus, optionally filtered by class.

    Duplicate ``function_id`` values are an error: results, splices,
    and checkpoints are all keyed by function_id, so a duplicate would
    silently collapse to last-wins downstream.
    """
    if corpus_dir is None:
        corpus_dir = Path(__file__).parent / "labels"
    labels = []
    seen: dict[str, Path] = {}
    duplicates: list[str] = []
    for label_file in sorted(corpus_dir.rglob("*.label.json")):
        label = load_label(label_file)
        prev = seen.get(label.function_id)
        if prev is not None:
            duplicates.append(
                f"{label.function_id!r} in {label_file} "
                f"(already labelled in {prev})"
            )
        else:
            seen[label.function_id] = label_file
        if bug_class and label.bug_class != bug_class:
            continue
        labels.append(label)
    if duplicates:
        raise ValueError(
            f"{len(duplicates)} duplicate function_id(s) in corpus: "
            + "; ".join(duplicates)
        )
    return labels
