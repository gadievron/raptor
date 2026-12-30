"""ModelScorecard — per-model reliability tracking across decision classes.

See package docstring (``__init__.py``) for the design overview.
This module owns the persistence shape, event recording, and the
trust-policy query (``should_short_circuit``).

Persistence shape (JSON, ``out/llm_scorecard.json`` by default)::

    {
      "version": 1,
      "models": {
        "claude-haiku-4-5": {
          "codeql:py/sql-injection": {
            "first_seen_at": "2026-04-12T...",
            "last_seen_at":  "2026-05-06T...",
            "model_version": "claude-haiku-4-5-20251001",
            "policy_override": "auto",          // auto | force_short_circuit | force_fall_through
            "events": {                            // v2: per-type "YYYY-MM" age buckets
              "cheap_short_circuit": {
                "2026-05": {"correct": 30, "incorrect": 1},
                "2026-04": {"correct": 17, "incorrect": 0}
              },
              "multi_model_consensus": {},
              "judge_review":          {},
              "tool_evidence":         {},
              "operator_feedback":     {}
            },
            "disagreement_samples": [
              {
                "ts": "...",
                "event_type": "cheap_short_circuit",
                "this_reasoning":  "...short text...",
                "other_reasoning": "...short text..."
              }
            ],
            "repos": {                             // target-diversity ledger:
              "3f2a...16 hex...": "2026-05-06T..." //   repo_key(target) -> last seen
            }                                      //   (cheap_short_circuit events only)
          }
        }
      }
    }

Concurrency: all writes go through :func:`_with_lock`, which holds
an ``flock`` on the sidecar for the duration of read-modify-write.
Multi-process raptor runs can update independent cells without
losing each other's increments. The flock is held on a sibling
``.lock`` file (see :class:`_LockCtx`) — it must survive the atomic
tempfile+rename that replaces the sidecar itself.
"""

from __future__ import annotations

import fcntl
import hashlib
import math
import os
import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from core.json import save_json
from core.source.streams import preserving_stream_error
from core.llm.scorecard import integrity
from core.llm.scorecard.freshness import (
    bucket_key,
    flatten_counts,
    is_bucketed,
    weighted_counts,
)
from core.logging import get_logger
from core.sarif.rule_names import current_rule_name
from core.timestamps import utc_now_iso
from types import TracebackType

logger = get_logger()

# Paths whose unverified-sidecar warning already fired this process —
# read-heavy workloads (CLI table renders, estimator sweeps) would
# otherwise repeat it on every lock cycle.
_unverified_warned_paths: set = set()
_unchecked_warned_paths: set[str] = set()

# Same once-per-process discipline for the malformed-shape refusal
# below — a read-heavy workload over a junk-shaped sidecar must not
# repeat the warning per cell per read.
_malformed_warned_paths: set = set()

# And for the flock-unavailable warning: it documents "log once and
# proceed lock-free", but pre-guard it fired on EVERY lock cycle —
# log noise on NFS-class filesystems where flock genuinely isn't
# available.
_flock_warned_paths: set = set()


# v2 (2026-05): per-event-type counts are stratified into "YYYY-MM" age buckets
# (``events[type] = {"2026-05": {"correct", "incorrect"}, ...}``) instead of a
# flat ``{"correct", "incorrect"}``, so reads can freshness-weight by bucket age.
# Migration from v1 folds the flat counts into a single bucket keyed by the
# cell's last-seen month. See ``freshness.py`` + the design memo.
SCHEMA_VERSION = 2

# Wilson 95% upper bound is the gate; this many failures (or failure
# rate, computed by Wilson on the success/failure split) above this
# threshold means the (decision_class, model) cell falls back to
# full ANALYSE rather than short-circuiting on cheap.
DEFAULT_MISS_RATE_CEILING = 0.05

# Observations below this leave a cell in LEARNING (Wilson gating
# needs a minimally-tight CI). ONE definition — the live gate and the
# CLI's re-derived policy column both default to it, so the display
# cannot silently hardcode a different gate than the routing applies.
DEFAULT_SAMPLE_SIZE_FLOOR = 10

# Short-circuit authority must be EARNED on at least this many
# DISTINCT analysis targets before it may spend on a target that
# contributed none of the cell's evidence (query-time gate in
# ``should_short_circuit``; ledger written by ``_apply_event``).
# Rationale, both directions: LOWER (1-2) lets trust farmed on a
# single repo — including a hostile one whose findings steer the
# cheap-vs-full agreement stream — spend as suppression authority on
# the operator's next, unrelated target; HIGHER delays legitimate
# cross-target reuse of a genuinely reliable cell and keeps consumers
# paying full-tier calls longer (the same-target grant softens this:
# a target that contributed evidence spends its own trust at any
# diversity). 3 matches the floor SAGE rule replay enforces for the
# equivalent cross-target question ("did this generalise, or did it
# only ever work here?").
REPO_DIVERSITY_FLOOR = 3

# Cap on the per-cell ``repos`` diversity ledger (hashed target key →
# last-seen timestamp), oldest-last-seen evicted first. Both
# directions: LARGER remembers contribution history for more targets
# (same-target grants survive longer between visits) but grows every
# cell in the sidecar; SMALLER bounds the sidecar but forgets a
# target's contribution sooner — after eviction that target must
# either re-contribute or clear the diversity floor like a stranger.
# Eviction can only SHRINK the distinct-target count, so the cap
# fails toward withholding authority, never toward granting it.
MAX_REPO_KEYS = 32

# How many disagreement reasoning samples to keep per cell.
# Trade-off: larger → richer research surface but bigger sidecar
# and more reasoning text on disk (privacy concern). 5 is plenty
# for the operator to scan a representative spread of failures.
MAX_DISAGREEMENT_SAMPLES = 5

# How many TOOL_EVIDENCE finding ids to remember per cell for the
# idempotency claim (newest-N, oldest evicted). Trade-off, both
# directions: LARGER keeps re-imports of old validate runs idempotent
# for longer but grows the sidecar and the linear membership scan on
# every claim (pre-cap the list was unbounded — one entry per
# validated finding forever, re-parsed and re-written under the flock
# each cycle); SMALLER bounds the sidecar but lets a finding older
# than the window double-count if the same (model, decision_class,
# finding) is re-imported after eviction. 1000 ids ≈ tens of KB per
# ACTIVE cell and covers far more findings than one decision class
# realistically accumulates between auto-GC horizons; a duplicate
# import that far apart is a bounded counting error, not a trust flip.
MAX_TOOL_EVIDENCE_SEEN_IDS = 1000


# ---- auto-GC retention ---------------------------------------------------
# The scorecard JSON grows as new (model, decision_class) pairs accumulate.
# Per-cell content is bounded (samples capped at MAX_DISAGREEMENT_SAMPLES),
# but cell count is not — operators that scan many distinct rule_ids over
# many model upgrades collect dead-weight cells indefinitely. Without auto-
# GC, the file grows linearly with operator history.
#
# Manual retention already exists via ``scorecard reset --older-than-days``;
# this layer fires the same logic automatically at most once per interval
# under the existing flock so concurrent processes don't all GC at once.

# Retention horizon — cells whose last_seen_at is older than this are
# dropped. 90 days is long enough that quarterly model upgrades and
# seasonal scan patterns don't lose data; operators wanting tighter or
# looser retention pass ``auto_gc_after_days`` to ``ModelScorecard``.
# Pass ``None`` (or 0) to disable auto-GC entirely (manual reset still
# works).
DEFAULT_AUTO_GC_AFTER_DAYS = 90

# Don't run the cell-walk more than once per this many seconds — operator
# workloads often have many writes in a burst, and re-walking thousands of
# cells each time is wasted effort. 24h is granular enough that a stale
# cell at the cutoff stays at most one extra day.
_AUTO_GC_INTERVAL_SECONDS = 86400


class EventType:
    """Canonical event_type strings recorded against scorecard cells.

    See package docstring + the ``scorecard unwired producers``
    project memory for what "correct" / "incorrect" means for each.
    """
    CHEAP_SHORT_CIRCUIT = "cheap_short_circuit"
    MULTI_MODEL_CONSENSUS = "multi_model_consensus"
    JUDGE_REVIEW = "judge_review"
    TOOL_EVIDENCE = "tool_evidence"
    OPERATOR_FEEDBACK = "operator_feedback"
    # Sister of MULTI_MODEL_CONSENSUS for the agreed-verdict case:
    # panel landed on the same is_exploitable answer but their
    # reasoning text diverged beyond a configured threshold. The
    # outlier model — the one whose reasoning sits farthest from
    # the rest — gets ``incorrect``; non-outliers get ``correct``.
    # Threshold + outlier identification live in
    # :mod:`core.llm.semantic_entropy`.
    REASONING_DIVERGENCE = "reasoning_divergence"
    # IntentMatchJudge v1 verdict on whether an LLM-generated exploit
    # targets the finding it was generated for. RESERVED — no producer
    # writes it yet (packages.llm_analysis.intent_match exists but is
    # not wired to the scorecard; the producer lands with the
    # exploit-engine arc). Planned semantics: keyed by
    # (generator_model, judge_model); ``correct`` = ``matches``
    # verdict; ``incorrect`` = ``off_target``; ``unknown`` =
    # ``uncertain`` (no calibrated answer). v1 is a weak signal —
    # heuristic-first with a 2-step LLM tiebreak, no ground-truth
    # calibration.
    EXPLOIT_INTENT_MATCH = "exploit_intent_match"
    # Terminal-fire chain-closure outcome from /exploit's engine.
    # RESERVED — the producer lands with the exploit-engine arc; no
    # module writes it yet. Planned semantics: ``correct`` = engine
    # verdict achieved (post-confirm-k, post-harness-side-channel
    # demotion). ``incorrect`` = attempted + returned candidate code
    # but couldn't achieve the goal on this target. Uncertain outcomes
    # (budget cap, interrupt, no candidate) and HARNESS_SIDE_CHANNEL
    # demotions are intentionally NOT recorded — they measure
    # substrate limits, not model reliability.
    EXPLOIT_CHAIN_CLOSURE = "exploit_chain_closure"
    # Per-call structured-output validity: did the response parse + match the
    # schema. ``correct`` = passed first time, ``incorrect`` = failed (the
    # provider may retry internally; this records the externally-observable
    # outcome only). Producer: ``LLMClient.generate_structured`` via the
    # run-end lifecycle flush. Recorded under the ``_structured`` decision
    # class so it's a universal "how often does this model follow the schema"
    # axis, decoupled from any task-specific reliability cell.
    SCHEMA_VALID = "schema_valid"
    # Cross-run verdict stability: same model, same finding, different
    # run — did the normalised verdict (positive/negative/inconclusive)
    # stay the same? ``correct`` = held; ``incorrect`` = flipped.
    # Producer: :mod:`core.llm.scorecard.stability`.
    CROSS_RUN_STABILITY = "cross_run_stability"
    # Cross-family check adjudicated against ground truth. Reserved:
    # the live cross-family path is a 1-vs-1 primary/checker pair with
    # no ground-truth resolution, so nothing currently earns this
    # correctness-graded slot — mere disagreement records
    # CROSS_FAMILY_CONSISTENCY below instead.
    CROSS_FAMILY_CHECK = "cross_family_check"
    # Cross-family agreement/disagreement between the primary and a
    # checker from a different model family. ``correct`` = checker
    # agreed; ``incorrect`` = checker disputed. A 1-vs-1 split carries
    # no majority and no ground truth, so — like CROSS_RUN_STABILITY —
    # this is a consistency/observability axis, deliberately kept out
    # of correctness-graded reliability pools (which allowlist event
    # types). Producer: :mod:`core.llm.scorecard.cross_family`.
    CROSS_FAMILY_CONSISTENCY = "cross_family_consistency"
    # Self-consistency: Stage F retried a finding (contradictory or
    # low confidence). ``correct`` = verdict held after retry;
    # ``incorrect`` = verdict flipped.
    # Producer: :mod:`core.llm.scorecard.self_consistency`.
    SELF_CONSISTENCY = "self_consistency"
    # Dataflow validation: mechanical dataflow analysis (CodeQL/IRIS
    # or structural tree-sitter) checked the LLM's reachability
    # claim. ``correct`` = confirmed; ``incorrect`` = refuted.
    # Producer: :mod:`core.llm.scorecard.dataflow_validation`.
    DATAFLOW_VALIDATION = "dataflow_validation"
    # Study-loop answer at the re-review trigger point (the
    # verdict-changing path). ``correct`` = the independent second
    # resolution agreed and the answer was delivered; ``incorrect`` =
    # it disagreed / abstained / failed receipt verification and the
    # answer was quarantined as inconclusive. Recorded under the
    # ``study_question`` decision class so calibrated consensus can
    # weight models on study reliability. Producer: the audit study
    # consumer's agreement gate.
    STUDY_QUESTION = "study_question"
    # Offline audit-corpus probe against labelled ground truth.
    # ``correct`` = the model's verdict matched the corpus label.
    # Producer: ``core.audit.corpus.run_corpus._record_scorecard``
    # under ``audit:<bug_class>`` cells. (That producer referenced
    # this constant before it existed — the AttributeError was
    # swallowed by its best-effort catch, so corpus runs recorded
    # nothing.)
    CORPUS_GROUND_TRUTH = "corpus_ground_truth"
    # /validate came back on a prior audit LLM verdict via the
    # Reflexion feedback importer. ``correct`` = the model's journal
    # verdict agreed with /validate's conclusion (positive verdict
    # confirmed, or clean verdict not contradicted); ``incorrect`` =
    # /validate disproved a positive verdict or confirmed a finding
    # the model called clean. Producer:
    # :mod:`core.llm.scorecard.validate_feedback`, wired from
    # ``core.audit.feedback.import_validation_results`` — the live
    # writer of ``audit:<CWE>`` cells (the corpus harness is offline).
    VALIDATE_FEEDBACK = "validate_feedback"


ALL_EVENT_TYPES: tuple[str, ...] = (
    EventType.CHEAP_SHORT_CIRCUIT,
    EventType.MULTI_MODEL_CONSENSUS,
    EventType.JUDGE_REVIEW,
    EventType.TOOL_EVIDENCE,
    EventType.OPERATOR_FEEDBACK,
    EventType.REASONING_DIVERGENCE,
    EventType.EXPLOIT_INTENT_MATCH,
    EventType.EXPLOIT_CHAIN_CLOSURE,
    EventType.SCHEMA_VALID,
    EventType.CROSS_RUN_STABILITY,
    EventType.CROSS_FAMILY_CHECK,
    EventType.CROSS_FAMILY_CONSISTENCY,
    EventType.SELF_CONSISTENCY,
    EventType.DATAFLOW_VALIDATION,
    EventType.STUDY_QUESTION,
    EventType.CORPUS_GROUND_TRUTH,
    EventType.VALIDATE_FEEDBACK,
)


# Outcome value passed to ``record_event``.
Outcome = Literal["correct", "incorrect"]


# Policy override values stored on each cell.
PolicyOverride = Literal["auto", "force_short_circuit", "force_fall_through"]


class Policy:
    """Policy decisions returned by ``should_short_circuit``.

    ``SHADOW`` is a per-call sampling decision: a cell whose stored
    state is short-circuit-worthy still runs full ANALYSE on a
    fraction of calls so fresh ground-truth comparison data keeps
    flowing in. Without this, once trusted, a cell never sees full
    again, and silent drift (cheap-model behaviour change, prompt
    change, model upgrade) goes undetected. From the consumer's
    perspective ``SHADOW`` and ``LEARNING`` behave identically —
    run both and record the outcome.
    """
    SHORT_CIRCUIT = "short_circuit"   # cheap verdict trusted; skip full
    FALL_THROUGH = "fall_through"     # always run full
    LEARNING = "learning"             # not enough data; run both
    SHADOW = "shadow"                 # trusted, but re-validate this call


@dataclass
class _EventCounts:
    """Per-event-type tallies on a single cell."""
    correct: int = 0
    incorrect: int = 0

    def total(self) -> int:
        return self.correct + self.incorrect


@dataclass
class DecisionClassStats:
    """All recorded data for a single ``(model, decision_class)`` cell.

    A read of this dataclass is intended for CLI / introspection;
    the scorecard's internal storage is a nested dict that this
    object materialises from. Keep the fields read-only —
    mutations go through :class:`ModelScorecard` so the lock and
    persistence stay correct.
    """
    decision_class: str
    model: str
    first_seen_at: str
    last_seen_at: str
    model_version: str
    policy_override: PolicyOverride
    events: dict[str, _EventCounts]
    disagreement_samples: list[dict[str, str]] = field(default_factory=list)
    # Lifecycle metrics — a volume/cost/speed signal, separate from the
    # correct/incorrect reliability events. Bumped by register_uses once per
    # run lifecycle; never affects the Wilson verdict. The cost + tokens are
    # the "did I get value for money" axis every operator cares about.
    calls: int = 0
    cost_usd: float = 0.0
    tokens: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms_sum: int = 0
    latency_ms_max: int = 0
    # Integrity verdict of the locked read this row was materialised
    # from. False only in the key-unusable clamp, where the sidecar
    # stays readable for INTROSPECTION (CLI tables, estimators) but is
    # unverifiable — AUTHORITY consumers (the calibrated-merge
    # reliability weight) must treat untrusted rows as uninformative
    # rather than let a forged cell steer routing through the stats
    # surface. Tampered files under a usable key never materialise
    # rows at all (discarded at read).
    trusted: bool = True

def _wilson_upper_bound(successes: int, failures: int, *,
                         z: float = 1.96) -> float:
    """Wilson 95% upper bound on the failure-rate parameter.

    Treats ``failures`` as the "successes" of the failure-rate trial
    (we're computing CI on miss-rate, so failures ARE the events of
    interest). Returns 1.0 when total observations is 0 — caller
    should treat that as "no data, can't gate".

    Why Wilson rather than e.g. exact Clopper-Pearson:
      * Wilson is symmetric and well-behaved at small n.
      * Closed-form, no special functions needed.
      * Standard for proportion confidence in stats literature
        (Wilson, 1927) — operators reading "Wilson 95% UB" know
        what's meant.

    z=1.96 corresponds to 95%. Hardcoded rather than parametrised
    because changing it would invalidate accumulated cells'
    interpretation; if we ever need a different confidence level,
    bump SCHEMA_VERSION and migrate.
    """
    n = successes + failures
    if n == 0:
        return 1.0
    p = failures / n
    denom = 1 + z * z / n
    centre = p + z * z / (2 * n)
    spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (centre + spread) / denom


def _bounded(s: str) -> str:
    """Slice one persisted-sample string leaf to the canonical
    reasoning cap. Sink-side belt-and-braces under the per-producer
    slices: sibling fields without a producer slice (join keys,
    triggers, method names) and forged/corrupt run-report strings
    must not park multi-MB text in the sidecar, which every read
    re-parses under the flock. Applied AFTER redaction so a slice
    can never cut a secret out of pattern range first."""
    from core.llm.scorecard import _MAX_REASONING_CHARS
    return s[:_MAX_REASONING_CHARS]


def _redact_tree(v: object) -> object:
    """Secret-redact AND length-bound every string reachable in a
    sample value.

    Shape-preserving for the JSON-representable types (str redacted
    then sliced; dict/list/tuple descended; int/float/bool/None passed
    through — they carry no text). Anything else is str-coerced and
    redacted: an exotic type would fail JSON serialisation anyway, and
    coercion is the fail-safe direction — a value must never reach
    disk unredacted just because of its type.
    """
    from core.security.redaction import redact_secrets

    if isinstance(v, str):
        return _bounded(redact_secrets(v))
    if isinstance(v, dict):
        # Keys join the pass too: a secret-bearing string used as a
        # dict key (an LLM-echoed header dict riding a model-derived
        # sample tree) reaches json.dump just as well as a value —
        # keys were the one shape that skipped redaction. Non-str
        # keys pass through: they carry no text and str-coercing
        # them would corrupt the shape on reload.
        return {
            (_bounded(redact_secrets(k)) if isinstance(k, str) else k):
                _redact_tree(x)
            for k, x in v.items()
        }
    if isinstance(v, (list, tuple)):
        return [_redact_tree(x) for x in v]
    if v is None or isinstance(v, (int, float, bool)):
        return v
    return _bounded(redact_secrets(str(v)))


def _parse_seen_ts(value: object) -> datetime | None:
    """Parse a cell's ``last_seen_at`` for age comparisons.

    The writer stamps ``+00:00``-suffixed ISO, but ``adopt`` ingests
    operator-blessed foreign history whose ``Z``-suffix or naive
    stamps compared correctly against a lexicographic cutoff only by
    accident of string ordering. Z-suffix normalises; naive stamps
    read as UTC. ``None`` (missing / non-str / unparseable) means age
    unknown — age-based deletion keeps the cell, matching the
    timestampless-cell rule."""
    if not isinstance(value, str) or not value:
        return None
    s = value.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _now_iso() -> str:
    """UTC now in ISO 8601, second precision. Used for first/last
    seen timestamps. Stable across timezones — operators inspecting
    the JSON across machines see consistent ordering."""
    return utc_now_iso(precision="s")


def repo_key(repo: str | Path) -> str:
    """Stable, non-reversible identity for one analysis target.

    SHA-256 of the resolved absolute path, truncated to 16 hex chars
    (64 bits — collision-safe at the tens-of-targets scale a
    ``repos`` ledger holds). Only the hash ever persists: the sidecar
    is designed to outlive the run, and raw filesystem paths carry
    usernames and host layout that must not land in a shareable
    ledger. Two checkouts of the same project at different paths
    count as distinct targets — the ledger tracks WHERE evidence was
    earned, and path identity is the only ambient notion of "where"
    every consumer already has.
    """
    resolved = str(Path(repo).resolve())
    digest = hashlib.sha256(
        resolved.encode("utf-8", errors="surrogatepass"),
    )
    return digest.hexdigest()[:16]


def _safe_int(v, default: int = 0) -> int:
    """Coerce to ``int`` defensively — wrong-type/malformed cell fields
    (a hand-edited ``"calls": "abc"``, a JSON list slipped in,
    ``None``) coerce to the default rather than raising out of the
    locked context and aborting the whole write.

    Delegates to :func:`core.llm.coerce.to_int_safe`; kept as a local
    named export because the cell-coercion sites throughout this
    module call it positionally.
    """
    from core.llm.coerce import to_int_safe
    return to_int_safe(v, default=default)


def _safe_float(v, default: float = 0.0) -> float:
    """Float counterpart to :func:`_safe_int`. Wrong-type values → default."""
    from core.llm.coerce import to_float_safe
    return to_float_safe(v, default=default)


def _warn_malformed_once(path: Path, detail: str) -> None:
    """One warning per sidecar path per process when a read surface
    skips a malformed shape. The skip itself is the structured
    refusal — the sidecar parses as JSON but an inner shape is junk
    (forged under the key-unusable clamp, or hand-corrupted), and the
    module's demote-never-error doctrine applies to shapes exactly as
    it does to verification failures."""
    key = str(path)
    if key in _malformed_warned_paths:
        return
    _malformed_warned_paths.add(key)
    logger.warning(
        "scorecard: malformed cell shape(s) in %s (%s) — skipped at read; the shapes never steer routing. Repair or reset the sidecar to clear this.", path, detail,
    )


def _cell_event_buckets(cell: dict, event_type: str) -> dict:
    """One event type's bucket map from a cell, shape-guarded.

    The read counterpart of ``_ensure_cell``'s write-path
    normalisation: a missing ``events`` key, a non-dict ``events``
    value, or a non-dict bucket map (all reachable via a forged
    sidecar kept readable under the key-unusable clamp, or via
    hand-edited pre-MAC history) reads as "no observations" instead
    of raising out of the trust-policy query. Non-mutating — read
    surfaces must never rewrite unverified content in place."""
    events = cell.get("events")
    if not isinstance(events, dict):
        return {}
    buckets = events.get(event_type)
    return buckets if isinstance(buckets, dict) else {}


def _empty_events() -> dict[str, dict[str, dict[str, int]]]:
    """A fresh ``events`` dict: every known event type present, each mapped to
    an empty age-bucket map (``{}``). Buckets (``"YYYY-MM" -> {correct,
    incorrect}``) are added lazily by :meth:`ModelScorecard.record_event`. All
    event types are present so the JSON shape is identical across cells."""
    return {et: {} for et in ALL_EVENT_TYPES}


def _migrate_events_v1_to_v2(cell: dict) -> None:
    """In place: convert a cell's flat v1 ``events[type] = {correct, incorrect}``
    to v2 age-bucketed ``events[type] = {month: {correct, incorrect}}``.

    Flat counts fold into ONE bucket keyed by the cell's last-seen month (the
    best-known freshness for that aggregate); zero-count types become empty
    ``{}``. Idempotent — already-bucketed entries are left untouched, so this is
    also safe as the ``_ensure_cell`` defensive backfill."""
    events = cell.get("events")
    if not isinstance(events, dict):
        cell["events"] = _empty_events()
        return
    ts = cell.get("last_seen_at") or cell.get("first_seen_at") or _now_iso()
    try:
        month = bucket_key(ts)
    except ValueError:
        month = bucket_key(_now_iso())
    for et, counts in list(events.items()):
        if not isinstance(counts, dict):
            # Hand-edited / corrupted entry: normalise to an empty
            # bucket map rather than raising TypeError out of the
            # locked write and aborting the whole migration.
            events[et] = {}
            continue
        if is_bucketed(counts):
            continue
        c = _safe_int(counts.get("correct"), 0)
        i = _safe_int(counts.get("incorrect"), 0)
        events[et] = {month: {"correct": c, "incorrect": i}} if (c or i) else {}


def _current_class(decision_class: str) -> str:
    """The decision class with its rule named without the rules folder."""
    consumer, colon, rule = decision_class.partition(":")
    return f"{consumer}{colon}{current_rule_name(rule)}" if colon else decision_class


def _use_current_rule_names(models: object) -> None:
    """Keep history and pins of RAPTOR's own rules stored with the install folder.

    A pin for full analysis under a longer name always counts: one that was
    taken over before is no longer there.
    """
    for by_dc in models.values() if isinstance(models, dict) else ():
        if not isinstance(by_dc, dict):
            continue
        stored: dict[str, list[str]] = {}
        for key in by_dc:
            if (name := _current_class(key)) != key and isinstance(by_dc[key], dict):
                stored.setdefault(name, []).append(key)
        for name, keys in stored.items():
            pinned = [by_dc[key] for key in keys
                      if by_dc[key].get("policy_override") == "force_fall_through"]
            for cell in pinned:
                cell["policy_override"] = "auto"
            if name not in by_dc:
                by_dc[name] = by_dc.pop(max(
                    keys, key=lambda key: str(by_dc[key].get("last_seen_at") or "")))
            if pinned and isinstance(by_dc[name], dict):
                by_dc[name]["policy_override"] = "force_fall_through"


def _migrate(data: dict, from_version) -> bool:
    """Migrate ``data`` in place from ``from_version`` to ``SCHEMA_VERSION``.
    Returns True on success, False for an unknown version (caller raises rather
    than silently corrupting). Currently: v1 -> v2 (flat -> bucketed events)."""
    if from_version == 1:
        for by_dc in (data.get("models") or {}).values():
            if not isinstance(by_dc, dict):
                continue
            for cell in by_dc.values():
                if isinstance(cell, dict):
                    _migrate_events_v1_to_v2(cell)
        data["version"] = SCHEMA_VERSION
        return True
    return False


# ---------------------------------------------------------------------------


class ModelScorecard:
    """Per-model reliability tracker. See package docstring.

    Construct one per process; the object holds an in-memory cache
    of the latest disk state, refreshed on every operation that
    touches the lock. Concurrent processes coordinate via flock on
    the sidecar.

    Operations:
      * :meth:`record_event` — record one observation for a cell.
      * :meth:`should_short_circuit` — query trust policy for a cell.
      * :meth:`get_stats` — read all cells (for CLI / introspection).
      * :meth:`set_policy_override` — pin a cell's policy.
      * :meth:`reset` — clear cells matching given criteria.
    """

    def __init__(
        self,
        path: Path,
        *,
        retain_samples: bool = True,
        miss_rate_ceiling: float = DEFAULT_MISS_RATE_CEILING,
        shadow_rate: float = 0.0,
        auto_gc_after_days: int | None = DEFAULT_AUTO_GC_AFTER_DAYS,
        auto_gc_interval_seconds: float = _AUTO_GC_INTERVAL_SECONDS,
        keep_models: set[str] | None = None,
        freshness_half_life_days: float | None = None,
        rng=None,
    ) -> None:
        """``shadow_rate`` is the probability (0-1) that a call to a
        trusted cell returns ``Policy.SHADOW`` instead of
        ``SHORT_CIRCUIT``. The consumer then runs full ANALYSE
        alongside cheap and records the outcome — keeping fresh
        signal flowing in even on cells that have been short-
        circuiting for a while. Default 0.0 (no shadowing) for
        substrate determinism in tests; LLMClient defaults to a
        small non-zero rate for production use.

        ``rng`` is a callable returning a float in [0, 1). Tests
        inject a deterministic stub; production uses
        ``random.random``.
        """
        if not 0.0 <= shadow_rate <= 1.0:
            msg = f"shadow_rate must be in [0, 1], got {shadow_rate}"
            raise ValueError(msg)
        self.path = Path(path)
        self.retain_samples = retain_samples
        self.miss_rate_ceiling = miss_rate_ceiling
        self.shadow_rate = shadow_rate
        self.auto_gc_after_days = auto_gc_after_days
        self.auto_gc_interval_seconds = auto_gc_interval_seconds
        # Freshness half-life (days) for age-weighting the cell counts at verdict
        # time. None / <=0 = disabled → counts are summed unweighted (identical
        # to pre-v2 behaviour). See freshness.py.
        self.freshness_half_life_days = freshness_half_life_days
        # Cells whose ``model`` is in ``keep_models`` are protected
        # from auto-GC regardless of last_seen_at age. Intent: an
        # operator who configures a model in models.json but takes
        # a quarter off shouldn't lose Wilson-bound calibration
        # data when they return. ``LLMClient`` populates this from
        # the operator's primary + fallback model names; CLI /
        # tests that don't pass it get unprotected behaviour
        # (manual ``reset --model X`` still works to retire a
        # specific model). Frozen ``set`` for cheap lookups.
        self.keep_models: set[str] = (
            set(keep_models) if keep_models else set()
        )
        self._rng = rng if rng is not None else random.random
        # Trust state of the most recent locked read (set by
        # _LockCtx). False only in the key-unusable clamp: the
        # sidecar content is readable for introspection but the
        # trust surface (short-circuit, force_short_circuit pins)
        # must not act on unverifiable data. Tampered/legacy files
        # under a USABLE key never reach consumers at all — they are
        # discarded at read and quarantined on the next write (see
        # core.llm.scorecard.integrity).
        self._last_read_trusted: bool = True

    # ----- public API -----

    def record_event(
        self,
        decision_class: str,
        model: str,
        event_type: str,
        outcome: Outcome,
        *,
        model_version: str | None = None,
        sample: dict[str, str] | None = None,
        repo: str | Path | None = None,
    ) -> None:
        """Record one observation for a ``(model, decision_class)``
        cell.

        ``sample`` is an optional disagreement-reasoning record kept
        for the operator's research surface. Keep the strings short
        (the LLM's reasoning, not the prompt) and never include
        source code under analysis. The sample is appended only on
        ``outcome="incorrect"`` and only when ``self.retain_samples``
        is true; capped at :data:`MAX_DISAGREEMENT_SAMPLES` per
        cell on a most-recent-wins basis.

        ``repo`` is the analysis target the observation was earned on
        (any path-like; only its :func:`repo_key` hash persists).
        Recorded into the cell's target-diversity ledger for
        ``cheap_short_circuit`` events — the evidence stream
        :meth:`should_short_circuit` gates on. Callers should pass
        the OPERATOR-resolved target, never a value read back out of
        a scanned artifact (a target-supplied path could mint fake
        diversity). Omitting it keeps the observation counting toward
        the Wilson math but contributes zero target diversity.
        """
        self._validate_event(event_type, outcome)
        with self._with_lock() as data:
            self._apply_event(
                data, decision_class, model, event_type, outcome,
                model_version=model_version, sample=sample, repo=repo,
            )

    def record_events(self, events: list[dict]) -> None:
        """Record a batch of observations under ONE lock/write cycle.

        Each entry: ``{"decision_class": str, "model": str,
        "event_type": str, "outcome": Outcome}`` plus optional
        ``model_version`` / ``sample`` / ``repo`` (same semantics as
        :meth:`record_event`). Every entry is validated BEFORE the
        lock is taken, so a bad entry raises without a partial write.

        Exists because each :meth:`record_event` call is a full
        flock + load + verify + atomic-rewrite cycle; bulk seeding
        (imports, back-propagation, test fixtures) at one write per
        event is O(n) fsyncs and measured in seconds on slow disks.
        Mirrors :meth:`register_uses`'s one-batched-write contract.
        """
        if not events:
            return
        for ev in events:
            self._validate_event(ev.get("event_type"), ev.get("outcome"))
            if not ev.get("model") or not ev.get("decision_class"):
                msg = "record_events: each entry needs model and decision_class"
                raise ValueError(msg)
        with self._with_lock() as data:
            for ev in events:
                self._apply_event(
                    data, ev["decision_class"], ev["model"],
                    ev["event_type"], ev["outcome"],
                    model_version=ev.get("model_version"),
                    sample=ev.get("sample"),
                    repo=ev.get("repo"),
                )

    @staticmethod
    def _validate_event(event_type: str | None, outcome: str | None) -> None:
        if event_type not in ALL_EVENT_TYPES:
            msg = (
                f"unknown event_type {event_type!r} — must be one of "
                f"{sorted(ALL_EVENT_TYPES)}"
            )
            raise ValueError(msg)
        if outcome not in ("correct", "incorrect"):
            msg = f"outcome must be 'correct' or 'incorrect', got {outcome!r}"
            raise ValueError(msg)

    def _apply_event(
        self,
        data: dict,
        decision_class: str,
        model: str,
        event_type: str,
        outcome: Outcome,
        *,
        model_version: str | None = None,
        sample: dict[str, str] | None = None,
        repo: str | Path | None = None,
    ) -> None:
        """Mutate one cell for one observation. Caller holds the lock."""
        cell = self._ensure_cell(data, model, decision_class)
        now_iso = _now_iso()
        # setdefault on the event-type key too: cells persisted
        # before an event type existed lack its key (the schema
        # migration only backfills known-at-migration types).
        bucket = cell["events"].setdefault(event_type, {}).setdefault(
            bucket_key(now_iso), {"correct": 0, "incorrect": 0}
        )
        bucket[outcome] += 1
        # Target-diversity ledger, CHEAP_SHORT_CIRCUIT only: the
        # ledger must mirror exactly the evidence stream the
        # short-circuit gate reads. Other event types don't feed
        # that gate's Wilson math, so a repo passed with them must
        # not inflate its target diversity either.
        if repo and event_type == EventType.CHEAP_SHORT_CIRCUIT:
            self._note_repo(cell, repo_key(repo), now_iso)
        cell["last_seen_at"] = now_iso
        if model_version:
            cell["model_version"] = model_version
        if (outcome == "incorrect"
                and self.retain_samples
                and sample is not None):
            self._append_sample(cell, event_type, sample)

    @staticmethod
    def _append_sample(
        cell: dict, event_type: str, sample: dict[str, str],
    ) -> None:
        """Append one disagreement sample to a cell — the single sink
        every producer's sample funnels through.

        Secret redaction happens HERE, not per-producer: models
        occasionally quote a tool-output snippet carrying an API key,
        Bearer token, or secrets-stuffed URL, and the sidecar is
        designed to outlive the run — a producer that forgot its own
        ``redact_secrets`` call would park the secret on disk
        indefinitely (that drift had already happened: one of seven
        producers redacted). Redaction descends the whole value tree
        (str leaves rewritten inside lists/tuples/dicts too — a
        str-leaves-only pass let a secret ride to disk inside a list
        value); numeric/bool/None leaves carry no text and pass
        through, and any other type is str-coerced THEN redacted, so
        no value shape ever bypasses the pass. Container shapes are
        preserved. Every string leaf (and key) is also length-bounded
        here — the sink-side counterpart of the per-producer
        ``_MAX_REASONING_CHARS`` slices, so a producer field without
        its own slice (or a forged run report upstream) cannot park
        multi-MB strings in the sidecar. Caller holds the lock.
        """
        from core.security.redaction import redact_secrets

        samples = cell.setdefault("disagreement_samples", [])
        # Top-level KEYS join the pass too — the tree walk redacts
        # keys at every nesting level below, and the outermost dict
        # must not be the one shape that skips it.
        samples.append({
            "ts": _now_iso(),
            "event_type": event_type,
            **{
                (_bounded(redact_secrets(k)) if isinstance(k, str) else k):
                    _redact_tree(v)
                for k, v in sample.items()
            },
        })
        # Trim to most-recent N. We cap rather than rotate
        # because operators inspecting samples want the
        # latest failure modes — older samples may reflect
        # an earlier model snapshot.
        if len(samples) > MAX_DISAGREEMENT_SAMPLES:
            cell["disagreement_samples"] = (
                samples[-MAX_DISAGREEMENT_SAMPLES:]
            )

    @staticmethod
    def _note_repo(cell: dict, key: str, now_iso: str) -> None:
        """Record one hashed target key in the cell's diversity
        ledger (``repos``: hashed key → last-seen timestamp), bounded
        at :data:`MAX_REPO_KEYS` with oldest-last-seen evicted first.
        Write-path shape normalisation like the events handling: a
        junk-shaped ``repos`` value is replaced (it holds no
        recoverable diversity, and losing it only WITHHOLDS authority
        — the fail-closed direction). Caller holds the lock."""
        repos = cell.get("repos")
        if not isinstance(repos, dict):
            repos = {}
            cell["repos"] = repos
        repos[key] = now_iso
        if len(repos) > MAX_REPO_KEYS:
            overflow = len(repos) - MAX_REPO_KEYS
            for stale in sorted(
                repos, key=lambda k: str(repos.get(k, "")),
            )[:overflow]:
                repos.pop(stale, None)

    def _repo_diversity_ok(
        self, cell: dict, repo: str | Path | None,
    ) -> bool:
        """Whether the cell's earned trust may spend on ``repo``.

        True when the cell's evidence spans at least
        :data:`REPO_DIVERSITY_FLOOR` distinct targets (the trust
        demonstrably generalises), or when ``repo`` itself
        contributed evidence (a target always spends the trust it
        helped earn, at any diversity). Fail-closed everywhere else:
        a legacy cell whose records predate the ledger counts as
        ZERO diversity — never as "unknown = distinct" — and a query
        without a target identity gets no same-target grant.
        """
        repos = cell.get("repos")
        keys = set(repos) if isinstance(repos, dict) else set()
        if len(keys) >= REPO_DIVERSITY_FLOOR:
            return True
        return bool(repo) and repo_key(repo) in keys  # type: ignore[arg-type]

    def register_uses(self, uses: list[dict]) -> None:
        """Record per-(model, decision_class) USAGE — a volume/presence signal,
        not a reliability outcome. Bumps each cell's ``calls`` counter and
        last_seen; never touches the correct/incorrect events, so it cannot
        affect the Wilson verdict or routing.

        Intended to be flushed ONCE per run lifecycle (e.g. from ``LLMClient``
        at process exit over ``get_fired_models()``) — so the per-call cost is
        zero and a model that was *used* but not yet *scored* against an oracle
        still shows up in the scorecard. One batched write for the whole list.

        Each entry: ``{"model": str, "decision_class": str, "calls": int,
        "model_version": Optional[str]}`` plus optional lifecycle metrics —
        ``cost_usd``, ``tokens``, ``input_tokens``, ``output_tokens``,
        ``latency_ms_sum``, ``latency_ms_max``. Missing metrics are treated as
        0 (so callers can opt in to richer enrichment without changing the
        signature)."""
        if not uses:
            return
        with self._with_lock() as data:
            for u in uses:
                model = u.get("model")
                dc = u.get("decision_class")
                if not model or not dc:
                    continue
                cell = self._ensure_cell(data, model, dc)
                cell["calls"] = _safe_int(cell.get("calls"), 0) + _safe_int(u.get("calls"), 1)
                cell["cost_usd"] = _safe_float(cell.get("cost_usd"), 0.0) + _safe_float(u.get("cost_usd"), 0.0)
                cell["tokens"] = _safe_int(cell.get("tokens"), 0) + _safe_int(u.get("tokens"), 0)
                cell["input_tokens"] = _safe_int(cell.get("input_tokens"), 0) + _safe_int(u.get("input_tokens"), 0)
                cell["output_tokens"] = _safe_int(cell.get("output_tokens"), 0) + _safe_int(u.get("output_tokens"), 0)
                cell["latency_ms_sum"] = _safe_int(cell.get("latency_ms_sum"), 0) + _safe_int(u.get("latency_ms_sum"), 0)
                u_max = _safe_int(u.get("latency_ms_max"), 0)
                if u_max > _safe_int(cell.get("latency_ms_max"), 0):
                    cell["latency_ms_max"] = u_max
                # Optional batched schema-validity outcomes for this cell:
                # accumulate into the current-month bucket of the SCHEMA_VALID
                # event so the result counts towards the standard Wilson view
                # over that slot. correct = response parsed + matched schema;
                # incorrect = it didn't.
                from core.llm.coerce import to_int_safe
                pass_n = to_int_safe(u.get("schema_valid_pass", 0))
                fail_n = to_int_safe(u.get("schema_valid_fail", 0))
                if pass_n or fail_n:
                    now_iso = _now_iso()
                    sv = cell["events"].setdefault(EventType.SCHEMA_VALID, {})
                    bucket = sv.setdefault(
                        bucket_key(now_iso), {"correct": 0, "incorrect": 0})
                    bucket["correct"] += pass_n
                    bucket["incorrect"] += fail_n
                cell["last_seen_at"] = _now_iso()
                mv = u.get("model_version")
                if mv:
                    cell["model_version"] = mv

    def should_short_circuit(
        self,
        decision_class: str,
        model: str,
        *,
        sample_size_floor: int = DEFAULT_SAMPLE_SIZE_FLOOR,
        repo: str | Path | None = None,
    ) -> str:
        """Return a :class:`Policy` value for whether to trust the
        cheap-tier verdict on this cell.

        The decision is from **measured miss-rate**, never from a
        model's self-reported confidence. We compute the Wilson 95%
        upper bound on the failure rate of cheap_short_circuit
        events for this cell; if that upper bound is at or below
        :attr:`miss_rate_ceiling`, the cell is trustworthy. With
        too few observations to compute a tight CI, return
        ``Policy.LEARNING`` so the consumer runs both cheap and
        full and we accumulate ground-truth comparison data.

        ``repo`` is the target the trust would SPEND on (any
        path-like; hashed via :func:`repo_key` before comparison). A
        measured-trustworthy cell additionally passes the
        target-diversity gate: authority spends only when the cell's
        evidence spans :data:`REPO_DIVERSITY_FLOOR` distinct targets
        or ``repo`` itself contributed evidence. Otherwise the
        answer demotes to ``Policy.LEARNING`` — the consumer keeps
        running both tiers and recording outcomes, which is exactly
        what grows the diversity that opens the gate. Never a
        verdict flip: the gate only withholds the skip. Cells whose
        records predate the ledger count as zero diversity
        (fail-closed), so trust farmed on one repo cannot spend on
        an unrelated target by itself. This gate is query-time and
        target-relative — the CLI's target-agnostic policy column
        shows the measured policy, which such a cell still earns.

        Operator pins via ``policy_override`` short-circuit the
        computation entirely (including the diversity gate);
        explicit operator intent beats measured drift.
        """
        with self._with_lock(write=False) as data:
            cell = self._read_cell(data, model, decision_class)
            # Capture the integrity verdict INSIDE the lock scope:
            # ``_last_read_trusted`` is instance state overwritten by
            # every read's ``_check_integrity``, so another thread's
            # read landing between our lock release and the check
            # below could flip it in either direction — granting
            # trust from an unverifiable read, or clamping a
            # verifiable one. The read flock is SHARED (LOCK_SH), so
            # concurrent same-instance readers can interleave — but
            # they all parse the same locked-out-of-write bytes and
            # compute the same verdict, so inside the scope the flag
            # still equals THIS read's verdict; only a WRITE (which
            # takes LOCK_EX) could change it, and writes are excluded
            # while we hold the shared lock.
            trusted = self._last_read_trusted
        if cell is None:
            return Policy.LEARNING

        override = cell.get("policy_override", "auto")
        if not trusted:
            # Key-unusable clamp (see integrity module): the sidecar
            # can't be verified, so nothing in it may grant trust. A
            # force_fall_through pin is still honoured — more
            # analysis is the safe direction — but measured counts
            # and force_short_circuit pins are exactly what a forger
            # would plant.
            if override == "force_fall_through":
                return Policy.FALL_THROUGH
            return Policy.LEARNING
        if override == "force_short_circuit":
            return Policy.SHORT_CIRCUIT
        if override == "force_fall_through":
            return Policy.FALL_THROUGH

        ev = _cell_event_buckets(cell, EventType.CHEAP_SHORT_CIRCUIT)
        policy = self._measured_policy(
            ev, self.freshness_half_life_days,
            sample_size_floor=sample_size_floor,
        )
        if policy != Policy.SHORT_CIRCUIT:
            return policy
        # Target-diversity gate: measured trust may only spend
        # cross-target once it was earned on REPO_DIVERSITY_FLOOR
        # distinct targets (or on this very target). LEARNING, not
        # FALL_THROUGH — the evidence is good, it just hasn't
        # demonstrated generalisation yet, and learning mode is what
        # accrues the missing diversity.
        if not self._repo_diversity_ok(cell, repo):
            return Policy.LEARNING
        # Cell is short-circuit-worthy. Roll the re-shadowing dice:
        # with probability ``shadow_rate`` we run full anyway so the
        # cell keeps accumulating fresh ground-truth signal and we
        # detect drift if cheap-model behaviour changes. Operator
        # pins (``policy_override``) sit above this — explicit intent
        # is never sampled away.
        if self.shadow_rate > 0 and self._rng() < self.shadow_rate:
            return Policy.SHADOW
        return Policy.SHORT_CIRCUIT

    def _measured_policy(
        self, ev: dict, half_life_days: float | None,
        *, sample_size_floor: int = DEFAULT_SAMPLE_SIZE_FLOOR,
    ) -> str:
        """The measured short-circuit policy for one cell's
        ``cheap_short_circuit`` buckets — SHORT_CIRCUIT / FALL_THROUGH /
        LEARNING — ignoring operator pins and shadow sampling.

        With ``half_life_days`` set, counts are freshness-weighted (recent
        observations dominate stale ones, so a model that regressed behind a
        floating alias surfaces instead of being averaged against its own past);
        ``n`` is then the fractional effective sample size, for which Wilson's
        interval is valid. With it ``None``/<=0 the counts are summed unweighted
        (pre-freshness behaviour). Shared by :meth:`should_short_circuit` and
        :meth:`measure_freshness_impact` so both judge identically."""
        if half_life_days:
            correct, incorrect = weighted_counts(
                ev, half_life_days, datetime.now(timezone.utc),
            )
        else:
            correct, incorrect = flatten_counts(ev)
        if correct + incorrect < sample_size_floor:
            return Policy.LEARNING
        if _wilson_upper_bound(correct, incorrect) > self.miss_rate_ceiling:  # type: ignore[arg-type]
            return Policy.FALL_THROUGH
        return Policy.SHORT_CIRCUIT

    def measure_freshness_impact(
        self, half_life_days: float, *, sample_size_floor: int = 10,
    ) -> dict[str, int]:
        """Offline gate: compare the cheap-short-circuit verdict for every cell
        with decay OFF (baseline) vs ON at ``half_life_days``, and tally how
        many trusted cells would FALL OUT of SHORT_CIRCUIT (and to which
        policy). Run this before enabling freshness by default — freshness lowers
        the effective sample size, and this quantifies the cold-start hit.
        Read-only; ignores operator pins and shadow sampling (measures the
        underlying drift signal)."""
        out = {
            "cells": 0,
            "short_circuit_baseline": 0,
            "short_circuit_weighted": 0,
            "flipped_out": 0,
            "flipped_out_to_learning": 0,
            "flipped_out_to_fall_through": 0,
            "flipped_in": 0,
        }
        with self._with_lock(write=False) as data:
            for by_dc in (data.get("models") or {}).values():
                if not isinstance(by_dc, dict):
                    continue
                for cell in by_dc.values():
                    if not isinstance(cell, dict):
                        continue
                    ev = (cell.get("events") or {}).get(
                        EventType.CHEAP_SHORT_CIRCUIT, {})
                    base = self._measured_policy(
                        ev, None, sample_size_floor=sample_size_floor)
                    wgt = self._measured_policy(
                        ev, half_life_days, sample_size_floor=sample_size_floor)
                    out["cells"] += 1
                    base_sc = base == Policy.SHORT_CIRCUIT
                    wgt_sc = wgt == Policy.SHORT_CIRCUIT
                    out["short_circuit_baseline"] += int(base_sc)
                    out["short_circuit_weighted"] += int(wgt_sc)
                    if base_sc and not wgt_sc:
                        out["flipped_out"] += 1
                        if wgt == Policy.LEARNING:
                            out["flipped_out_to_learning"] += 1
                        else:
                            out["flipped_out_to_fall_through"] += 1
                    elif not base_sc and wgt_sc:
                        out["flipped_in"] += 1
        return out

    def claim_and_record_tool_evidence(
        self,
        decision_class: str,
        model: str,
        finding_id: str,
        outcome: Outcome,
        *,
        model_version: str | None = None,
        sample: dict[str, str] | None = None,
    ) -> bool:
        """Atomic check-and-record for (decision_class, model,
        finding_id) — F088 atomicity closure.

        Combines the seen-set claim and the TOOL_EVIDENCE event
        record under a SINGLE ``_with_lock()`` cycle. Both writes
        persist together via the context's atomic save-on-exit, or
        neither does (the context's ``__exit__`` only persists when
        ``exc_type is None``).

        Replaces the prior split-call pattern (a `claim` followed by
        :meth:`record_event` in two separate ``_with_lock`` cycles).
        That pattern was non-atomic: a process kill / I/O error
        between the two persists could leave ``finding_id``
        permanently marked as seen with zero events recorded —
        subsequent retries would find the claim already present
        and return False, losing the event for good (Bugbot
        finding on PR #515).

        Returns ``True`` when the finding was claimed AND its event
        was recorded under this call. Returns ``False`` when
        ``finding_id`` was already in the seen-set (no event
        recorded — idempotent no-op).
        """
        if not finding_id:
            msg = "finding_id must be non-empty for idempotency"
            raise ValueError(msg)
        if outcome not in ("correct", "incorrect"):
            msg = f"outcome must be 'correct' or 'incorrect', got {outcome!r}"
            raise ValueError(msg)
        # Cheap read-locked membership probe first: the idempotent
        # no-op path (re-importing an already-recorded run) must not
        # pay a full write cycle — exiting the write context cleanly
        # persists (stamp + fsync + rename + auto-GC) even when
        # nothing changed. TOCTOU-safe: the write path below re-checks
        # under the exclusive lock; the probe only short-circuits the
        # already-seen case, it never grants the claim.
        # Trust gate on BOTH seen-set consults below: the seen-set is
        # suppression authority (membership silently drops a truth
        # event), and under the key-unusable clamp the sidecar's bytes
        # are readable-but-unverifiable — finding_ids are deterministic
        # and pre-seedable, so an unverified seen-set is exactly what a
        # same-user forger would plant to keep a bad model's
        # ``incorrect`` outcomes off the ledger. When the read is not
        # trusted, membership is inert (visible, non-suppressing) and
        # the event records; a duplicate count in the degraded-key
        # regime is the safe direction, per the
        # MAX_TOOL_EVIDENCE_SEEN_IDS rationale.
        with self._with_lock(write=False) as data:
            cell = self._read_cell(data, model, decision_class)
            # Same in-lock capture rationale as should_short_circuit.
            trusted = self._last_read_trusted
            seen_ids = (
                cell.get("tool_evidence_finding_ids") if cell else None
            )
            if (
                trusted
                and isinstance(seen_ids, list)
                and finding_id in seen_ids
            ):
                return False
        with self._with_lock() as data:
            trusted = self._last_read_trusted
            cell = self._ensure_cell(data, model, decision_class)
            seen = cell.get("tool_evidence_finding_ids")
            if not isinstance(seen, list):
                # Junk shape (str membership would be a substring
                # test) — normalise on the write path like every
                # other cell field.
                seen = []
                cell["tool_evidence_finding_ids"] = seen
            if finding_id in seen:
                if trusted:
                    return False
            else:
                seen.append(finding_id)
            # Newest-N eviction — see MAX_TOOL_EVIDENCE_SEEN_IDS for
            # the both-directions trade-off.
            if len(seen) > MAX_TOOL_EVIDENCE_SEEN_IDS:
                cell["tool_evidence_finding_ids"] = (
                    seen[-MAX_TOOL_EVIDENCE_SEEN_IDS:]
                )
            now_iso = _now_iso()
            bucket = cell["events"][EventType.TOOL_EVIDENCE].setdefault(
                bucket_key(now_iso), {"correct": 0, "incorrect": 0}
            )
            bucket[outcome] += 1
            cell["last_seen_at"] = now_iso
            if model_version:
                cell["model_version"] = model_version
            if (outcome == "incorrect"
                    and self.retain_samples
                    and sample is not None):
                self._append_sample(cell, EventType.TOOL_EVIDENCE, sample)
            return True

    def set_policy_override(
        self,
        decision_class: str,
        model: str,
        policy_override: PolicyOverride,
    ) -> None:
        """Pin a cell's policy. ``"auto"`` releases the pin and
        returns the cell to data-driven behaviour."""
        if policy_override not in ("auto", "force_short_circuit",
                                    "force_fall_through"):
            msg = (
                f"policy_override must be auto/force_short_circuit/"
                f"force_fall_through, got {policy_override!r}"
            )
            raise ValueError(msg)
        decision_class = _current_class(decision_class)
        with self._with_lock() as data:
            cell = self._ensure_cell(data, model, decision_class)
            cell["policy_override"] = policy_override

    def get_stats(
        self, *, freshness_half_life_days: float | None = None,
    ) -> list[DecisionClassStats]:
        """Materialise every cell as :class:`DecisionClassStats`.
        Used by the CLI; not the hot path.

        ``freshness_half_life_days`` (None = unweighted, the default) age-weights
        each cell's counts so the materialised view — and every column the CLI
        derives from it (policy / wilson-UB / calls-saved) — reflects the same
        freshness the live gate would apply. Weighted counts are rounded for a
        clean integer display."""
        out: list[DecisionClassStats] = []
        with self._with_lock(write=False) as data:
            # Same in-lock capture rationale as should_short_circuit.
            trusted = self._last_read_trusted
            for model, by_dc in (data.get("models") or {}).items():
                # Same isinstance discipline as measure_freshness_impact:
                # a junk per-model value or cell (readable-but-unverified
                # forgery, hand-edit) is skipped with a once-per-path
                # warning, never a crash.
                if not isinstance(by_dc, dict):
                    _warn_malformed_once(
                        self.path, f"non-dict value for model {model!r}")
                    continue
                for dc, cell in by_dc.items():
                    if not isinstance(cell, dict):
                        _warn_malformed_once(
                            self.path,
                            f"non-dict cell at {model!r}/{dc!r}")
                        continue
                    out.append(self._cell_to_stats(
                        model, dc, cell, trusted=trusted,
                        freshness_half_life_days=freshness_half_life_days))
        return out

    def get_stat(
        self, decision_class: str, model: str,
    ) -> DecisionClassStats | None:
        """Return one cell's stats, or None if absent."""
        decision_class = _current_class(decision_class)
        with self._with_lock(write=False) as data:
            cell = self._read_cell(data, model, decision_class)
            trusted = self._last_read_trusted
            if cell is None:
                return None
            return self._cell_to_stats(
                model, decision_class, cell, trusted=trusted,
            )

    def reset(
        self,
        *,
        decision_class: str | None = None,
        model: str | None = None,
        older_than_days: int | None = None,
        all_: bool = False,
    ) -> int:
        """Delete cells matching the given criteria.

        Exactly one of: a specific ``decision_class`` (with optional
        ``model`` to scope), ``model`` only (clear everything for
        that model — the model-switch case), ``older_than_days``
        (cells whose ``last_seen_at`` is older), or ``all_=True``.

        Returns the number of cells deleted.
        """
        if (decision_class is None and model is None
                and older_than_days is None and not all_):
            msg = (
                "reset() requires a filter — pass decision_class, "
                "model, older_than_days, or all_=True"
            )
            raise ValueError(msg)

        deleted = 0
        with self._with_lock() as data:
            models = data.get("models") or {}

            if all_:
                # Non-dict per-model values hold no countable cells
                # (junk shapes from a forged / hand-corrupted file);
                # the wipe below removes them regardless.
                deleted = sum(
                    len(by_dc) for by_dc in models.values()
                    if isinstance(by_dc, dict)
                )
                data["models"] = {}
                return deleted

            cutoff_dt: datetime | None = None
            if older_than_days is not None:
                cutoff_dt = datetime.fromtimestamp(
                    time.time() - older_than_days * 86400,
                    tz=timezone.utc,
                )

            if decision_class is not None:
                decision_class = _current_class(decision_class)
            # Walk a snapshot of model keys so deletions during
            # iteration don't trip RuntimeError.
            for m_key in list(models.keys()):
                if model is not None and m_key != model:
                    continue
                by_dc = models[m_key]
                if not isinstance(by_dc, dict):
                    # Junk shape: no cells to walk. Left in place —
                    # reads skip it; ``reset --all`` clears it.
                    continue
                for dc_key in list(by_dc.keys()):
                    if (decision_class is not None
                            and _current_class(dc_key) != decision_class):
                        continue
                    if cutoff_dt is not None:
                        cell = by_dc[dc_key]
                        # A non-dict cell carries no timestamp: like
                        # a timestampless cell below, an age-filtered
                        # reset keeps it (scoped/full resets remove).
                        seen_dt = _parse_seen_ts(
                            cell.get("last_seen_at")
                            if isinstance(cell, dict) else None,
                        )
                        if seen_dt is None:
                            # No parseable timestamp (e.g. adopted
                            # legacy history): age is unknown, so an
                            # age-filtered reset keeps the cell.
                            # Only a scoped or full reset removes
                            # timestampless cells.
                            continue
                        if seen_dt >= cutoff_dt:
                            continue
                    del by_dc[dc_key]
                    deleted += 1
                if not by_dc:
                    del models[m_key]
        return deleted

    def adopt_unverified(self, source: Path | None = None) -> bool:
        """Operator-deliberate re-blessing of an unverified sidecar.

        Reads the raw JSON at *source* — default: the newest
        quarantine file ``<sidecar>.<timestamp>.unverified`` (or the
        legacy untimestamped name) when present, else the sidecar
        itself — and REPLACES the sidecar's content with it, stamped
        with this install's integrity token. This is the sanctioned
        path for keeping genuine pre-MAC calibration history (or a
        hand-restored backup): the operator asserts trust in the
        bytes; the machinery never re-stamps unverified content on
        its own (that would launder a forgery — see the integrity
        module).

        Returns True when content was adopted; False when there was
        nothing to adopt (no source file / empty). Raises
        ``ValueError`` on unparseable JSON or an unusable key (an
        adoption that cannot be stamped would demote again on the
        next read — surface that instead of pretending).
        """
        import json

        if source is None:
            # Newest timestamped quarantine first (epoch-second names
            # sort lexicographically), then the legacy untimestamped
            # name, then the sidecar itself.
            candidates = sorted(
                self.path.parent.glob(self.path.name + ".*.unverified"),
            )
            legacy = self.path.with_suffix(
                self.path.suffix + ".unverified",
            )
            if candidates:
                source = candidates[-1]
            elif legacy.exists():
                source = legacy
            else:
                source = self.path
        source = Path(source)
        try:
            content = source.read_text(encoding="utf-8")
        except FileNotFoundError:
            return False
        if not content.strip():
            return False
        adopted = json.loads(content)
        if not isinstance(adopted, dict):
            msg = (
                f"cannot adopt {source}: expected a JSON object, got "
                f"{type(adopted).__name__}"
            )
            raise ValueError(msg)
        if not integrity.key_usable():
            msg = (
                "cannot adopt: no usable scorecard MAC key on this "
                "install — fix the key file first (see the warning in "
                "the log for the path and remedy)"
            )
            raise ValueError(msg)
        adopted.pop(integrity.TOKEN_KEY, None)
        version = adopted.get("version")
        if version is None:
            _migrate(adopted, 1)
            adopted["version"] = SCHEMA_VERSION
        elif version != SCHEMA_VERSION and not _migrate(adopted, version):
            msg = (
                f"cannot adopt {source}: unknown schema version "
                f"{version!r}"
            )
            raise ValueError(msg)
        # Shape-validate BEFORE stamping. Adoption asserts operator
        # trust in the content, and the read/trust surfaces treat
        # trusted content as well-formed — a junk per-model value or
        # cell adopted here would surface later as read crashes (or
        # crash the auto-GC inside the locked write below). Bad input
        # gets the documented ValueError instead; the sidecar stays
        # untouched and unstamped.
        models = adopted.get("models")
        if models is None:
            models = {}
            adopted["models"] = models
        if not isinstance(models, dict):
            msg = (
                f"cannot adopt {source}: 'models' must be a JSON "
                f"object, got {type(models).__name__}"
            )
            raise ValueError(msg)
        for model_key, by_dc in models.items():
            if not isinstance(by_dc, dict):
                msg = (
                    f"cannot adopt {source}: value for model "
                    f"{model_key!r} must be a JSON object, got "
                    f"{type(by_dc).__name__}"
                )
                raise ValueError(msg)
            for dc_key, cell in by_dc.items():
                if not isinstance(cell, dict):
                    msg = (
                        f"cannot adopt {source}: cell at "
                        f"{model_key!r}/{dc_key!r} must be a JSON "
                        f"object, got {type(cell).__name__}"
                    )
                    raise ValueError(msg)
                # Dict cells missing/mis-shaping ``events`` are
                # hand-edited-history territory, not junk — normalise
                # (idempotent; already-bucketed cells untouched).
                _migrate_events_v1_to_v2(cell)
                # The TOOL_EVIDENCE idempotency seen-set is claim
                # state, not calibration history: membership silently
                # suppresses future truth events, finding_ids are
                # pre-seedable, and no CLI view renders the field —
                # the docstring-recommended inspect-before-adopt
                # cannot surface it. Adoption never re-blesses it
                # into standing suppression authority.
                cell.pop("tool_evidence_finding_ids", None)
        with self._with_lock() as data:
            data.clear()
            data.update(adopted)
            data.setdefault("models", {})
        return True

    # ----- internals -----

    def _read_cell(
        self, data: dict, model: str, decision_class: str,
    ) -> dict | None:
        """Return the raw cell dict if it exists, else None.

        Shape-guarded at every level: a non-dict ``models`` value,
        per-model value, or cell reads as "no cell" (structured
        refusal — the trust query then answers ``LEARNING``) rather
        than raising out of the trust surface. Caller holds the lock.
        """
        models = data.get("models")
        if not isinstance(models, dict):
            return None
        by_dc = models.get(model)
        if not isinstance(by_dc, dict):
            if by_dc is not None:
                _warn_malformed_once(
                    self.path, f"non-dict value for model {model!r}")
            return None
        cell = by_dc.get(decision_class)
        if not isinstance(cell, dict):
            if cell is not None:
                _warn_malformed_once(
                    self.path,
                    f"non-dict cell at {model!r}/{decision_class!r}")
            return None
        return cell

    def _ensure_cell(
        self, data: dict, model: str, decision_class: str,
    ) -> dict:
        """Return the raw cell dict, creating with defaults if
        absent. Caller holds the lock.

        Write-path shape normalisation (mirrors the events handling
        below): a non-dict ``models`` value or per-model value —
        reachable only through a forged or hand-corrupted sidecar —
        is replaced with a fresh dict. A junk shape holds no
        recoverable observations, and the write path's contract is
        to normalise defensively rather than crash the locked write.
        """
        models = data.get("models")
        if not isinstance(models, dict):
            models = {}
            data["models"] = models
        by_dc = models.get(model)
        if not isinstance(by_dc, dict):
            by_dc = {}
            models[model] = by_dc
        cell = by_dc.get(decision_class)
        if not isinstance(cell, dict):
            cell = None
        if cell is None:
            now = _now_iso()
            cell = {
                "first_seen_at": now,
                "last_seen_at": now,
                "model_version": "",
                "policy_override": "auto",
                "events": _empty_events(),
                "disagreement_samples": [],
                "repos": {},
                "calls": 0,
                "cost_usd": 0.0,
                "tokens": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "latency_ms_sum": 0,
                "latency_ms_max": 0,
            }
            by_dc[decision_class] = cell
        else:
            # Defensive: a hand-edited or older-version cell may be
            # missing newer keys. Fill them in so downstream reads
            # don't have to defend.
            cell.setdefault("first_seen_at", _now_iso())
            cell.setdefault("model_version", "")
            cell.setdefault("policy_override", "auto")
            cell.setdefault("disagreement_samples", [])
            cell.setdefault("repos", {})
            cell.setdefault("calls", 0)
            cell.setdefault("cost_usd", 0.0)
            cell.setdefault("tokens", 0)
            cell.setdefault("input_tokens", 0)
            cell.setdefault("output_tokens", 0)
            cell.setdefault("latency_ms_sum", 0)
            cell.setdefault("latency_ms_max", 0)
            cell.setdefault("events", {})
            _migrate_events_v1_to_v2(cell)  # idempotent: convert any flat entries
            for et in ALL_EVENT_TYPES:
                cell["events"].setdefault(et, {})  # all types present, empty bucketed
        return cell

    def _cell_to_stats(
        self, model: str, decision_class: str, cell: dict,
        *, freshness_half_life_days: float | None = None,
        trusted: bool = True,
    ) -> DecisionClassStats:
        events = {}
        for et in ALL_EVENT_TYPES:
            buckets = _cell_event_buckets(cell, et)
            if freshness_half_life_days:
                wc, wi = weighted_counts(
                    buckets, freshness_half_life_days,
                    datetime.now(timezone.utc))
            else:
                wc, wi = flatten_counts(buckets)
            # ``flatten_counts`` returns floats (buckets are integer
            # today; the deferred Phase 4's posterior-weighted updates
            # will make them fractional, and this read path is already
            # float-ready). The DecisionClassStats CLI surface stays
            # int-typed for clean display — round here. Wilson UB
            # math is invariant under this rounding for cells with
            # ``total >= 10`` (where the gate fires); pre-gate
            # ``learning`` cells are unaffected by ±0.5 fractional
            # rounding in the counts.
            c, i = round(wc), round(wi)
            events[et] = _EventCounts(correct=c, incorrect=i)
        # Shape-guarded like the events walk: a junk samples value
        # reads as "no samples" rather than iterating a string.
        raw_samples = cell.get("disagreement_samples")
        samples = list(raw_samples) if isinstance(raw_samples, list) else []
        return DecisionClassStats(
            decision_class=decision_class,
            model=model,
            first_seen_at=cell.get("first_seen_at", ""),
            last_seen_at=cell.get("last_seen_at", ""),
            model_version=cell.get("model_version", ""),
            policy_override=cell.get("policy_override", "auto"),
            events=events,
            disagreement_samples=samples,
            calls=_safe_int(cell.get("calls"), 0),
            cost_usd=_safe_float(cell.get("cost_usd"), 0.0),
            tokens=_safe_int(cell.get("tokens"), 0),
            input_tokens=_safe_int(cell.get("input_tokens"), 0),
            output_tokens=_safe_int(cell.get("output_tokens"), 0),
            latency_ms_sum=_safe_int(cell.get("latency_ms_sum"), 0),
            latency_ms_max=_safe_int(cell.get("latency_ms_max"), 0),
            trusted=trusted,
        )

    # ----- locked read-modify-write helper -----

    class _LockCtx:
        """Locked read-modify-write context. Yields the in-memory
        ``data`` dict. On exit (no exception), persists the dict
        back to disk via ``core.json.save_json`` (atomic rename).

        ``flock`` is taken on a sibling ``.lock`` file rather than
        on the data file itself. The data file is rewritten via
        atomic rename (tempfile then ``os.replace``), which would
        change its inode mid-flock — so a flock on the data file
        wouldn't actually serialise across the rename boundary.
        The ``.lock`` file is never renamed; flock on its inode is
        stable across the lifetime of the scorecard.
        """
        def __init__(self, scorecard: ModelScorecard, *, write: bool) -> None:
            self.scorecard = scorecard
            self.write = write
            self.lock_fh = None
            self.data: dict = {"version": SCHEMA_VERSION, "models": {}}
            # (st_dev, st_ino, st_mtime_ns) of the data file as read
            # by THIS context (None = absent). Writes replace the file
            # by atomic rename, so any concurrent write changes the
            # identity — compared again at write-back to detect a
            # racing unserialised update (see __exit__).
            self.read_generation: tuple[int, int, int] | None = None
            # The file is signed, but no key is there to check it.
            self.unchecked = False
            self.signed = False  # The file is signed and was checked.

        @staticmethod
        def _file_generation(path: Path) -> tuple[int, int, int] | None:
            """Identity of the CURRENT data file, or None when absent.
            mtime_ns rides along as belt-and-braces against inode
            recycling by the tempfile+rename dance."""
            try:
                st = os.stat(path)
            except OSError:
                return None
            return (st.st_dev, st.st_ino, st.st_mtime_ns)

        def __enter__(self) -> dict:
            path = self.scorecard.path
            path.parent.mkdir(parents=True, exist_ok=True)
            # Lock file is a stable-inode sibling. ``a+`` create-if-
            # absent semantics, then we never write to it — flock
            # is a kernel-level construct that doesn't need file
            # contents.
            lock_path = path.with_suffix(path.suffix + ".lock")
            self.lock_fh = open(lock_path, "a+", encoding="utf-8")  # type: ignore[assignment]
            try:
                return self._enter_under_lock(path, lock_path)
            except BaseException:
                lock_fh, self.lock_fh = self.lock_fh, None
                if lock_fh is not None:
                    try:
                        lock_fh.close()
                    except BaseException:
                        pass  # Preserve the failed entry's primary error.
                raise

        _ACQUIRE_DEADLINE_S = 60.0
        _ACQUIRE_POLL_S = 0.1

        def _acquire_bounded(self, mode: int, lock_path) -> None:
            """LOCK_NB first, then poll until the deadline.

            Raises OSError for non-contention errors (NFS refusal)
            so the caller degrades to lock-free on those. On deadline
            expiry, proceeds without the lock.
            """
            import errno as _errno

            contention = (_errno.EACCES, _errno.EAGAIN, _errno.EWOULDBLOCK)
            fd = self.lock_fh.fileno()  # type: ignore[attr-defined]
            try:
                fcntl.flock(fd, mode | fcntl.LOCK_NB)
                return
            except OSError as exc:
                if exc.errno not in contention:
                    raise
            logger.warning(
                "scorecard lock %s: held by another process; "
                "waiting up to %.0fs",
                lock_path, self._ACQUIRE_DEADLINE_S,
            )
            deadline = time.monotonic() + self._ACQUIRE_DEADLINE_S
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    logger.warning(
                        "scorecard lock %s: still held after %.0fs "
                        "— proceeding WITHOUT lock; concurrent "
                        "updates may race",
                        lock_path, self._ACQUIRE_DEADLINE_S,
                    )
                    return
                time.sleep(min(self._ACQUIRE_POLL_S, remaining))
                try:
                    fcntl.flock(fd, mode | fcntl.LOCK_NB)
                    return
                except OSError as exc:
                    if exc.errno not in contention:
                        raise

        def _enter_under_lock(self, path, lock_path):
            mode = fcntl.LOCK_EX if self.write else fcntl.LOCK_SH
            try:
                self._acquire_bounded(mode, lock_path)
            except OSError as e:
                if str(lock_path) not in _flock_warned_paths:
                    _flock_warned_paths.add(str(lock_path))
                    logger.warning(
                        "scorecard: flock not available on %s — concurrent updates may race (error: %s)", lock_path, e
                    )
                else:
                    logger.debug(
                        "scorecard: flock not available on %s: %s",
                        lock_path, e,
                    )
            # Read the data file under lock. May not exist on cold
            # start; treat as empty. Doesn't matter that this is a
            # different fd from the lock — the lock guarantees we
            # have exclusive access to the rename-replace dance.
            content = ""
            try:
                with preserving_stream_error(open(path, encoding="utf-8")) as data_fh:
                    # fstat the fd we actually read (not a second
                    # stat-by-path): a concurrent rename between read
                    # and stat would otherwise snapshot the WRONG
                    # generation and mask the clobber at write-back.
                    st = os.fstat(data_fh.fileno())
                    self.read_generation = (
                        st.st_dev, st.st_ino, st.st_mtime_ns,
                    )
                    content = data_fh.read()
            except FileNotFoundError:
                pass
            if content.strip():
                try:
                    import json
                    self.data = json.loads(content)
                    if not isinstance(self.data, dict):
                        msg = f"expected dict, got {type(self.data).__name__}"
                        raise TypeError(msg)
                except (ValueError, TypeError) as e:
                    # Quarantine the corrupt bytes BEFORE starting
                    # fresh: a write ctx persists the empty
                    # replacement dict on exit, which previously
                    # overwrote the accumulated reliability history
                    # with nothing left to inspect or recover.
                    # Timestamped ``.corrupt`` sibling (mirrors the
                    # ``.unverified`` quarantine below) so repeated
                    # corruption events don't clobber each other's
                    # evidence.
                    quarantine = path.with_suffix(
                        path.suffix + f".{int(time.time())}.corrupt",
                    )
                    if self.write:
                        try:
                            import os as _os
                            _os.replace(path, quarantine)
                            # The data path is now absent — the
                            # write-back generation check expects it
                            # so (only a racing writer re-creates it).
                            self.read_generation = None
                            logger.warning(
                                "scorecard: corrupt JSON at %s — "
                                "starting fresh; corrupt file preserved "
                                "at %s (error: %s)", path, quarantine, e,
                            )
                        except OSError as qe:
                            logger.warning(
                                "scorecard: corrupt JSON at %s — "
                                "starting fresh; quarantine to %s "
                                "FAILED (%s); parse error: %s",
                                path, quarantine, qe, e,
                            )
                    else:
                        logger.warning(
                            "scorecard: corrupt JSON at %s — reading "
                            "as empty; file left in place (read-only "
                            "context; error: %s)", path, e,
                        )
                    self.data = {"version": SCHEMA_VERSION, "models": {}}
                else:
                    # Integrity gate: the sidecar steers
                    # model routing, so forged content must never be
                    # acted on OR laundered by a re-stamping write.
                    # Verified against the raw parsed document,
                    # BEFORE any migration mutates it.
                    self._check_integrity(path)
            # Schema version guard. Refuse to write back data we
            # don't recognise — better to surface a hard error than
            # silently downgrade.
            existing_version = self.data.get("version")
            if existing_version is None:
                # Cold-start / hand-edited / aborted-prior-migration file — a
                # missing version key may hide either v1 (flat events) or v2
                # (bucketed) contents. Defensively run the v1→v2 migration
                # before stamping: it's idempotent (already-bucketed cells are
                # skipped per `is_bucketed`), so it's a no-op when the file is
                # genuinely v2-shaped. Without this, a v1-shaped file would
                # get the v2 banner with its cells still flat and only
                # self-heal lazily as `_ensure_cell` touched each cell.
                _migrate(self.data, 1)
                self.data["version"] = SCHEMA_VERSION
            elif existing_version != SCHEMA_VERSION:
                # Forward-migrate known older versions in memory; the migrated
                # data is persisted on the next write under the lock we hold.
                if not _migrate(self.data, existing_version):
                    msg = (
                        f"scorecard: schema version mismatch at {path}: "
                        f"file has version={existing_version}, code "
                        f"expects {SCHEMA_VERSION} and has no migration "
                        f"path. Migrate or delete the sidecar to continue."
                    )
                    raise RuntimeError(msg)
            self.data.setdefault("models", {})
            _use_current_rule_names(self.data["models"])
            return self.data

        def _check_integrity(self, path: Path) -> None:
            """Verify the parsed sidecar's HMAC token; demote on
            failure. Caller holds the lock; ``self.data`` is the raw
            parsed document.

            Three outcomes (rationale in
            :mod:`core.llm.scorecard.integrity`):

            * verifies — trusted; token stripped (a fresh one is
              minted on the next write).
            * fails under a USABLE key — tampered-or-legacy; the
              content is discarded in memory (merging or re-stamping
              it would launder a forgery on the first honest write)
              and, when we hold the write lock, the file is
              quarantined to ``<sidecar>.<timestamp>.unverified`` so the
              operator can inspect and deliberately re-adopt genuine
              pre-MAC history via ``scorecard adopt``.
            * fails under an UNUSABLE key — operator-side condition;
              content stays readable but ``_last_read_trusted``
              clamps the trust surface.
            """
            # Load the key first. ``verify`` reports a refused key as a bad
            # token, and a refusal can end with another thread's launch, so
            # honest history would be quarantined below. A refusal here
            # propagates; once loaded, the key stays usable beside launches.
            integrity.key_usable()
            token = integrity.extract_token(self.data)
            if integrity.verify(self.data, token):
                self.data.pop(integrity.TOKEN_KEY, None)
                self.signed = True
                self.scorecard._last_read_trusted = True
                return
            if not integrity.key_usable():
                # Can't verify anything on this install — keep the
                # data for introspection, clamp the trust surface.
                self.unchecked = token is not None
                self.data.pop(integrity.TOKEN_KEY, None)
                self.scorecard._last_read_trusted = False
                return
            # Usable key, unverified content: quarantine. Timestamped
            # like the ``.corrupt`` sibling above — repeated
            # tamper-then-rewrite cycles must not clobber earlier
            # quarantines, which are exactly the evidence a
            # post-incident investigation wants (second-granularity:
            # same trade-off as the corrupt path).
            quarantine = path.with_suffix(
                path.suffix + f".{int(time.time())}.unverified",
            )
            if str(path) not in _unverified_warned_paths:
                _unverified_warned_paths.add(str(path))
                logger.warning(
                    "scorecard: %s failed integrity verification (missing or invalid provenance token) — its content will NOT steer model routing. Discarding in memory; the file moves to %s on the next write. If this is genuine pre-MAC history, re-bless it with: raptor-llm-scorecard adopt", path, quarantine
                )
            if self.write:
                try:
                    import os as _os
                    _os.replace(path, quarantine)
                except OSError as e:
                    logger.warning(
                        "scorecard: could not quarantine unverified sidecar %s: %s", path, e
                    )
                else:
                    # Data path now absent; the write-back generation
                    # check expects it so (see __exit__).
                    self.read_generation = None
            self.data = {"version": SCHEMA_VERSION, "models": {}}
            self.scorecard._last_read_trusted = True

        def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> Literal[False]:
            try:
                stamped = None
                if exc_type is None and self.write and not self.unchecked:
                    # Run auto-GC inside the write lock so concurrent
                    # processes serialise and at most one walks per
                    # configured interval. See
                    # ``ModelScorecard._maybe_auto_gc``.
                    self.scorecard._maybe_auto_gc(self.data)
                    stamped = integrity.stamp(self.data)
                    # The key can be lost between the check and here.
                    self.unchecked = self.signed and integrity.TOKEN_KEY not in stamped
                if exc_type is None and self.write and self.unchecked:
                    # An unsigned copy would replace genuine history, and the
                    # next run with the key would set it aside as tampered.
                    if str(self.scorecard.path) not in _unchecked_warned_paths:
                        _unchecked_warned_paths.add(str(self.scorecard.path))
                        logger.warning(
                            "scorecard: %s could not be checked or signed, because its signing key cannot be "
                            "used in this run — it is left unchanged and updates are not saved",
                            self.scorecard.path)
                elif stamped is not None:
                    # Atomic write via save_json (tempfile + rename).
                    # We're under flock on the sibling ``.lock``
                    # file, which stays stable across this rename;
                    # other processes block on the same .lock until
                    # we exit and release.
                    # mode=0o600 — scorecard captures model-routing info,
                    # finding IDs, decision classes, and reasoning samples
                    # that may incidentally include sensitive snippets.
                    # Stamped with the integrity token so the next read
                    # can verify provenance; with no usable
                    # key the file persists unstamped and every read
                    # clamps the trust surface instead.
                    #
                    # Last-writer-wins detection: with the flock held,
                    # nobody who respects the lock can have replaced
                    # the file since our read — but the bounded
                    # acquire deliberately degrades to lock-free after
                    # its deadline rather than wedge a finaliser, and
                    # a degraded peer's write lands between our read
                    # and this write-back. The rename-replace dance
                    # changes the file's identity, so a generation
                    # mismatch here means our save is about to clobber
                    # a concurrent update. Detection only (loud), by
                    # design: the never-wedge contract keeps the write
                    # going either way.
                    current = self._file_generation(self.scorecard.path)
                    if current != self.read_generation:
                        logger.warning(
                            "scorecard %s: data file changed on disk "
                            "between this update's read and its "
                            "write-back (a concurrent unserialised "
                            "update, e.g. after a lock-acquire "
                            "degrade) — proceeding last-writer-wins; "
                            "the concurrent update is overwritten",
                            self.scorecard.path,
                        )
                    save_json(
                        self.scorecard.path,
                        stamped,
                        mode=0o600,
                    )
            finally:
                if self.lock_fh is not None:
                    try:
                        fcntl.flock(self.lock_fh.fileno(), fcntl.LOCK_UN)
                    except OSError as e:
                        # Unlock failures are non-fatal — the fd close
                        # below releases any kernel-held advisory lock
                        # via close-on-fd-release semantics. Pre-fix
                        # the bare swallow hid genuinely interesting
                        # cases (filesystem revoked the lock,
                        # underlying device disappeared) — log at
                        # DEBUG so they surface under ``--verbose``
                        # without flooding normal runs.
                        logger.debug(
                            "scorecard: flock unlock failed on %s: %s",
                            self.scorecard.path, e,
                        )
                    self.lock_fh.close()
            return False

    def _with_lock(self, *, write: bool = True) -> _LockCtx:
        return ModelScorecard._LockCtx(self, write=write)

    # ----- auto-GC -----

    def _maybe_auto_gc(self, data: dict) -> None:
        """Drop stale cells if retention has elapsed since the last
        sweep. Caller MUST hold the write lock.

        Behaviour:

        * No-op when ``self.auto_gc_after_days`` is ``None`` or
          ``<= 0`` (operator opted out).
        * Reads ``data["last_gc_at"]`` to gate the cell-walk on the
          configured interval — at most one process per interval
          actually walks. Concurrent processes serialise on the
          flock and see the updated ``last_gc_at`` on their next
          turn, so they no-op.
        * Cell-walk drops every ``(model, decision_class)`` cell
          whose ``last_seen_at`` predates the retention cutoff,
          UNLESS its ``model`` is in :attr:`keep_models` — those
          are operator-active models we don't want to silently
          purge while the operator is on holiday.
        * Logs a summary line at INFO when any cells were dropped:
          per-model count + total events purged. Operators wanting
          historical data pipe logs (the JSON intentionally keeps
          no archive — see ``project_semantic_entropy`` memory).
        """
        days = self.auto_gc_after_days
        if days is None or days <= 0:
            return

        now = time.time()
        last_gc_iso = data.get("last_gc_at") or ""
        if last_gc_iso:
            try:
                last_gc_ts = datetime.fromisoformat(
                    last_gc_iso,
                ).timestamp()
            except ValueError:
                # Hand-edited / corrupt — treat as never-run.
                last_gc_ts = 0.0
        else:
            last_gc_ts = 0.0
        if now - last_gc_ts < self.auto_gc_interval_seconds:
            return

        cutoff_dt = datetime.fromtimestamp(
            now - days * 86400, tz=timezone.utc,
        )

        # Per-model summary for the log line. Only models whose cells
        # actually got dropped end up in the dict — protected models
        # never appear here even if they would otherwise have been
        # GC candidates.
        per_model_counts: dict[str, int] = {}
        events_correct = 0
        events_incorrect = 0
        models = data.get("models") or {}
        for m_key in list(models.keys()):
            if m_key in self.keep_models:
                # Operator-active model — preserve all its cells.
                continue
            by_dc = models[m_key]
            if not isinstance(by_dc, dict):
                # Junk shape (forged / hand-corrupted): carries no
                # last_seen_at, so like a timestampless cell it is
                # never age-GC'd. Reads skip it; the GC walk — which
                # runs inside ``_LockCtx.__exit__`` — must not crash
                # over it either.
                continue
            for dc_key in list(by_dc.keys()):
                cell = by_dc[dc_key]
                if not isinstance(cell, dict):
                    # Same rule as a junk by_dc above.
                    continue
                seen_dt = _parse_seen_ts(cell.get("last_seen_at"))
                if seen_dt is not None and seen_dt < cutoff_dt:
                    # Tally before deletion so the log line is
                    # informative without a separate scan. Counts are
                    # age-bucketed (v2) — flatten across buckets.
                    events = cell.get("events")
                    if isinstance(events, dict):
                        for et_counts in events.values():
                            if not isinstance(et_counts, dict):
                                continue
                            c, i = flatten_counts(et_counts)
                            events_correct += c  # type: ignore[assignment]
                            events_incorrect += i  # type: ignore[assignment]
                    del by_dc[dc_key]
                    per_model_counts[m_key] = (
                        per_model_counts.get(m_key, 0) + 1)
            if not by_dc:
                del models[m_key]

        data["last_gc_at"] = datetime.fromtimestamp(
            now, tz=timezone.utc,
        ).replace(microsecond=0).isoformat()

        total_dropped = sum(per_model_counts.values())
        if total_dropped:
            per_model_str = ", ".join(
                f"{m}: {n}" for m, n in sorted(per_model_counts.items())
            )
            # RaptorLogger takes a single pre-formatted message string,
            # not %-style positional args. Build the message here so
            # the log line stays one greppable line.
            # Round the events totals for display — flatten_counts
            # returns floats (the deferred Phase 4's calibrated buckets
            # would contribute fractional values); the log line is purely
            # informational and integers read more cleanly here. The
            # underlying cells / on-disk JSON retain their actual fractional
            # values.
            ec_display = round(events_correct)
            ei_display = round(events_incorrect)
            logger.info(
                "scorecard auto-GC: dropped %s cells across %s deprecated model(s) (%s); totals: %s events purged (%s correct, %s incorrect)", total_dropped, len(per_model_counts), per_model_str, ec_display + ei_display, ec_display, ei_display
            )


__all__ = [
    "ALL_EVENT_TYPES",
    "DEFAULT_MISS_RATE_CEILING",
    "DEFAULT_SAMPLE_SIZE_FLOOR",
    "MAX_DISAGREEMENT_SAMPLES",
    "SCHEMA_VERSION",
    "DecisionClassStats",
    "EventType",
    "ModelScorecard",
    "Outcome",
    "Policy",
    "PolicyOverride",
]
