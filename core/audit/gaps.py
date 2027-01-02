"""Gap computation from inventory + coverage records.

A function is a *gap* when it has no entry in any coverage record,
no finding, and no ``checked_by`` label. Stale functions (source hash
mismatch since last annotation) are treated as gaps that carry their
old annotation as context for re-review.

Gaps are sorted by priority:
  1. Functions in files with NO tool coverage (highest)
  2. Functions in files with partial tool coverage
  3. Stale annotations (source changed since review)
  4. Functions in fully-covered files (lowest)
"""

from __future__ import annotations

import logging
from pathlib import Path

from core.source import open_regular
from core.source.streams import preserving_stream_error
from collections.abc import Callable, Iterable, Mapping
from types import MappingProxyType
from typing import Any

from core.artifacts.context_map_budget import CONTEXT_MAP_CONSUMER_MAX_BYTES
from core.coverage.journal import left_out_reason, make_function_key
from core.inventory.languages import SCRIPT_PER_FILE_LANGUAGES
from core.inventory.review_policy import (
    FUNCTION_KINDS as _REVIEWABLE_KINDS,
    item_is_reviewable, reviewable_kinds,
)
from core.inventory.script_handler import (
    _interstitial_is_handler,
    script_handler_stamp,
)
from core.json import load_json, save_json

from ._util import _extract_context_map_set, _safe_join
from core.inventory.perlasm import is_generated
from .refutation_source import source_place
from .strategy import strategies_from_item

logger = logging.getLogger(__name__)

PRIORITY_ENTRY_POINT = -1
PRIORITY_NO_TOOL_COVERAGE = 0
PRIORITY_PARTIAL_TOOL_COVERAGE = 1
PRIORITY_STALE = 2
PRIORITY_FULLY_COVERED = 3
PRIORITY_DEAD_CODE = 4

_TRIVIAL_SLOC = 5
_SMALL_ENTRY_SLOC = 20
_LARGE_SLOC = 200

# Sentinel for a checklist site whose raw line_end is unknown or not
# comparable (site absent from the current checklist, or a
# non-int/non-None value). Never equal to any recorded raw line_end,
# so the recorded-site slice short-circuit stays off for it.
_RAW_END_UNKNOWN: Any = object()
# Included by DEFAULT: import-time module code (module-level yaml.load,
# eval on env, subprocess at import), C/C++ macros (an unsafe macro
# replicates its bug at every expansion site), globals, and named types.
# Rust layouts/aliases can encode security invariants without executable bodies.
# Other languages retain explicit class opt-in. The
# extractor builds these as reviewable units; dropping them silently
# was a pure recall hole. Opt out via --include-kinds exclusion syntax
# ("-macro"), or override the extras entirely with a positive list.
#
# Deliberately in NEITHER set: "declaration" (file-scope pure/extern
# declarations — no code runs) and "constant_macro" (object-like
# macros whose body is a single literal/identifier). The extractor
# keeps them in the checklist for coverage bookkeeping, but reviewing
# them burned full LLM review + tool sweeps on items with nothing to
# review. Operators can opt in via a positive --include-kinds list.


def _script_interstitials_enabled(include_kinds: set | None) -> bool:
    """Whether script-per-file HANDLER interstitials are gap-eligible
    (the per-item language + content gate in ``compute_gaps``).

    Mirrors ``_resolve_reviewable_kinds``' override semantics: the
    default is ON; ``{"none"}`` and any positive kind list turn it
    off (the operator chose the exact extra kinds — naming
    ``interstitial`` positively admits the whole kind, ungated, via
    the reviewable set instead); a ``-interstitial`` entry opts out
    explicitly.
    """
    if not include_kinds:
        return True
    if include_kinds == {"none"} or "-interstitial" in include_kinds:
        return False
    positive = {k for k in include_kinds
                if k and not k.startswith("-") and k != "none"}
    return not positive


# The script-handler content classifier lives in
# ``core.inventory.script_handler`` (the one shared home): the
# inventory builder stamps the verdict on checklist items at build
# time, and every consumer — including this module — reads that stamp.
# ``_interstitial_is_handler`` is imported above only for the
# stamp-absent recompute fallbacks (``compute_gaps`` and
# ``_site_script_handler``).


def _resolve_reviewable_kinds(
    include_kinds: set | None, *, language: str = "", file_path: str = "",
) -> frozenset:
    """Resolve the reviewable-kind set from the operator's
    ``--include-kinds`` value.

    * ``None`` / empty → functions/methods plus the default extras
      (``top_level``, ``macro``, ``global``; named type roles are item-specific).
    * Positive entries (``{"top_level"}``) OVERRIDE the default
      extras — only the named kinds are added.
    * ``-kind`` entries opt out of a default extra
      (``{"-macro"}`` → defaults minus macros).
    * ``{"none"}`` → functions/methods only (pre-flip behaviour).

    The extraction-artifact kinds ``declaration`` and
    ``constant_macro`` are excluded by default (in neither base set);
    a positive ``--include-kinds`` entry naming them opts back in.
    """
    return reviewable_kinds(include_kinds, language=language, file_path=file_path)

# Bounds for detector source hydration. These exist so a large or
# hostile tree degrades by hydrating fewer functions rather than by
# exhausting memory.
_MAX_HYDRATED_SLOC = 2000            # per function, lines
_MAX_HYDRATED_FUNCTION_BYTES = 256 * 1024
_MAX_HYDRATED_FILE_BYTES = 8 * 1024 * 1024
# Total-bytes ceiling, both directions: RAISING it lets the mechanical
# detectors see more of a big tree but holds every hydrated body
# resident at once for the duration of the detector passes — 64 MiB is
# already whole-tree for most targets and a deliberate memory bound on
# kernel-scale ones (file contents are target-derived; a hostile tree
# must not buy unbounded residency). LOWERING it starves negative-space
# and sibling-asymmetry of baselines on ordinary targets. When the
# ceiling binds, hydrate_live_gaps_for_detectors discloses the
# selection ratio with a warning — the cap may bind, but never
# silently.
_MAX_HYDRATED_TOTAL_BYTES = 64 * 1024 * 1024

# context-map.json is RAPTOR-written run output (measured multi-MiB
# on big targets). Read cap shared with the producer-side budget —
# writers degrade to CONTEXT_MAP_PRODUCER_BUDGET_BYTES, below this.
_MAX_CONTEXT_MAP_BYTES = CONTEXT_MAP_CONSUMER_MAX_BYTES


def _binary_absent_suppression_grade(bo: Any) -> bool:
    """Suppression-grade ``absent`` verdict for the gap-priority read.

    Replicates the soundness gate of
    ``core.analysis.reachability.binary_oracle_absent`` (that function
    is the authority for the discipline; not imported here — the gap
    fold reads the item's metadata directly and must not pull the
    core/analysis reachability layer into checklist folding). The
    corpus-earned suppression property is conditional on full-DWARF
    evidence from binaries whose configuration the operator chose:

    * no per-binary records (legacy inventory / writer bug) → no trust;
    * ANY contributing binary at a non-``full`` tier (symbol-only /
      stripped) → could be inlined, not absent — refuse;
    * ANY contributing binary with ``suppression_grade: false`` (an
      env-built binary whose build command was GUESSED) → its absence
      says nothing suppression-grade about the operator's tree.

    A bare ``classification == "absent"`` read here deprioritised live
    functions on evidence the chokepoint itself refuses to act on.
    """
    if not isinstance(bo, dict) or bo.get("classification") != "absent":
        return False
    per_binary = bo.get("binaries") or []
    if not per_binary:
        return False
    if any(
        isinstance(b, dict) and b.get("tier") != "full"
        for b in per_binary
    ):
        return False
    return not any(
        isinstance(b, dict) and b.get("suppression_grade") is False
        for b in per_binary
    )


def _proven_root_alias(root: Path, base: str) -> bool:
    """True only when the tree PROVES a root-basename scope entry
    cannot name a real child of the target root.

    Unverifiable (missing root, stat errors) counts as not proven:
    dropping a scope entry that actually names a real subdirectory
    excludes that subdirectory's gaps whenever other entries remain,
    so ambiguity fails toward keeping the entry (toward reporting).
    """
    try:
        if not root.is_dir():
            return False
        (root / base).lstat()
    except FileNotFoundError:
        return True  # root exists, no such child — proven alias
    except OSError:
        return False
    return False  # a real child spells the same name — keep the entry


def compute_gaps(
    checklist: dict[str, Any],
    coverage_records: list[dict[str, Any]],
    *,
    annotations_dir: Path | None = None,
    context_map: dict[str, Any] | None = None,
    strategy_filter: str | None = None,
    budget: int | None = None,
    scope: str | list[str] | None = None,
    fuzz_coverage: dict[str, Any] | None = None,
    out_dir: Path | None = None,
    project_dir: Path | None = None,
    include_kinds: set | None = None,
    reuse_sink: dict | None = None,
    current_model: str | None = None,
    scope_floor: bool = True,
    own_run_reuse: bool = False,
    reuse_stats: dict | None = None,
    seed_rereview_keys: set | None = None,
    reopen_units: set[tuple[str, str, int]] | None = None,
    pins: list[str] | None = None,
    current_tools: frozenset[str] | None = None,
    source_roots: dict[str, Path] | None = None,
    require_c_foundation: bool = True,
    binary_view_snapshot: Any = None,
    _journal_dirs: list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Compute the list of unreviewed functions.

    Args:
        checklist: Parsed checklist.json.
        coverage_records: All coverage records from the run/project dir.
        annotations_dir: If provided, annotations whose source
            changed since they were written (hash mismatch) are
            merged in as re-review gaps at ``PRIORITY_STALE``,
            scope-filtered like everything else.
        context_map: If provided, used for sink-reachability-based
            priority boosting and strategy selection.
        strategy_filter: If set, only include functions whose inferred
            strategies include this strategy name.
        budget: Maximum number of gaps to return.
        scope: If set, only include functions whose file path starts
            with this prefix (e.g. "ipc/" to audit only the ipc
            subsystem). Annotations and coverage still write to the
            project-level output dir.
        fuzz_coverage: If provided, functions with substantial fuzz
            coverage (many iterations, zero crashes) are deprioritized
            but NOT skipped.
        out_dir: This run's output directory. When present, the
            per-run review journal is folded into ``covered_functions``
            so mid-run resume works — coverage records only get the
            journal marks at run completion, so relying solely on
            them would re-review this run's own entries.
        project_dir: Project-level directory (parent of ``out_dir``
            for project runs). When present, the review-journal
            index is folded into ``covered_functions`` so prior
            runs' reviews suppress this run's gaps — the coverage
            store's ``import_journal`` at run-completion is the
            durable path but only fires at END, not at gap-
            computation time.
        include_kinds: Operator ``--include-kinds`` value selecting
            which extra checklist kinds (beyond functions/methods) are
            gap-eligible — see ``_resolve_reviewable_kinds`` for the
            override / ``-kind`` opt-out / ``{"none"}`` semantics.
        reuse_sink: When a dict is passed, cross-run verdict reuse is
            enabled: hash-verified, reuse-eligible project-index
            entries are placed into it (``file:function`` → entry)
            in addition to being folded into coverage, so the caller
            can import the prior verdicts as $0 outcomes. See
            ``_fold_project_index``.
        current_model: Explicit model name for this run (None when
            running on the default/session model). Used by the reuse
            eligibility screen — a verdict recorded under a
            different model is re-reviewed, not imported.
        scope_floor: Forwarded to ``truncate_gaps_to_budget`` when both
            ``scope`` and ``budget`` are set: True (default) keeps each
            in-scope file's best-scored gap before the remaining budget
            fills in score order (skipped when files outnumber budget).
        own_run_reuse: Same-run resume mode (``raptor-audit resume``).
            The run's OWN journal is folded hash-aware through the
            same verification + eligibility screen as the project
            index — verified entries land in ``reuse_sink`` for a $0
            re-import, drifted/ineligible entries resurface as gaps —
            instead of the default blanket suppression (which assumes
            source stability within one process lifetime, an
            assumption a resumed run cannot make).
        reuse_stats: When a dict is passed, entries the reuse
            eligibility screens refused are accumulated into it
            as ``function key → reason class`` (``provisional`` is
            screened before hashing; ``context_reduced`` /
            ``model_changed`` / ``strategy_changed`` /
            ``domain_model_context`` refuse hash-verified entries) —
            unique per function — for the run summary's per-reason
            split.
        seed_rereview_keys: ``--seed-rereview`` resolution set
            (``make_function_key`` keys from ``core.audit.
            hypothesis_intake.rereview_candidate_keys``). A key the
            coverage/journal folds would have suppressed is
            UN-suppressed — its coverage credit and any pending
            verdict-reuse import are dropped for this computation
            (the journal history is untouched; the fresh verdict
            appends) and the re-emitted gap carries
            ``seed_rereview: True`` so the orchestrator can hoist it
            and the journal row can record the seed-forced
            provenance. Keys that were never covered pass through
            unchanged (they are ordinary gaps); ``None``/empty is
            byte-identical to today's behaviour.
        reopen_units: ``(file, function, line_start)`` of functions whose
            follow-up review an earlier stop interrupted. Each is due again
            although it has a verdict; same-named siblings are not.
        pins: Functions that the user named. One that an earlier
            audit left out without asking a model is a gap again.

        require_c_foundation: Require current delivered C foundation entries
            for model-review retirement. Human/operator review authority and
            scanner/runtime observations keep their existing trust rules.
            False explicitly selects the legacy review policy.

    Returns:
        List of gap dicts sorted by priority, each containing:
        - file, name, line_start, line_end, priority, strategies,
          is_stale, old_annotation (if stale)
    """
    binary_hashes = _current_binary_hashes(checklist, checklist.get("target_path", "") or "")
    if binary_view_snapshot is None and binary_hashes and out_dir is not None:
        binary_view_snapshot = _load_current_binary_views(out_dir, checklist.get("target_path", ""))
    binary_view_hashes = _binary_view_hashes(binary_view_snapshot, checklist)
    manual_binary_covered: set[str] = set()
    manual_binary_credits: dict[str, list[int]] = {}
    covered_functions = _build_covered_set(
        coverage_records,
        target_path=checklist.get("target_path", "") or "",
        checklist=checklist,
        require_c_foundation=require_c_foundation,
        _binary_hashes=binary_hashes,
        _binary_view_hashes=binary_view_hashes,
        manual_binary_covered=manual_binary_covered,
    )
    # Span-bound credits from the hash-verified journal fold: each
    # verified per-site entry credits ITS OWN line_start under the
    # file:function key, so suppression lands on the reviewed site
    # and never on an unreviewed same-named sibling (see
    # _consume_covered_key). Coverage records stay at the historical
    # one-per-key floor.
    covered_credits: dict[str, list[int]] = {}
    # Fold LLM review journal into covered_functions. See amendment
    # §7: the coverage store's journal import only fires at run
    # completion, so within a single run compute_gaps has no visibility
    # into either this run's per-turn journal writes OR prior runs'
    # persistent state. Read both sources directly here.
    #
    # Cross-run folding is hash-aware: the checklist's CURRENT spans
    # and the target path let the fold re-hash each journaled function
    # and drop prior-run coverage whose source has since changed.
    target_path_str = checklist.get("target_path", "")
    # Study-learned vocabulary (cached per run) routes functions whose
    # source calls learned project verbs to the right strategy.
    from .strategy import learned_vocab
    gap_vocab = learned_vocab(out_dir, target_path_str or None)
    entry_point_sinks = _build_sink_reachability(context_map)
    # Per-function crypto_inventory index (map-enriched or audit-prep
    # pack bootstrap) so strategy routing sees crypto call sites — the
    # path-derived "crypto" keyword tag alone missed files whose names
    # carry no crypto vocabulary.
    crypto_by_key: dict[str, list] = {}
    for _site in (context_map or {}).get("crypto_inventory", []) or []:
        _sf = _site.get("file")
        _sfn = _site.get("function")
        if _sf and _sfn:
            crypto_by_key.setdefault(
                make_function_key(_sf, _sfn), []).append(_site)
    current_spans: dict[str, tuple] = {}
    # Companion to current_spans, populated in lockstep (same
    # first-occurrence-wins rule): the checklist item's RAW line_end —
    # None when the checklist never measured one. current_spans
    # normalises a missing line_end to line_start because its other
    # consumers (source-hash verification, span comparison) need int
    # spans, but the slice recompute must mirror the writer's stamp
    # call, and the writer stamps with the raw value: a missing
    # line_end means the fallback read window, not a single line.
    current_raw_ends: dict[str, int | None] = {}
    # key → {line_start: (item, fp)}: same-named items (function +
    # prototype pairs, macro redefinitions, C++ overloads) share one
    # file:function key but live at different SITES with different
    # strategy inference inputs. Keying per site lets the reuse
    # eligibility screen compare a journal entry against the item it
    # actually reviewed rather than the first same-named occurrence.
    items_by_key: dict[str, dict[int, tuple]] = {}
    # (key, line_start) → the checklist item's RAW line_end AT THAT
    # SITE (None = the fallback read window). Per-site companion to
    # current_raw_ends for the recorded-site slice window rule: a
    # journal entry that verified at its own recorded span must have
    # its raw line_end compared against the item at THAT site — the
    # first same-named occurrence's slot can belong to a different
    # site with a different window. Non-int/non-None values map to
    # the unknown sentinel: an incomparable window never certifies a
    # stamp.
    site_raw_ends: dict[str, dict[int, int | None | object]] = {}
    for file_info in checklist.get("files", []):
        fp = file_info.get("path", "")
        if not fp:
            continue
        for item in file_info.get("items", file_info.get("functions", [])):
            name = item.get("name", "")
            ls = item.get("line_start", 0)
            if (
                name
                and isinstance(ls, int)
                and not isinstance(ls, bool)
                and ls > 0
            ):
                raw_le = item.get("line_end")
                le = raw_le
                if not isinstance(le, int) or isinstance(le, bool):
                    le = ls
                fn_key = make_function_key(fp, name)
                # First occurrence wins for same-named items — matches
                # _consume_covered_key's one-suppression-per-key rule.
                # The raw-end companion is written under the SAME
                # claim so the two dicts never disagree about which
                # occurrence owns the key.
                if fn_key not in current_spans:
                    current_spans[fn_key] = (ls, le)
                    current_raw_ends[fn_key] = (
                        raw_le
                        if isinstance(raw_le, int)
                        and not isinstance(raw_le, bool)
                        else None)
                items_by_key.setdefault(fn_key, {}).setdefault(
                    ls, (item, fp))
                # Same first-wins claim as items_by_key, so the two
                # per-site structures never disagree about which
                # item owns a site.
                site_raw_ends.setdefault(fn_key, {}).setdefault(
                    ls,
                    raw_le
                    if raw_le is None
                    or (isinstance(raw_le, int)
                        and not isinstance(raw_le, bool))
                    else _RAW_END_UNKNOWN)


    def _current_strategies(key: str, line_start: int = 0) -> list | None:
        """CURRENT strategy inference for a checklist item, computed
        on demand for the reuse eligibility screen only (cheap
        metadata munging, but there is no reason to run it for every
        item on every run). Same inputs as the gap-building loop
        below, so the comparison against the journaled strategy set
        is apples-to-apples. None when the item is unknown.

        Resolved per SITE: an exact ``line_start`` match wins; a key
        with a single site resolves to its sole item regardless; and
        ``line_start`` 0/unknown (or one matching no current site)
        falls back to the first site — the legacy behaviour, and
        identical to it for every non-colliding name."""
        sites = items_by_key.get(key)
        if not sites:
            return None
        found = sites.get(line_start) if line_start else None
        if found is None:
            found = next(iter(sites.values()))
        item, fp = found
        try:
            return sorted(strategies_from_item(
                item, fp,
                reachable_sinks=entry_point_sinks.get(key),
                crypto_inventory=crypto_by_key.get(key),
                target_path=target_path_str or None,
                domain_vocab=gap_vocab,
            ))
        except Exception:
            logger.debug("strategy inference failed for %s", key, exc_info=True)
            return None

    # Current-domain-model view for the AR-7 context-staleness gate.
    # Best-effort: absence (no domain model yet, unreadable file)
    # simply disables the gate for this run.
    domain_ctx = None
    if out_dir is not None:
        try:
            from .journal import domain_model_context
            domain_ctx = domain_model_context(Path(out_dir))
        except Exception:
            logger.debug("domain-model context load failed", exc_info=True)
    if domain_ctx is not None and target_path_str:
        # Per-function slice recompute for the staleness gate's
        # slice-stamp short-circuit: recomputes the entry's
        # domain-model prompt slice through the SAME code path the
        # prompt assembly and the journal writer use
        # (core.audit.context.domain_slice_hash_for), at the span the
        # fold hands over — the span where the entry's source hash
        # actually VERIFIED. For a function that moved but is
        # unchanged, that is the checklist's CURRENT span, never the
        # recorded one: recomputing at the recorded span would read
        # whatever code now occupies the OLD lines, and an
        # empty-selection slice there reproduces an empty-selection
        # stamp byte-for-byte — falsely certifying "provably
        # unchanged" while the re-review prompt at the function's
        # real location would carry new model content. A
        # moved/edited function whose slice differs at the verified
        # span (or errors) falls back to the relevance diff — the
        # fail-toward-re-review direction.
        _slice_out_dir = Path(out_dir)  # type: ignore[arg-type]
        _slice_target = Path(target_path_str)

        def _current_slice_hash(
            entry: Any,
            span: tuple[int, int | None] | None = None,
        ) -> str | None:
            from .context import domain_slice_hash_for
            if span is not None:
                line_start, line_end = span
            else:
                line_start = getattr(entry, "line_start", 0) or 0
                line_end = getattr(entry, "line_end", None)
            return domain_slice_hash_for(
                _slice_out_dir,
                _slice_target,
                entry.file,
                entry.function,
                line_start or 0,
                line_end,
            )

        domain_ctx["slice_hash_fn"] = _current_slice_hash

    _fold_journal_into_covered(
        covered_functions,
        out_dir,
        project_dir,
        target_path=Path(target_path_str) if target_path_str else None,
        source_roots=source_roots,
        require_c_foundation=require_c_foundation,
        current_spans=current_spans,
        current_raw_ends=current_raw_ends,
        site_raw_ends=site_raw_ends,
        binary_hashes=binary_hashes,
        binary_view_hashes=binary_view_hashes,
        manual_binary_credits=manual_binary_credits,
        reuse_sink=reuse_sink,
        credits=covered_credits,
        current_strategies_fn=_current_strategies,
        current_model=current_model,
        own_run_reuse=own_run_reuse,
        domain_ctx=domain_ctx,
        reuse_stats=reuse_stats,
        current_tools=current_tools,
        journal_dirs=_journal_dirs,
        pins=pins,
        strict_source_keys={key for key, sites in items_by_key.items()
                            if any(item.get("kind") in {"class", "global", "macro"}
                                   for item, _ in sites.values())},
    )
    # A later observation must not leave an earlier binary projection or
    # journal credit current after the module changed during this fold.
    final_binary_hashes = _current_binary_hashes(checklist, target_path_str or "")
    for binary_key in binary_hashes.keys() | final_binary_hashes.keys():
        if binary_hashes.get(binary_key) != final_binary_hashes.get(binary_key):
            covered_functions.discard(binary_key)
            covered_credits.pop(binary_key, None)
            if reuse_sink is not None:
                reuse_sink.pop(binary_key, None)

    final_views = _binary_view_hashes(binary_view_snapshot, checklist)
    for binary_key in binary_view_hashes.keys() | final_views.keys():
        if binary_view_hashes.get(binary_key) == final_views.get(binary_key):
            continue
        if binary_hashes.get(binary_key) != final_binary_hashes.get(binary_key):
            continue  # Existing module-change retirement already removed every credit.
        covered_functions.discard(binary_key)
        covered_credits.pop(binary_key, None)
        if reuse_sink is not None:
            reuse_sink.pop(binary_key, None)
        manual_spans = manual_binary_credits.get(binary_key)
        if binary_key in manual_binary_covered or manual_spans:
            covered_functions.add(binary_key)
            if manual_spans:
                covered_credits[binary_key] = list(manual_spans)

    # Seed-forced re-review (--seed-rereview): drop the suppression
    # the folds just granted for every resolved seed key, AFTER all
    # coverage/journal/reuse folds so nothing re-covers the key. Only
    # keys that WERE suppressed get the marker — an uncovered seed
    # key is an ordinary gap and must stay in the ordinary buckets.
    # Same-named items share one key, so un-suppressing re-emits
    # every sibling at that key (over-reviewing an overload beats
    # never re-reviewing the seeded one). The reuse_sink pop is the
    # fresh-review guarantee: a hash-verified prior verdict must not
    # satisfy a seed-forced re-review as a $0 import — the prior
    # verdict stays in the journal history and the new verdict
    # appends.
    seed_rereview_hits: set = set()
    for _srk in seed_rereview_keys or ():
        _was_covered = False
        if _srk in covered_functions:
            covered_functions.discard(_srk)
            _was_covered = True
        if covered_credits.pop(_srk, None) is not None:
            _was_covered = True
        if reuse_sink is not None and reuse_sink.pop(_srk, None) is not None:
            _was_covered = True
        if _was_covered:
            seed_rereview_hits.add(_srk)
    # A follow-up review that a stop interrupted: only the function at that
    # line is due again, a sibling of the same name keeps its credit.
    reopened: set[tuple[str, int]] = set()
    for _file, _name, _line in reopen_units or ():
        _key = make_function_key(_file, _name)
        _spans = covered_credits.get(_key)
        if _spans and _line in _spans:
            covered_credits[_key] = [span for span in _spans if span != _line]
        elif _key in covered_functions:
            # The credit names no line, so it may be the one of this function.
            covered_functions.discard(_key)
            covered_credits.pop(_key, None)
        _reuse = reuse_sink.get(_key) if reuse_sink is not None else None
        if reuse_sink is not None and _reuse is not None and (getattr(_reuse, "line_start", 0) or _line) == _line:
            reuse_sink.pop(_key)
        reopened.add((_key, _line))
    if seed_rereview_hits:
        logger.info(
            "seed re-review: %d covered function(s) un-suppressed for "
            "a fresh seed-forced review (prior verdicts stay in the "
            "journal history)",
            len(seed_rereview_hits),
        )
    file_tool_coverage = _build_file_tool_coverage(coverage_records)
    entry_point_set = _extract_context_map_set(context_map, "entry_points")
    if not entry_point_set:
        entry_point_set = _derive_entry_points(checklist)

    scope_list: list[str] | None = None
    if scope:
        raw_scopes = [scope] if isinstance(scope, str) else list(scope)
        target_path = checklist.get("target_path", "")
        normalised = target_path.rstrip("/")
        scope_list = []
        for raw in raw_scopes:
            entry = raw
            # Checklist paths are target-relative with no "./" prefix,
            # so "./ipc" (and "././ipc") could never prefix-match —
            # the run reported 0 gaps, indistinguishable from full
            # coverage. Same normalised path, so strip the spelling.
            while entry.startswith("./"):
                entry = entry[2:]
            if entry.startswith("/"):
                # Absolute scope: rebase to target-relative when it
                # names the target root or something under it. An
                # absolute path elsewhere can never match a checklist
                # path — refuse loudly instead of silently matching
                # zero files (which reads as a fully-covered tree).
                stripped = entry.rstrip("/")
                if normalised and stripped == normalised:
                    entry = "."
                elif normalised and stripped.startswith(normalised + "/"):
                    entry = stripped[len(normalised) + 1:]
                else:
                    described = target_path or "<no target_path in checklist>"
                    raise ValueError(
                        f"scope {raw!r} is an absolute path outside "
                        f"the target ({described}) — it can never "
                        "match a checklist path; pass a "
                        "target-relative path or an absolute path "
                        "under the target"
                    )
            scope_list.append(entry)
        # A target-root entry ("." / "./" / "") means the whole tree.
        # The prefix matcher below can never match it ("index.js" is
        # neither equal to "." nor startswith("./")), so a root entry
        # used to silently exclude EVERY gap — observed as corpus
        # groups with repo-root labeled files reviewing 0 functions.
        if any(s.rstrip("/") in ("", ".") for s in scope_list):
            scope_list = None
        if scope_list and target_path:
            # An entry spelling the target root's basename ("zlib" for
            # /path/to/zlib) usually means the root itself, which the
            # prefix matcher can never match — kept, it would silently
            # exclude every gap. But the same spelling can name a REAL
            # subdirectory (pkg/pkg/ nesting is common), and dropping
            # that entry excludes the subdirectory's gaps whenever
            # other scope entries remain. Drop only proven aliases.
            root = Path(target_path)
            scope_list = [
                s for s in scope_list
                if not ((normalised.endswith("/" + s.rstrip("/"))
                         or normalised == s.rstrip("/"))
                        and _proven_root_alias(root, s.rstrip("/")))
            ]
            if not scope_list:
                scope_list = None

    def _in_scope(file_path: str) -> bool:
        # Separator-aware: scope "ipc" matches ipc/... and the file
        # ipc.c itself, but never the sibling dir ipcz/.
        if not scope_list:
            return True
        return any(
            file_path == sc.rstrip("/")
            or file_path.startswith(
                (sc.rstrip("/") + "/", sc.rstrip("/") + "."))
            for sc in scope_list
        )

    gaps: list[dict[str, Any]] = []
    script_interstitials = _script_interstitials_enabled(include_kinds)
    consumed_covered: dict[str, int] = {}
    # One warning per run when the checklist predates the
    # script_handler stamp (see the fallback below).
    _stamp_fallback_logged = False

    # Single-slot source cache for the parser-shape classifier: gap
    # iteration is grouped per checklist file, so one slot hits like
    # an unbounded map without letting peak memory track the hostile
    # target's TOTAL tree size (entries were never evicted). Missing
    # target, unreadable, or oversized files degrade to
    # signature-only signals.
    _source_lines_cache: dict[str, list[str] | None] = {}
    _target_root = Path(target_path_str) if target_path_str else None

    def _function_source(
        file_path: str, line_start: int, line_end: int | None,
    ) -> str | None:
        if _target_root is None or not line_start:
            return None
        if file_path not in _source_lines_cache:
            _source_lines_cache.clear()
            source_lines: list[str] | None = None
            # Containment-checked like _read_spans: checklist paths
            # derive from the scanned tree, so an absolute path or a
            # symlink escaping the target is rejected (treated as
            # unreadable) rather than read from outside the target.
            folder, name = source_place(_target_root, file_path)
            resolved = _safe_join(Path(folder), name)
            if resolved is not None:
                # Same oversized-file refusal as _read_spans: a
                # planted multi-hundred-MB file must degrade to
                # signature-only, not buffer wholesale (and a
                # capped PREFIX would silently misclassify
                # functions past the cap, so refuse outright) —
                # enforced on the read itself, not a by-name stat
                # that races a growing plant; FIFO plants refuse
                # at the open.
                from core.source import read_text_capped, split_lines

                got = read_text_capped(
                    resolved, _MAX_HYDRATED_FILE_BYTES,
                )
                if got is not None and not got[1]:
                    # \n-model split: checklist line numbers count
                    # \n only; str.splitlines() also breaks on
                    # plantable bytes and would recompute the
                    # stamp-absent classification from substitute
                    # lines (see gap_for_site's fallback).
                    source_lines = split_lines(got[0])
            _source_lines_cache[file_path] = source_lines
        lines = _source_lines_cache[file_path]
        if lines is None:
            return None
        end = line_end if isinstance(line_end, int) and line_end else line_start
        return "\n".join(lines[line_start - 1:end])

    for file_info in checklist.get("files", []):
        file_path = file_info.get("path", "")

        if not _in_scope(file_path):
            continue
        items = file_info.get("items", file_info.get("functions", []))

        file_coverage = file_tool_coverage.get(file_path, set())
        file_language = (file_info.get("language") or "").lower()

        for item in items:
            name = item.get("name", "")
            item_kind = item.get("kind", "")

            # Script-per-file targets: where file-scope code IS the
            # program (classic PHP request handlers), an interstitial
            # span carrying more than include/require boilerplate is
            # the handler, not extraction residue — on script-heavy
            # trees the interstitial share is half the attack surface,
            # so writing it off wrote off the code the requests
            # actually execute. Compiled/object languages keep the
            # residue exclusion below: their interstitial spans are
            # declarations-and-braces glue, and reviewing those burned
            # full review slots on items with nothing to review.
            # The builder-persisted stamp is the source of truth;
            # recomputing from source is the STAMP-ABSENT fallback
            # only (a checklist written before the stamp existed —
            # resumable runs). The fallback is full-fidelity — the
            # same classifier over the same raw bytes the builder
            # stamps from — so a missing stamp never changes which
            # gaps this selection emits; it is still logged loudly
            # once per run so the operator knows the checklist
            # predates the stamp (a rebuild persists it).
            script_handler = False
            if (
                item_kind == "interstitial"
                and file_language in SCRIPT_PER_FILE_LANGUAGES
            ):
                stamp = script_handler_stamp(item)
                if stamp is not None:
                    script_handler = stamp
                else:
                    if not _stamp_fallback_logged:
                        _stamp_fallback_logged = True
                        logger.info(
                            "compute_gaps: checklist items lack the "
                            "script_handler stamp (pre-stamp "
                            "inventory) — recomputing the handler "
                            "classification from source for this run",
                        )
                    _ls = item.get("line_start", 0)
                    if (
                        isinstance(_ls, int)
                        and not isinstance(_ls, bool)
                        and _ls > 0
                    ):
                        script_handler = _interstitial_is_handler(
                            file_language,
                            _function_source(
                                file_path, _ls, item.get("line_end"),
                            ),
                        )

            # Functions/methods plus top_level/macro/global/class by default
            # (see _resolve_reviewable_kinds); --include-kinds narrows
            # or widens the set. Interstitial stays out EXCEPT the
            # script-per-file handler spans gated above (default-on;
            # opt out via --include-kinds -interstitial; a positive
            # "interstitial" entry admits the kind wholesale instead).
            if not item_is_reviewable(
                item, include_kinds, language=file_language, file_path=file_path,
            ) and not (
                script_handler and script_interstitials
            ):
                continue

            # CI workflow jobs/steps carry kind "function" (the
            # extractor's reviewable-unit shape) but are scanner
            # territory, not units an LLM reviews one-by-one. The
            # coverage summary already keeps them out of the review
            # denominator; excluding them here keeps them out of
            # paid review DISPATCH too. They stay in the checklist
            # for inventory bookkeeping.
            if name.startswith("job:") and (
                (file_info.get("language") or "").lower() == "yaml"
                or file_path.startswith(".github/workflows/")
                or "/.github/workflows/" in file_path
            ):
                continue

            # Covered-set keys use the injective encoding (file
            # component percent-encoded) so a colon-bearing filename
            # cannot alias another function's coverage and wrongly
            # suppress it. Context-map lookups below keep the raw
            # join — those producers emit raw keys and a collision
            # there only misprioritises, never suppresses.
            func_key = make_function_key(file_path, name)

            if _consume_covered_key(
                    covered_functions, consumed_covered, func_key,
                    credits=covered_credits,
                    line_start=item.get("line_start") or 0):
                continue

            # ``checked_by`` on the checklist item was removed under
            # the annotation → journal migration. Journal-recorded
            # LLM reviews land in ``covered_functions`` via the
            # coverage record importer's journal path (see
            # core/coverage/importer.py::import_journal). Reading
            # checklist-level ``checked_by`` here would resurrect
            # the pre-migration source-of-truth that the amendment
            # explicitly retired.

            line_start = item.get("line_start", 0)
            line_end = item.get("line_end")
            sloc = (line_end - line_start + 1) if line_end else 0

            reachable_sinks = entry_point_sinks.get(
                make_function_key(file_path, name)
            )

            strategies = strategies_from_item(
                item, file_path,
                reachable_sinks=reachable_sinks,
                crypto_inventory=crypto_by_key.get(
                    make_function_key(file_path, name),
                ),
                target_path=target_path_str or None,
                domain_vocab=gap_vocab,
            )

            if strategy_filter and strategy_filter not in strategies:
                continue

            is_entry_point = f"{file_path}:{name}" in entry_point_set
            item_kind = item.get("kind", "")
            metadata = item.get("metadata") or {}
            visibility = metadata.get("visibility", "")

            bo = metadata.get("binary_oracle")
            binary_absent = _binary_absent_suppression_grade(bo)

            fuzz_info = _fuzz_info_for(fuzz_coverage, file_path, name)

            # Parser-shape classification (structural/learned signals
            # only — see core.audit.parser_shape). Lifts static
            # parse/decode workhorses into the entry-point tier and
            # feeds priority.score_functions' shape components.
            shape = None
            try:
                from .parser_shape import parser_shape
                shape = parser_shape(
                    _function_source(file_path, line_start, line_end),
                    name=name,
                    parameters=metadata.get("parameters"),
                    sloc=sloc,
                    domain_vocab=gap_vocab,
                )
            except Exception:
                logger.debug(
                    "parser-shape classification failed for %s:%s",
                    file_path, name, exc_info=True,
                )

            priority = _compute_priority(
                file_coverage=file_coverage,
                reachable_sinks=reachable_sinks,
                sloc=sloc,
                is_entry_point=is_entry_point,
                item_kind=item_kind,
                visibility=visibility,
                binary_absent=binary_absent,
                fuzz_iterations=fuzz_info[0],
                fuzz_crashes=fuzz_info[1],
                parser_shaped=bool(shape and shape.parser_shaped),
                script_handler=script_handler,
            )

            gap = {
                "file": file_path,
                "name": name,
                "line_start": line_start,
                "line_end": line_end,
                "priority": priority,
                "strategies": sorted(strategies),
                "is_stale": False,
                "sloc": sloc,
                "metadata": metadata,
            }
            if func_key in seed_rereview_hits or (func_key, line_start) in reopened:
                # Seed-forced re-review marker: consumed by the
                # orchestrator's pin hoist, the intake's third
                # accounting bucket, and the journal row's
                # provenance field.
                gap["seed_rereview"] = True
            # Receiver-qualified display/report name. Same-named
            # methods (seven ``Null*.Scan`` in one file) are otherwise
            # indistinguishable in progress lines, journal rows, and
            # attribution joins.
            _class_name = metadata.get("class_name")
            if _class_name:
                gap["qualified_name"] = f"{_class_name}.{name}"
            if shape is not None:
                gap["parser_shape"] = shape.to_dict()

            if item.get("lexical_dead"):
                gap["lexical_dead"] = True
            file_abort = file_info.get("module_aborts_on_load")
            if isinstance(file_abort, dict):
                abort_line = file_abort.get("line", 0)
                # Strictly after the abort, matching the reachability
                # witness (core/analysis/reach_audit.py): a definition
                # AT the abort line is not proven unreachable, and the
                # mark demotes the gap to dead — the boundary must
                # fail toward keeping it reviewable.
                if abort_line and line_start > abort_line:
                    gap["module_aborts_on_load"] = True
            if isinstance(file_info.get("build_excluded"), dict):
                gap["build_excluded"] = True

            if gap.get("lexical_dead") or gap.get("module_aborts_on_load") or gap.get("build_excluded"):
                gap["dead"] = True

            if reachable_sinks:
                gap["reachable_sinks"] = reachable_sinks

            gaps.append(gap)

    # New/changed-code boost: functions added or modified since the
    # previous run's inventory (inventory-diff.json, span-hash based)
    # are the highest-yield review targets. Bounded and additive — a
    # gap is lifted at most to the no-tool-coverage tier, never above
    # entry points, and dead code is never resurrected.
    if out_dir is not None and gaps:
        new_keys: set = set()
        try:
            from .priority import load_new_functions
            new_keys = load_new_functions(Path(out_dir), checklist)
        except Exception:
            logger.debug("new-code boost skipped", exc_info=True)
        if new_keys:
            for gap in gaps:
                if gap.get("dead"):
                    continue
                if f"{gap['file']}:{gap['name']}" in new_keys:
                    gap["new_code"] = True
                    gap["priority"] = min(
                        gap["priority"], PRIORITY_NO_TOOL_COVERAGE)

    # Stale-annotation merge (--annotations-dir): the same
    # find_stale_annotations / stale_as_gaps merge the orchestrator's
    # include_stale path runs. The parameter was documented but never
    # consumed here, so `raptor-audit gaps --annotations-dir` was a
    # silent no-op. Runs before the sort so PRIORITY_STALE entries
    # land in their tier, and honours the scope filter so a scoped
    # run does not resurface out-of-scope annotations.
    if annotations_dir is not None:
        if _target_root is None:
            logger.warning(
                "annotations_dir given but the checklist has no "
                "target_path — stale-annotation detection skipped",
            )
        else:
            try:
                from .staleness import find_stale_annotations, stale_as_gaps
                stale_items = [
                    it for it in find_stale_annotations(
                        Path(annotations_dir), _target_root)
                    if _in_scope(it.file)
                ]
                if stale_items:
                    logger.info(
                        "found %d stale annotation(s) for re-review",
                        len(stale_items),
                    )
                    gaps = stale_as_gaps(stale_items, gaps)
            except Exception:
                logger.warning(
                    "stale-annotation detection failed", exc_info=True,
                )

    gaps.sort(key=lambda g: (g["priority"], -g.get("sloc", 0)))

    if budget is not None and budget > 0:
        gaps = truncate_gaps_to_budget(
            gaps, budget, out_dir,
            scope=scope, scope_floor=scope_floor,
        )

    return gaps


def _gap_keys(gap: dict[str, Any]) -> set:
    """All ``file:function`` keys a gap answers to.

    The bare inventory key always; additionally the receiver-qualified
    key (``file:Class.method`` / ``file:Receiver.Method``) when the
    extractor recorded a ``metadata.class_name`` (Python/Java classes,
    Go receiver types with the ``*`` stripped, C++ inline methods).
    Pins and corpus labels use the qualified spelling, so matching on
    the bare name alone silently no-ops every dotted pin — a corpus
    run lost the force/prefilter-bypass guarantee on all 78
    receiver-qualified pin instances that way.
    """
    file_path = gap.get("file", "")
    name = gap.get("name", "")
    keys = {f"{file_path}:{name}"}
    class_name = (gap.get("metadata") or {}).get("class_name")
    if class_name and name:
        keys.add(f"{file_path}:{class_name}.{name}")
    return keys


def _fid_pin_gap(
    pin: str,
    keys_by_gap: list,
    checklist: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Resolve a fid-shaped pin (``<anchor>:0x<rel>``) to a gap.

    A fid's colon shears wrongly under the ``file:function``
    ``rpartition`` parse, so identity-shaped pins resolve here
    instead: the anchor joins the checklist's ``module_identity``
    space (:func:`core.audit.hypothesis_intake._checklist_module_spaces`
    — the ONE resolution table), the recorded image base places the
    relative address, and the gap list is probed exact-first then
    inside the exclusive fuzzy window. Ambiguity (two in-window
    candidates) refuses — ``None``, classified truthfully by
    :func:`_classify_unmatched_pin`. Fail-closed throughout: no
    checklist, unknown anchor, or unrecorded base resolve nothing.
    """
    from core.binary.addrmap import (
        FID_FUZZY_WINDOW_BYTES,
        from_fid,
        module_anchor,
    )
    parsed = from_fid(pin)
    if parsed is None or not checklist:
        return None
    from core.audit.hypothesis_intake import _checklist_module_spaces
    modules, _file_sha = _checklist_module_spaces(checklist)
    anchor = module_anchor(build_id=parsed[0])
    mod = modules.get(anchor) if anchor else None
    if mod is None or mod["base"] is None:
        return None
    addr = mod["base"] + parsed[1]
    by_addr: dict[int, dict[str, Any]] = {}
    for g, _keys in keys_by_gap:
        if (g.get("file") or "") != mod["file"]:
            continue
        meta_addr = (g.get("metadata") or {}).get("address")
        if isinstance(meta_addr, int) and not isinstance(meta_addr, bool):
            by_addr.setdefault(meta_addr, g)
    exact = by_addr.get(addr)
    if exact is not None:
        return exact
    hits: list[dict[str, Any]] = []
    hit_ids: set[int] = set()
    for delta in range(1, FID_FUZZY_WINDOW_BYTES):
        for cand_addr in (addr - delta, addr + delta):
            cand = by_addr.get(cand_addr)
            if cand is not None and id(cand) not in hit_ids:
                hit_ids.add(id(cand))
                hits.append(cand)
    if len(hits) == 1:
        return hits[0]
    return None


def _classify_unmatched_fid_pin(
    pin: str,
    checklist: dict[str, Any],
) -> str:
    """Truthful cause for a fid-shaped pin that resolved no gap."""
    from core.binary.addrmap import (
        FID_FUZZY_WINDOW_BYTES,
        from_fid,
        module_anchor,
    )
    from core.audit.hypothesis_intake import _checklist_module_spaces
    parsed = from_fid(pin)
    if parsed is None:  # pragma: no cover - caller pre-checks the shape
        return "unclassified (not a fid)"
    modules, _file_sha = _checklist_module_spaces(checklist)
    anchor = module_anchor(build_id=parsed[0])
    mod = modules.get(anchor) if anchor else None
    if mod is None:
        return (
            "fid anchor matches no checklist module_identity — the "
            "pin was minted against a different build, or the "
            "checklist predates identity blocks"
        )
    if mod["base"] is None:
        return (
            "module has no recorded image base — the fid's relative "
            "address cannot be placed in this checklist's address "
            "space (re-import with a base-recording producer)"
        )
    addr = mod["base"] + parsed[1]
    in_window = 0
    exact = False
    for file_info in checklist.get("files", []) or []:
        if file_info.get("path", "") != mod["file"]:
            continue
        for item in file_info.get("items", file_info.get("functions", [])):
            if not isinstance(item, dict):
                continue
            meta_addr = (item.get("metadata") or {}).get("address")
            if meta_addr is None:
                meta_addr = item.get("address")
            if not isinstance(meta_addr, int) or isinstance(
                meta_addr, bool,
            ):
                continue
            if meta_addr == addr:
                exact = True
            elif abs(meta_addr - addr) < FID_FUZZY_WINDOW_BYTES:
                in_window += 1
    if exact:
        return (
            "in the inventory but not in the gap list — already "
            "reviewed this run, suppressed by coverage, or filtered "
            "(re-review needs --force)"
        )
    if in_window > 1:
        return (
            "ambiguous — multiple inventory functions inside the "
            "fuzzy window at the resolved address (refused rather "
            "than hoisting an arbitrary neighbour)"
        )
    if in_window == 1:
        return (
            "nearest inventory function is inside the fuzzy window "
            "but not in the gap list — already reviewed this run, "
            "suppressed by coverage, or filtered"
        )
    return (
        "no function at the resolved address in the checklist "
        "inventory (entry-point drift or a wrong-module fid)"
    )


def _without_left_out(entries, pins, covered: set, credits: dict | None) -> list:
    """*entries* without the rows that only left a named function out.

    Such a row never takes the place of a review that the user asked for,
    whatever other rows there are.
    """
    named = set()
    for pin in pins or ():
        file, _, function = str(pin).rpartition(":")
        named |= {(file, function), (file, function.rsplit(".", 1)[-1])}
    kept = []
    for entry in entries:
        if (entry.file, entry.function) in named and left_out_reason(entry):
            key = make_function_key(entry.file, entry.function)
            covered.discard(key)
            if credits is not None:
                credits.pop(key, None)
        else:
            kept.append(entry)
    return kept


#: What the quick check of small functions gives as its reasons.
_QUICK_CHECK_REASONS = frozenset({
    "small, no risky call found", "only calls another function",
    "only returns a field or a constant",
})


def _left_out_despite_release(entry, target_path: Path | None) -> bool:
    """Whether the quick check left out a function that it has to let through."""
    if target_path is None or left_out_reason(entry) not in _QUICK_CHECK_REASONS:
        return False
    from core.inventory.languages import detect_language
    from .release_calls import calls_release_function
    source = read_gap_source({"file": entry.file, "line_start": getattr(entry, "line_start", None),
                              "line_end": getattr(entry, "line_end", None)}, target_path)
    return calls_release_function(source, function=entry.function,
                                  language=detect_language(entry.file) or "")


def _classify_unmatched_pin(
    pin: str,
    checklist: dict[str, Any] | None,
) -> str:
    """Truthful cause for a pin that matched no gap.

    Three distinct situations used to share one (wrong) warning
    string: the item exists in the inventory but produced no gap
    (already reviewed / filtered), the item is absent from the
    inventory entirely (label drift, preprocessor-dead code), or the
    receiver qualification matches nothing although the bare method
    name exists in the file (name mismatch). fid-shaped pins get
    their own causes (:func:`_classify_unmatched_fid_pin`) — the
    ``file:function`` shear below would misread the anchor as a
    file path and misclassify every one of them.
    """
    if not checklist:
        return "unclassified (no checklist available)"
    from core.binary.addrmap import from_fid
    if from_fid(pin) is not None:
        return _classify_unmatched_fid_pin(pin, checklist)
    file_part, _, name_part = pin.rpartition(":")
    bare = name_part.rsplit(".", 1)[-1]
    exact = False
    bare_in_file = False
    for file_info in checklist.get("files", []):
        if file_info.get("path", "") != file_part:
            continue
        for item in file_info.get("items", file_info.get("functions", [])):
            item_name = item.get("name", "")
            class_name = (item.get("metadata") or {}).get("class_name")
            qualified = f"{class_name}.{item_name}" if class_name else ""
            if name_part in (item_name, qualified):
                exact = True
            if item_name == bare or (
                item_name.rsplit(".", 1)[-1] == bare
            ):
                bare_in_file = True
    if exact:
        return (
            "in the inventory but not in the gap list — already "
            "reviewed this run, suppressed by coverage, or filtered "
            "(re-review needs --force)"
        )
    if bare_in_file:
        return (
            "receiver/name mismatch — the bare method name exists in "
            "the file's inventory but no item carries this "
            "qualification (check the receiver/class spelling)"
        )
    return (
        "not in the checklist inventory — the function does not "
        "exist at this path in the analysed tree (label drift or "
        "preprocessor-excluded code)"
    )


def hoist_pins(
    gaps: list[dict[str, Any]],
    pins: list[str] | None,
    *,
    checklist: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Hoist operator-pinned gaps to the head of the ordered list.

    ``pins`` are ``file:function`` keys (``--pin``, repeatable), where
    ``function`` may be receiver-qualified (``Class.method``, Go
    ``Receiver.Method``). Pinned gaps move to the front — the budget
    cut and the scope floor then cannot drop them, and the review loop
    reaches them first. Guidance only: unlike the ``--functions``
    filter nothing is excluded, and unmatched pins warn loudly instead
    of failing the run, with the actual cause per pin (classified
    against *checklist* when provided).

    Matching: a pin matches a gap on the bare inventory key or the
    metadata-qualified key (see :func:`gap_keys`). A qualified pin
    whose qualification matches no gap falls back to the bare method
    name ONLY when exactly one gap in that file bears it — an
    ambiguous bare fallback (seven ``Null*.Scan`` methods in one file)
    must not hoist an arbitrary sibling. A fid-shaped pin
    (``<anchor>:0x<rel>``) resolves by content identity through the
    checklist's ``module_identity`` space instead
    (:func:`_fid_pin_gap`) — requires *checklist*.

    Motivating run: a scoped head-to-head where every per-file floor
    slot went to a finding-free sibling while the functions under
    investigation sat unscheduled.
    """
    wanted = [p for p in (pins or []) if p]
    if not wanted or not gaps:
        return gaps
    pin_set = set(wanted)

    keys_by_gap = [(g, _gap_keys(g)) for g in gaps]
    matched: set = set()
    pinned: list[dict[str, Any]] = []
    pinned_ids: set = set()

    def _take(gap: dict[str, Any], pin: str) -> None:
        matched.add(pin)
        if id(gap) not in pinned_ids:
            pinned_ids.add(id(gap))
            pinned.append(gap)

    for g, keys in keys_by_gap:
        for pin in keys & pin_set:
            _take(g, pin)

    # Unambiguous bare-name fallback for qualified pins the metadata
    # could not qualify (extractors without class_name capture).
    for pin in sorted(pin_set - matched):
        file_part, _, name_part = pin.rpartition(":")
        if "." not in name_part:
            continue
        bare = name_part.rsplit(".", 1)[-1]
        candidates = [
            g for g, _keys in keys_by_gap
            if g.get("file", "") == file_part and g.get("name", "") == bare
        ]
        if len(candidates) == 1:
            _take(candidates[0], pin)

    # fid-shaped pins (``<anchor>:0x<rel>``) resolve through the
    # checklist's module_identity space — content identity, not the
    # file:function spelling, so a pin minted by one tool survives
    # another tool's rendering of the same function.
    for pin in sorted(pin_set - matched):
        fid_gap = _fid_pin_gap(pin, keys_by_gap, checklist)
        if fid_gap is not None:
            _take(fid_gap, pin)

    unmatched = sorted(pin_set - matched)
    if unmatched:
        causes = [
            f"{pin}: {_classify_unmatched_pin(pin, checklist)}"
            for pin in unmatched
        ]
        logger.warning(
            "--pin: %d pin(s) matched no gap — pin priority (hoist + "
            "triage/prefilter bypass) NOT applied; the function may "
            "still be reviewed by the normal schedule:\n  %s",
            len(unmatched), "\n  ".join(causes),
        )
    if not pinned:
        return gaps
    # Escaped AND bounded at emit: operator-typed pins are printable
    # and short, but --seed-rereview routes CHECKLIST-derived keys
    # (target-controlled function names) through this line — a hostile
    # name must not flood the operator's terminal (escaping alone
    # leaves printable length unbounded), and up to MAX_SEED_RECORDS
    # keys can funnel into one banner, so the list is capped too.
    from core.security.log_sanitisation import sanitise_for_terminal
    _shown_pins = sorted(matched)
    _PIN_LIST_CAP = 20
    _pins_text = ", ".join(
        sanitise_for_terminal(p, max_len=120)
        for p in _shown_pins[:_PIN_LIST_CAP]
    )
    if len(_shown_pins) > _PIN_LIST_CAP:
        _pins_text += f", … (+{len(_shown_pins) - _PIN_LIST_CAP} more)"
    logger.info(
        "--pin: %d pin(s) matched %d gap(s) hoisted to the front of "
        "the schedule: %s",
        len(matched), len(pinned), _pins_text,
    )
    # An operator pin is an explicit review order: mark the gap so the
    # review loop's triage-skip gate cannot drop it (a pinned function
    # was once schedule-hoisted here and then triage-SKIPPED anyway —
    # "guaranteed slot" without guaranteed review).
    for g in pinned:
        g["pinned"] = True
    return pinned + [g for g in gaps if id(g) not in pinned_ids]


def merge_rereview_pins(
    pins: list[str] | None,
    gaps: list[dict[str, Any]],
) -> list[str] | None:
    """Operator pins plus the seed-forced re-review gaps' keys.

    ``--seed-rereview`` scheduling rides :func:`hoist_pins` — the
    SAME mechanism ``--pin`` uses (hoisted ahead of the ``--budget``
    cut; excess beyond the budget is still cut and recorded in
    not-attempted.json; ``pinned`` triage-skip override) — by
    joining the marked gaps' keys to the operator's pin list. No
    second scheduling path. On a bounded run the hoisted re-reviews
    claim slots first, so never-reviewed gaps can be displaced —
    consented, flag-gated spend (see the SEED_PRIORITY_BOOST
    rationale). With no marked gaps the operator's list is returned
    UNCHANGED (the same object), so the flag-off path is
    byte-identical. Keys use the bare inventory spelling
    (``file:name``), which :func:`gap_keys` always answers to.
    """
    extra = sorted({
        f"{g.get('file', '')}:{g.get('name', '')}"
        for g in gaps if g.get("seed_rereview")
    })
    if not extra:
        return pins
    merged = list(pins or [])
    seen = set(merged)
    merged.extend(k for k in extra if k not in seen)
    logger.info(
        "seed re-review: %d function(s) hoisted ahead of the "
        "--budget cut via the pin mechanism (--pin semantics: excess "
        "beyond the budget is still cut and recorded; fresh review, "
        "reuse import refused)",
        len(extra),
    )
    return merged


def truncate_gaps_to_budget(
    gaps: list[dict[str, Any]],
    budget: int | None,
    out_dir: Path | None = None,
    *,
    scope: str | list[str] | None = None,
    scope_floor: bool = True,
) -> list[dict[str, Any]]:
    """Apply ``--budget`` to an ordered gap list, RECORDING the dropped
    tail instead of silently discarding it.

    The dropped functions are written to ``not-attempted.json`` (reason
    ``budget``) so the run summary and coverage accounting can report
    them as "not attempted (budget)" — they were never reviewed, and
    without a record they were indistinguishable from reviewed-clean.
    They stay gap-eligible: nothing here marks them covered.

    Scoped runs (an explicit ``--scope``) additionally get:

    * a coverage floor (``scope_floor``, default ON): every in-scope
      file keeps its best-scored gap before the remaining budget fills
      in score order — a pure score cut once starved whole in-scope
      files (a real finding lived in a file the scorer gave ZERO
      slots). Skipped only when in-scope files outnumber the budget.
    * a LOUD zero-slot report — which in-scope files received no
      review slot (count + names), logged here, persisted to
      ``scope-coverage.json`` (merged into tier-diagnostics and the
      run summary). Silence is the failure mode.
    """
    if not budget or budget <= 0 or len(gaps) <= budget:
        if scope and out_dir is not None and gaps:
            # Everything scheduled — record the all-covered report so
            # the summary can state it positively.
            _write_scope_coverage(
                gaps, gaps, budget, Path(out_dir),
                floor_applied=False, overflow=False,
            )
        return gaps

    if scope:
        files_in_order: list[str] = []
        seen: set[str] = set()
        for g in gaps:
            f = g.get("file", "")
            if f and f not in seen:
                seen.add(f)
                files_in_order.append(f)
        overflow = len(files_in_order) > budget
        if scope_floor and not overflow:
            # Floor pass: one slot per in-scope file (the file's
            # best-scored gap — the list is already in score order),
            # then the remaining budget fills in score order.
            selected_idx: set[int] = set()
            floored: set[str] = set()
            for i, g in enumerate(gaps):
                if g.get("file", "") not in floored:
                    floored.add(g.get("file", ""))
                    selected_idx.add(i)
            remaining = budget - len(selected_idx)
            for i in range(len(gaps)):
                if remaining <= 0:
                    break
                if i not in selected_idx:
                    selected_idx.add(i)
                    remaining -= 1
            selected = [g for i, g in enumerate(gaps) if i in selected_idx]
            dropped = [g for i, g in enumerate(gaps) if i not in selected_idx]
            floor_applied = True
        else:
            selected = gaps[:budget]
            dropped = gaps[budget:]
            floor_applied = False
            if overflow and scope_floor:
                logger.warning(
                    "scope floor: %d in-scope files outnumber the "
                    "budget of %d — floor skipped; the zero-slot "
                    "report below carries the overflow",
                    len(files_in_order), budget,
                )
        selected_files = {g.get("file", "") for g in selected}
        zero_slot = [f for f in files_in_order if f not in selected_files]
        if zero_slot:
            logger.warning(
                "scope coverage: %d of %d in-scope files received ZERO "
                "review slots under --budget %d%s: %s",
                len(zero_slot), len(files_in_order), budget,
                ("" if floor_applied
                 else (" (files outnumber budget)" if overflow
                       else " (scope floor disabled)")),
                ", ".join(zero_slot),
            )
        else:
            logger.info(
                "scope coverage: all %d in-scope files received at "
                "least one review slot", len(files_in_order),
            )
        if out_dir is not None:
            _write_scope_coverage(
                gaps, selected, budget, Path(out_dir),
                floor_applied=floor_applied, overflow=overflow,
            )
    else:
        selected = gaps[:budget]
        dropped = gaps[budget:]

    logger.info(
        "budget: %d of %d gaps scheduled — %d not attempted (budget)",
        len(selected), len(gaps), len(dropped),
    )
    if out_dir is not None:
        try:
            _write_not_attempted(dropped, Path(out_dir))
        except Exception:
            logger.warning(
                "could not record budget-truncated tail — %d functions "
                "will be missing from the run summary", len(dropped),
                exc_info=True,
            )
    return selected


def _write_scope_coverage(
    all_gaps: list[dict[str, Any]],
    selected: list[dict[str, Any]],
    budget: int | None,
    out_dir: Path,
    *,
    floor_applied: bool,
    overflow: bool,
) -> None:
    """Persist the scoped-run slot-allocation report (best-effort)."""
    files_in_order: list[str] = []
    seen: set[str] = set()
    for g in all_gaps:
        f = g.get("file", "")
        if f and f not in seen:
            seen.add(f)
            files_in_order.append(f)
    selected_files = {g.get("file", "") for g in selected}
    payload = {
        "budget": budget,
        "in_scope_files": len(files_in_order),
        "files_with_slots": len(
            [f for f in files_in_order if f in selected_files],
        ),
        "zero_slot_files": [
            f for f in files_in_order if f not in selected_files
        ],
        "floor_applied": floor_applied,
        "overflow": overflow,
    }
    try:
        save_json(out_dir / "scope-coverage.json", payload)
    except Exception:
        logger.warning("could not write scope-coverage.json", exc_info=True)


def _write_not_attempted(
    dropped: list[dict[str, Any]],
    out_dir: Path,
    *,
    reason: str = "budget",
) -> Path:
    """Write ``not-attempted.json`` for functions a truncation dropped."""
    path = out_dir / "not-attempted.json"
    payload = {
        "reason": reason,
        "count": len(dropped),
        "functions": [
            {
                "file": g.get("file", ""),
                "name": g.get("name", ""),
                "line_start": g.get("line_start"),
                "line_end": g.get("line_end"),
                "priority": g.get("priority"),
            }
            for g in dropped
        ],
    }
    save_json(path, payload)
    return path


def load_checklist(
    out_dir: Path,
    *, frame_sink: Callable[[str], None] | None = None, original_record_out=None,
) -> dict[str, Any]:
    """Load checklist.json from the output directory.

    Routed through :func:`core.inventory.read_checklist` so audit-side
    reads share the write accessors' flock and project-symlink
    resolution. A raw ``json.load`` here could tear against a
    concurrent ``update_checklist`` (e.g. the reachability prepass
    marking priorities) and, in project mode, read a stale run-local
    copy instead of the project-level checklist the writers resolve to.
    Missing/malformed files still load as ``{}``.

    ``frame_sink`` passes straight through to ``read_checklist`` —
    callers that gate downstream authority on the frame provenance
    tier (e.g. the call-edge store routing's verified mechanical
    minting) receive it here.
    """
    from core.inventory import read_checklist
    if original_record_out is None:
        return read_checklist(out_dir, frame_sink=frame_sink)
    return read_checklist(out_dir, frame_sink=frame_sink,
                          original_record_out=original_record_out)


def find_checklist_item(
    checklist: dict[str, Any] | None,
    file_path: str,
    function_name: str,
) -> dict[str, Any] | None:
    """Locate one function's checklist item by file path + name.

    The single home for the lookup the CLI surfaces (context / record
    / sweep line resolution, the G7 oracle read, annotate bounds
    discovery) each used to hand-copy. Applies the legacy shape
    fallback — older checklists keep per-file entries under
    ``functions`` instead of ``items``. Only the first entry matching
    ``file_path`` is consulted (checklist paths are unique by
    construction). Returns None when the file or function is absent.
    """
    if not checklist:
        return None
    for file_entry in checklist.get("files", []):
        if not isinstance(file_entry, dict):
            continue
        if file_entry.get("path") != file_path:
            continue
        items = file_entry.get("items", file_entry.get("functions", []))
        for item in items or []:
            if isinstance(item, dict) and item.get("name") == function_name:
                return item
        return None
    return None


def hydrate_live_gaps_for_detectors(
    gaps: list[dict[str, Any]],
    target_path: Path,
) -> list[dict[str, Any]]:
    """Return live gaps as **copies** carrying their function body.

    The mechanical pattern detectors that run before the LLM loop —
    negative-space convention discovery and sibling asymmetry — read
    ``gap["source"]`` and skip any gap without it. Gaps are built from
    the checklist, which carries line spans but no text, so without this
    those passes see nothing and silently return empty.

    Two deliberate properties:

    *Copies, not in-place.* ``gap["source"]`` is a generic field with
    seven readers across ``core/audit`` (``triage``, ``spec_inference``,
    ``taint_specs``, ``iris_specs``, ``project_context``, the
    orchestrator, and negative space). Populating it on the shared gap
    dicts would switch all of them on at once — ``triage`` would begin
    generated-file detection, changing *which functions get reviewed*,
    and ``spec_inference`` would issue extra LLM calls. Neither is this
    change's business. Returning copies keeps the blast radius at the
    two detectors this is for, and means ``write_gaps`` needs no
    knowledge of it.

    *Live only.* Dead gaps are excluded, so convention discovery cannot
    learn a baseline from code the dead-code gate already rejected, and
    sibling asymmetry cannot read an unhydrated dead sibling as
    non-adherent. ``negative_space`` filters on ``dead`` too; this keeps
    the I/O from happening at all.

    Gaps are grouped by file so each file is read once and released once
    its bodies are taken — the tree is never resident at once.
    """
    live = [g for g in gaps if not g.get("dead")]
    if not live:
        return []

    # Carry the validated span alongside the gap: re-indexing the dict
    # later would re-admit exactly the malformed shapes screened here.
    by_file: dict[str, list[tuple]] = {}
    for gap in live:
        line_start = gap.get("line_start")
        line_end = gap.get("line_end")
        if not isinstance(line_start, int) or isinstance(line_start, bool):
            continue
        if not isinstance(line_end, int) or isinstance(line_end, bool):
            continue
        if line_start < 1 or line_end < line_start:
            continue
        if (line_end - line_start + 1) > _MAX_HYDRATED_SLOC:
            continue
        file_path = gap.get("file") or ""
        if file_path:
            by_file.setdefault(file_path, []).append((gap, line_start, line_end))

    hydrated: list[dict[str, Any]] = []
    total_bytes = 0
    budget_hit = False

    for file_path, file_gaps in by_file.items():
        remaining = _MAX_HYDRATED_TOTAL_BYTES - total_bytes
        if remaining <= 0:
            budget_hit = True
            break

        exhausted: list[bool] = []
        bodies = _read_spans(
            target_path, file_path,
            [(start, end) for _, start, end in file_gaps],
            budget_bytes=remaining,
            budget_exhausted=exhausted,
        )
        if exhausted:
            # A span that fit the per-function cap was abandoned only
            # because the remaining global allowance ran out — that is
            # the ceiling binding, even though total_bytes never
            # reaches it exactly (abandoned spans refund their bytes).
            budget_hit = True
        if not bodies:
            continue

        # Charge per unique span, matching what _read_spans actually
        # retained. Several gaps can share one span (duplicate checklist
        # entries), and they share the same string object — counting the
        # body once per gap would overstate the total and, with enough
        # duplicates, breach the ceiling on paper while nothing extra is
        # held. The ceiling is re-checked here so one file cannot run
        # past it between the per-file checks.
        charged: set = set()
        for gap, start, end in file_gaps:
            body = bodies.get((start, end))
            if not body:
                continue
            if (start, end) not in charged:
                size = len(body.encode("utf-8", errors="ignore"))
                if total_bytes + size > _MAX_HYDRATED_TOTAL_BYTES:
                    budget_hit = True
                    continue
                total_bytes += size
                charged.add((start, end))
            copy = dict(gap)
            copy["source"] = body
            hydrated.append(copy)

        del bodies

    if budget_hit:
        # Coverage-carrying disclosure: the unhydrated remainder is
        # invisible to the mechanical detectors, so the exhaustion must
        # never pass at info/debug level.
        eligible = sum(len(v) for v in by_file.values())
        logger.warning(
            "detector hydration budget (%d MiB) exhausted: hydrated "
            "%d of %d span-valid live gaps — negative-space and "
            "sibling-asymmetry detectors never see the remainder",
            _MAX_HYDRATED_TOTAL_BYTES // (1024 * 1024),
            len(hydrated), eligible,
        )
    if hydrated:
        logger.debug(
            "hydrated source for %d/%d live gaps (%d KiB)",
            len(hydrated), len(live), total_bytes // 1024,
        )
    return hydrated


def read_gap_source(gap: dict[str, Any], target_path: Path) -> str:
    """Read a single gap's source from disk using its line spans.

    Wraps ``_read_spans`` so all consumers share the same path-safety,
    binary-detection, and per-function byte cap.  No SLOC cap and no
    total-byte ceiling — callers that iterate per-gap never hold more
    than one function's body at a time.
    """
    file_path = gap.get("file", "")
    if not file_path:
        return ""
    ls = gap.get("line_start")
    le = gap.get("line_end")
    if not isinstance(ls, int) or isinstance(ls, bool):
        return ""
    if not isinstance(le, int) or isinstance(le, bool):
        return ""
    if ls < 1 or le < ls:
        return ""
    bodies = _read_spans(
        target_path, file_path, [(ls, le)],
        budget_bytes=_MAX_HYDRATED_FUNCTION_BYTES,
    )
    if not bodies:
        return ""
    return bodies.get((ls, le), "")


def _read_spans(
    target_path: Path,
    file_path: str,
    spans: list[tuple],
    *,
    budget_bytes: int = _MAX_HYDRATED_TOTAL_BYTES,
    budget_exhausted: list[bool] | None = None,
) -> dict[tuple, str] | None:
    """Extract the requested 1-indexed inclusive line spans from a file.

    Streams line by line and retains only lines inside a requested span,
    so peak memory tracks what is wanted rather than file size — a 16 MiB
    file of millions of short lines would cost hundreds of MiB via
    ``readlines()``.

    Spans are held in a sliding active set rather than rescanned per
    line. Testing every span against every line is O(lines x spans),
    which is pathological on a large file carrying many functions; here
    each span is opened once when the stream reaches its start and
    dropped once past its end, so cost is O(lines + spans log spans)
    plus the bytes actually retained.

    ``budget_bytes`` is the caller's *remaining* total allowance and is
    charged during accumulation, so a single file cannot build more than
    the global ceiling before the caller gets a chance to enforce it.
    The per-function cap is likewise applied while accumulating, so an
    oversized body is abandoned rather than built and then discarded.

    ``budget_exhausted`` is an optional out-signal (mutable holder —
    the return shape is shared with callers that must stay unchanged):
    when a span that fits the per-function cap is abandoned purely
    because ``budget_bytes`` ran out, ``True`` is appended. Callers
    metering a global ceiling use it to disclose exhaustion instead of
    silently hydrating less; spans abandoned by the per-function cap
    do not signal (they would be dropped under any budget).

    Paths come from the checklist, which is derived from the scanned
    tree, so containment is enforced rather than assumed. Oversized files
    are refused, as are files with a NUL in the first 8 KiB (a cheap
    probe, not a guarantee — a NUL past that window is not caught):
    a minified bundle can
    satisfy a line-count bound while still being huge, and NUL-laden
    text only feeds noise to the pattern detectors downstream.
    """
    folder, name = source_place(target_path, file_path)
    resolved = _safe_join(Path(folder), name)
    if resolved is None or not resolved.is_file():
        return None

    wanted = sorted({
        (int(s), int(e)) for s, e in spans
        if isinstance(s, int) and isinstance(e, int) and s > 0 and e >= s
    })
    if not wanted:
        return None
    last_line = max(e for _, e in wanted)

    try:
        if resolved.stat().st_size > _MAX_HYDRATED_FILE_BYTES:
            logger.debug("skipping oversized file for hydration: %s", file_path)
            return None
        probe = open_regular(resolved, "rb")
        if probe is None:
            return None
        with preserving_stream_error(probe):
            if b"\0" in probe.read(8192):
                logger.debug("skipping binary-looking file: %s", file_path)
                return None

        parts: dict[tuple, list[str]] = {}
        sizes: dict[tuple, int] = {}
        done: dict[tuple, str] = {}
        abandoned: set = set()
        active: set = set()
        nxt = 0
        spent = 0

        fh = open_regular(resolved, "r", encoding="utf-8",
                          errors="replace")
        if fh is None:
            return None
        with preserving_stream_error(fh):
            for lineno, text in enumerate(fh, start=1):
                if lineno > last_line:
                    break

                while nxt < len(wanted) and wanted[nxt][0] <= lineno:
                    span = wanted[nxt]
                    if span[1] >= lineno:
                        active.add(span)
                        parts[span] = []
                        sizes[span] = 0
                    nxt += 1

                if not active:
                    continue

                cost = len(text.encode("utf-8", errors="ignore"))
                # Sorted, not set order: which span survives a tight
                # budget must not depend on hash iteration order.
                for span in sorted(active):
                    over_fn = sizes[span] + cost > _MAX_HYDRATED_FUNCTION_BYTES
                    over_total = spent + cost > budget_bytes
                    if over_fn or over_total:
                        if (over_total and not over_fn
                                and budget_exhausted is not None):
                            budget_exhausted.append(True)
                        # Refund what this span buffered — an abandoned
                        # body retains nothing, so it must not go on
                        # charging the allowance and starving later
                        # spans in the same file.
                        spent -= sizes.pop(span, 0)
                        abandoned.add(span)
                        active.discard(span)
                        parts.pop(span, None)
                        continue
                    parts[span].append(text)
                    sizes[span] += cost
                    spent += cost

                for span in sorted(active):
                    if span[1] <= lineno:
                        active.discard(span)
                        chunks = parts.pop(span, None)
                        sizes.pop(span, None)
                        if chunks:
                            done[span] = "".join(chunks)

        # A span still open at EOF never saw its declared end line, so
        # the body is truncated. For absence detection that is worse
        # than nothing: the check we would report as missing may simply
        # lie in the part we did not read. Drop it.
        for span in tuple(active):
            parts.pop(span, None)
            spent -= sizes.pop(span, 0)
            abandoned.add(span)
    except OSError:
        logger.debug("could not read %s for gap hydration", file_path)
        return None

    return {s: b for s, b in done.items() if b and s not in abandoned}
  
  
def _site_script_handler(
    item: dict[str, Any],
    file_info: dict[str, Any],
    target_path: str,
) -> bool:
    """Whether an interstitial checklist item is a script-per-file
    HANDLER span for site binding (``gap_for_site``).

    Stamp-first: the builder-persisted ``script_handler`` bool is the
    verdict. On a pre-stamp checklist the classification is recomputed
    from source (loudly, once per process) — a mechanical tool HIT is
    confirmed signal, and silently dropping it on old checklists while
    stamped ones bind would make the same sweep's yield depend on
    checklist vintage. When the source is unreachable too, the span
    stays unbound (the landed conservative behavior; compiled-language
    residue always stays unbound — the recompute classifies only
    script-per-file languages).
    """
    stamp = script_handler_stamp(item)
    if stamp is not None:
        return stamp
    language = (file_info.get("language") or "").lower()
    if language not in SCRIPT_PER_FILE_LANGUAGES:
        return False
    line_start = item.get("line_start")
    line_end = item.get("line_end")
    if (not isinstance(line_start, int) or isinstance(line_start, bool)
            or line_start <= 0):
        return False
    if not target_path:
        return False
    global _SITE_STAMP_FALLBACK_LOGGED
    if not _SITE_STAMP_FALLBACK_LOGGED:
        _SITE_STAMP_FALLBACK_LOGGED = True
        logger.info(
            "gap_for_site: checklist items lack the script_handler "
            "stamp (pre-stamp inventory) — recomputing the handler "
            "classification from source",
        )
    resolved = _safe_join(Path(target_path), file_info.get("path") or "")
    if resolved is None:
        return False
    from core.source import read_text_capped, split_lines
    got = read_text_capped(resolved, _MAX_HYDRATED_FILE_BYTES)
    if got is None or got[1]:
        return False
    # \n-model split: the checklist's line numbers count \n only, and
    # str.splitlines() also breaks on plantable bytes (\f, \x85, ...)
    # in this hostile file — one such byte would shift the recomputed
    # span onto substitute lines.
    lines = split_lines(got[0])
    end = line_end if (isinstance(line_end, int)
                       and not isinstance(line_end, bool)
                       and line_end) else line_start
    return _interstitial_is_handler(
        language, "\n".join(lines[line_start - 1:end]))


_SITE_STAMP_FALLBACK_LOGGED = False


def gap_for_site(
    checklist: dict[str, Any],
    file_path: str,
    line: int,
    *,
    priority: int = 1,
) -> dict[str, Any] | None:
    """Build a reviewable gap for the function enclosing ``file_path:line``.

    Mechanical sweeps (Mode-2 checker synthesis, rule replay) report
    *sites* — a file and a line — not functions. The review loop needs
    the enclosing function, in the same shape ``compute_gaps`` emits, or
    downstream consumers that index gaps by ``name`` blow up.

    Returns None when no reviewable checklist function covers the line
    (generated code, a header, a match outside any function body). The
    caller should drop the site: without a function there is no context
    slice to review.
    """
    if not file_path or line <= 0:
        return None

    # Tolerate a malformed checklist rather than raising. This runs in
    # the synthesis second pass, after the main review loop but before
    # the run's state is flushed, so an exception here costs the run its
    # results. Fewer resolved gaps is the correct degradation.
    files = checklist.get("files") if isinstance(checklist, dict) else None
    if not isinstance(files, list):
        return None

    for file_info in files:
        if not isinstance(file_info, dict):
            continue
        if file_info.get("path") != file_path:
            continue

        raw_items = file_info.get("items")
        if raw_items is None:
            raw_items = file_info.get("functions")
        if not isinstance(raw_items, list):
            continue

        target_path = ""
        if isinstance(checklist.get("target_path"), str):
            target_path = checklist["target_path"]
        items = [
            it for it in raw_items
            if isinstance(it, dict)
            # A mechanical sweep HIT landing in top-level code, a
            # macro body, or a global initializer is evidence in hand
            # — dropping the site because of its kind silently
            # discarded confirmed signal. Same rule for a hit inside
            # a script-per-file HANDLER interstitial (stamp-gated):
            # the span is schedulable cold, so a tool hit in it must
            # be bindable too. Compiled-language interstitial residue
            # stays refused.
            and (
                item_is_reviewable(it, language=file_info.get("language", ""), file_path=file_path)
                or (
                    it.get("kind", "") == "interstitial"
                    and _site_script_handler(it, file_info, target_path)
                )
            )
            and it.get("name")
            and isinstance(it.get("line_start"), int)
            and not isinstance(it.get("line_start"), bool)
        ]
        if not items:
            continue

        # Same two-phase resolution as
        # core.orchestration.understand_bridge._find_containing_function,
        # so a site resolves the same way whichever component asks.
        #
        # Strict: smallest containing span wins, so a nested function or
        # closure is attributed to the innermost match rather than to the
        # enclosing definition. Function/method items are preferred over
        # non-function kinds: a single-line global/macro item sitting ON
        # the match line has a smaller span than the enclosing function,
        # and binding to it pinned findings to bare symbols instead of
        # the code that contains the match. A non-function item wins
        # only when NO function/method encloses the line (a hit inside a
        # macro body or a global initializer is still evidence in hand).
        best: dict[str, Any] | None = None
        best_span = None
        best_is_func = False
        for item in items:
            line_start = item["line_start"]
            line_end = item.get("line_end")
            if not isinstance(line_end, int) or isinstance(line_end, bool):
                continue
            if not (line_start <= line <= line_end):
                continue
            is_func = item.get("kind", "") in _REVIEWABLE_KINDS
            if best_is_func and not is_func:
                continue
            span = line_end - line_start
            if (
                (is_func and not best_is_func)
                or best_span is None
                or span < best_span
                or (span == best_span and best is not None and line_start > best["line_start"])
            ):
                best = dict(item)
                best_span = span
                best_is_func = is_func

        # Fallback for inventories that record only the definition line:
        # closest preceding line_start, bounded by the NEXT definition.
        # Function/method items only — inferring a span for a
        # declaration-line symbol would claim every line down to the
        # next definition for an item that has no body, binding sites
        # to the nearest preceding non-function symbol.
        #
        # A trailing definition with no next start has no derivable upper
        # bound here — inventing one either truncates the function (so
        # review and hydration miss its tail) or over-claims lines that
        # belong to nothing. Those sites stay unresolved and are recorded
        # in the unresolved-hits artifact, which is honest rather than
        # quietly wrong.
        if best is None:
            func_items = [
                it for it in items
                if it.get("kind", "") in _REVIEWABLE_KINDS
            ]
            starts = sorted({it["line_start"] for it in func_items})
            preceding = [s for s in starts if s <= line]
            if not preceding:
                logger.debug(
                    "gap_for_site: dropping %s:%d — no enclosing "
                    "function/method item", file_path, line,
                )
                continue
            chosen_start = preceding[-1]
            candidates = [
                it for it in func_items
                if it["line_start"] == chosen_start
                and it.get("line_end") is None
            ]
            later = [s for s in starts if s > chosen_start]
            if not candidates or not later:
                logger.debug(
                    "gap_for_site: dropping %s:%d — no enclosing "
                    "function/method item", file_path, line,
                )
                continue
            best = dict(candidates[0])
            best["line_end"] = later[0] - 1
            best["span_inferred"] = True

        gap = {
            "file": file_path,
            "name": best["name"],
            "line_start": best["line_start"],
            "line_end": best["line_end"],
            "priority": priority,
            "strategies": sorted(strategies_from_item(
                best, file_path,
                target_path=checklist.get("target_path") or None,
            )),
            "is_stale": False,
            "sloc": best["line_end"] - best["line_start"] + 1,
        }
        if best.get("span_inferred"):
            gap["span_inferred"] = True
        return gap

    return None


def load_context_map(out_dir: Path, *, original_record_out=None) -> dict[str, Any] | None:
    """Load context-map.json if present."""
    path = out_dir / "context-map.json"
    if original_record_out is None:
        data = load_json(path, max_bytes=_MAX_CONTEXT_MAP_BYTES)
    else:
        data = load_json(path, max_bytes=_MAX_CONTEXT_MAP_BYTES,
                         original_record_out=original_record_out)
    return data if isinstance(data, dict) else None


def write_gaps(gaps: list[dict[str, Any]], out_dir: Path) -> Path:
    """Write gaps.json to the output directory."""
    path = out_dir / "gaps.json"
    save_json(path, {"gaps": gaps, "count": len(gaps)})
    return path


# ``mark_checked`` was removed under the annotation → journal
# migration. The checklist is no longer mutated during audit runs;
# it's a pure inventory snapshot. LLM review state lives exclusively
# in ``review-journal.jsonl`` (per-run) and
# ``review-journal-index.json`` (project). See the amendment doc
# for the full store-by-store contract.


def _load_current_binary_views(out_dir: Path, target_path: str):
    from .binary_context import find_redb_snapshot, load_redb_binding
    from .binary_view_snapshot import capture_binary_view_snapshot
    try:
        accepted = find_redb_snapshot(out_dir, Path(target_path))
        if accepted is None:
            return None
        path, database = accepted
        read = load_redb_binding(path)
        if read.database is not database:
            return None
        return capture_binary_view_snapshot(read, Path(target_path))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        return None


def _binary_view_hashes(snapshot, checklist: dict) -> dict[str, str]:
    from .binary_review_scope import binary_view_anchor
    from .binary_view_snapshot import BinaryViewSnapshot
    if not isinstance(snapshot, BinaryViewSnapshot):
        return {}
    target = checklist.get("target_path")
    if not isinstance(target, (str, Path)) or Path(target).absolute() != snapshot.module.path:
        return {}
    modules = _current_binary_hashes(checklist, str(snapshot.module.path))
    return {key: anchor for key, identity in snapshot.view_identities(checklist).items()
            if modules.get(key) == (f"bin:{identity.module_sha256}:{identity.address:x}:{identity.size:x}")
            and (anchor := binary_view_anchor(identity)) is not None}


def _current_binary_hashes(checklist: dict | None, target_path: str) -> dict[str, str]:
    """Bind recorded binary inventory anchors to a directly selected module.

    A project/directory is not its selected binary. Missing selection, stale
    inventory or unavailable bytes remain unknown; no path is guessed from an
    opaque binary key. This is byte currency, not extraction or build proof.
    """
    from core.inventory.binary_builder import BINARY_PATH_PREFIX, binary_path_key
    from .binary_review_scope import capture_binary_module
    from .record import binary_item_hash

    files = (checklist or {}).get("files")
    binary_files = [entry for entry in files if isinstance(entry, dict)
                    and isinstance(entry.get("path"), str) and entry["path"].startswith(BINARY_PATH_PREFIX)] \
        if isinstance(files, list) else []
    if not binary_files or not target_path:
        return {}
    module = capture_binary_module(target_path)
    if module is None:
        return {}
    selected = binary_path_key(module.path)
    anchors: dict[str, str] = {}
    for entry in binary_files:
        if entry["path"] != selected or entry.get("sha256") != module.sha256:
            continue
        items = entry.get("items", entry.get("functions", []))
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            name, line = item.get("name"), item.get("line_start", 0)
            if (not isinstance(name, str) or not name
                    or not (line is None or type(line) is int and line == 0)):
                continue
            anchor = binary_item_hash(entry, item)
            if anchor:
                anchors.setdefault(make_function_key(selected, name), anchor)
    return anchors if module.current() else {}


def _build_covered_set(
    records: list[dict[str, Any]],
    target_path: str = "",
    checklist: dict[str, Any] | None = None,
    *, require_c_foundation: bool = False,
    _binary_hashes: dict[str, str] | None = None,
    _binary_view_hashes: dict[str, str] | None = None,
    manual_binary_covered: set[str] | None = None,
) -> set:
    """Build set of file:function keys that have coverage.

    Keys use ``make_function_key`` (file component percent-encoded
    for injectivity) — name collisions (C++ overloads,
    same-named methods of different classes in one file) are
    disambiguated at CONSUMPTION time via _consume_covered_key, which
    suppresses only one same-named item per covered key instead of
    all of them.

    Row authority is TIERED like the journal fold — coverage records
    live in the same target-writable run/project directories, and a
    dropped ``coverage-llm.json`` naming a function used to silence
    its review with no stamp, no verdict and no source evidence:

    * stamped + verified (``coverage_row_provenance`` under the
      record's tool label — see ``core.coverage.journal_mac``) →
      full credit.
    * unstamped / tampered → NO review credit; the function
      resurfaces as a gap. There was previously a tolerant-reader
      escape that kept credit when the row's ``hash`` exactly
      matched the function's CURRENT source hash, but that hash is
      UNKEYED — computable by anything that can read the source — so
      a plant carrying the current hash was indistinguishable from a
      pre-MAC legacy row by construction, and the escape was a
      provenance-free review-suppression channel. Honest unstamped
      rows (pre-MAC legacy, cross-install imports) re-earn on their
      next live review, which stamps — over-review, the safe
      direction.
    * the legacy ``files{...functions{}}`` shape earns NO review
      credit at all: it names functions with no verdict, no hash and
      no stamp (and it credited under ANY non-runtime tool label,
      even ``semgrep``). It keeps its store/report value for other
      consumers; review suppression comes only from
      ``functions_analysed`` rows.
    """
    from core.coverage import journal_mac
    from core.coverage.registry import (
        CATEGORY_LLM,
        CATEGORY_RUNTIME,
        DEPTH_ANALYSED,
        category_of,
        classify,
    )

    current_binary_hashes = (_current_binary_hashes(checklist, target_path)
                             if _binary_hashes is None else _binary_hashes)
    binary_sites: set[tuple[str, str]] = set()
    named_source_keys: set[str] = set()
    files_val = (checklist or {}).get("files")
    for file_info in files_val if isinstance(files_val, list) else []:
        if not isinstance(file_info, dict):
            continue
        fp = file_info.get("path", "")
        if not fp or not isinstance(fp, str):
            continue
        items = file_info.get("items", file_info.get("functions", []))
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            name = item.get("name", "")
            ls = item.get("line_start", 0)
            if isinstance(name, str) and name and item.get("kind") in {"class", "global", "macro"}:
                named_source_keys.add(make_function_key(fp, name))
            if (isinstance(name, str) and name and item.get("address") is not None
                    and not (type(ls) is int and ls > 0)):
                binary_sites.add((fp, name))

    covered = set()
    refused_rows = 0
    stale_binary_rows = 0
    old_c_policy_rows = 0
    legacy_shape_records = 0
    for record in records:
        # Runtime records (coverage-fuzz.json) never fold: a fuzzer
        # REACHING a function is reachability evidence, not a review —
        # folding it here would suppress exactly the functions fuzzing
        # proved live.
        if category_of(record.get("tool", "")) == CATEGORY_RUNTIME:
            continue
        # Legacy coverage-record.json shape (files{...functions{}}):
        # counted for the summary log, never credited (see docstring).
        files = record.get("files")
        if isinstance(files, dict) and files:
            legacy_shape_records += 1
        # Modern per-tool records carry function-level review marks in
        # functions_analysed (operator --mark, coverage-llm.json,
        # coverage-journal.json). Only review-grade labels count:
        # files_examined (whole-file, any depth) and scanned-depth
        # marks (read / understand) must not suppress review gaps.
        tool = record.get("tool", "")
        if classify(tool) != (CATEGORY_LLM, DEPTH_ANALYSED):
            continue
        for fa in record.get("functions_analysed") or []:
            if not isinstance(fa, dict):
                continue
            if fa.get("status") in ("error", "dark"):
                # A review that errored is not coverage — same discipline
                # as import_journal's error/dark-verdict skip. Dark is
                # the unresolved gate-resolution bucket: record-surface
                # credit has NO re-adjudication route (nothing walks a
                # coverage record back into the dark pass), so a dark
                # functions_analysed row must not suppress the gap.
                continue
            if isinstance(fa.get("hash"), str) and fa["hash"].startswith("src:ctx"):
                # Dependency-bound reviews use the journal admission path;
                # existence-only projections cannot establish currentness.
                continue
            file_path = fa.get("file") or ""
            func_name = fa.get("function") or ""
            if not (isinstance(file_path, str) and file_path
                    and isinstance(func_name, str) and func_name):
                continue
            stored_hash = fa.get("hash")
            if (file_path.startswith("binary:") and tool not in {"mark", "annotations"}
                    and (not isinstance(stored_hash, str) or not stored_hash.startswith("bin:inputs3:")
                         or (_binary_view_hashes or {}).get(make_function_key(file_path, func_name))
                            != stored_hash)):
                stale_binary_rows += 1
                continue
            if isinstance(stored_hash, str) and stored_hash.startswith("bin:"):
                expected_hashes = current_binary_hashes if tool in {"mark", "annotations"} else (_binary_view_hashes or {})
                if expected_hashes.get(make_function_key(file_path, func_name)) != stored_hash:
                    stale_binary_rows += 1
                    continue
            binary_review = ((file_path, func_name) in binary_sites
                             and isinstance(fa.get("hash"), str) and fa["hash"].startswith("bin:"))
            if require_c_foundation and not binary_review and tool not in {"mark", "annotations"}:
                from .reference_foundation import foundation_required_for_file
                if foundation_required_for_file(file_path):
                    # Model-review projections lose their delivered inputs.
                    # Retain history, but obtain current-policy credit only
                    # from an independently admitted journal occurrence.
                    old_c_policy_rows += 1
                    continue
            prov = journal_mac.coverage_row_provenance(fa, tool)
            if prov != journal_mac.ROW_VERIFIED:
                # Unverified rows (unstamped or tampered) earn no
                # review credit — there is deliberately no source-hash
                # escape: the span hash is unkeyed, so a plant
                # carrying the current hash is indistinguishable from
                # a pre-MAC legacy row. Re-review, re-stamp.
                refused_rows += 1
                logger.debug(
                    "coverage record %s: refusing review credit for "
                    "%s:%s (%s row)",
                    tool, file_path, func_name, prov,
                )
                continue
            accepted_key = make_function_key(file_path, func_name)
            if accepted_key in named_source_keys:
                # Existence-only rows cannot vouch for a named declaration's
                # current source. Its original journal is verified below.
                continue
            covered.add(accepted_key)
            if (manual_binary_covered is not None and tool in {"mark", "annotations"}
                    and accepted_key in current_binary_hashes):
                manual_binary_covered.add(accepted_key)
    if stale_binary_rows:
        logger.info("coverage records: %d binary review projection(s) lack a matching current module/inventory anchor; review required",
                    stale_binary_rows)
    if old_c_policy_rows:
        logger.info("C reference policy: %d projected model reviews require a current source-bound journal; history retained",
                    old_c_policy_rows)
    if refused_rows or legacy_shape_records:
        logger.warning(
            "coverage records: %d unverified functions_analysed row(s) "
            "refused review credit (unstamped or tampered provenance); "
            "%d legacy files{} record(s) carry no review credit — "
            "affected functions resurface as gaps and will be "
            "re-reviewed, re-stamping as they go (over-review, the "
            "safe direction; on a large pre-migration run dir this "
            "can be a substantial paid re-review)",
            refused_rows, legacy_shape_records,
        )
    return covered


def _consume_covered_key(
    covered: set,
    consumed: dict,
    func_key: str,
    credits: dict | None = None,
    line_start: int = 0,
) -> bool:
    """True when ``func_key`` should be suppressed as already covered.

    One journal/coverage record used to suppress EVERY same-named
    function in the file (overloads / per-class methods share the
    ``file:name`` key). Records don't carry enough to say WHICH one
    was reviewed, so suppress exactly one occurrence per covered key
    and let the rest surface as gaps — over-reviewing an overload
    beats never reviewing it.

    ``credits`` (from the hash-verified journal fold) replaces that
    one-per-key floor with SPAN-BOUND suppression: each credited
    ``line_start`` suppresses exactly the item at that span, and a
    span-less legacy credit (0) acts as a single wildcard. Count-based
    credits were not enough — the checklist lists functions before
    same-named prototypes, so the first-encountered (unreviewed) body
    absorbed its reviewed prototype's credit on every recomputation
    and was never scheduled; a real vulnerability inside such a body
    was missed exactly this way. Keys covered only by coverage
    records (no journal credit) keep the historical one-per-key rule.
    """
    if func_key not in covered:
        return False
    if credits is not None and func_key in credits:
        spans = credits[func_key]
        if line_start and line_start in spans:
            spans.remove(line_start)
            return True
        if 0 in spans:
            spans.remove(0)
            return True
        return False
    seen = consumed.get(func_key, 0)
    consumed[func_key] = seen + 1
    return seen == 0


_ContextReviewSite = tuple[str, str, int]
_ContextReviewBinding = tuple[str, str | None]
_ContextReviewBarrier = tuple[str, frozenset[_ContextReviewBinding]]
_ContextReviewBarriers = dict[tuple[str, str], dict[int, _ContextReviewBarrier]]


def _review_context_binding(entry) -> tuple[bool, _ContextReviewBinding]:
    """Recognise durable input bindings without granting them authority."""
    from .reference_inputs import review_context_digest
    from .binary_context_inputs import binary_context_bound, binary_context_record_digest

    history = getattr(entry, "review_claims", None)
    if binary_context_bound(getattr(entry, "source_hash", None), history):
        snapshot = history.get("binary_inputs") if isinstance(history, dict) else None
        source_hash = getattr(entry, "source_hash", "")
        return True, (source_hash if isinstance(source_hash, str) else "",
                      binary_context_record_digest(snapshot))
    present = isinstance(history, dict) and any(field in history for field in ("source_inputs", "reference_inputs"))
    snapshot = history.get("source_inputs") if isinstance(history, dict) else None
    references = (history["reference_inputs"] if history["reference_inputs"] is not None else {}) if (
        isinstance(history, dict) and "reference_inputs" in history) else None
    source_hash = getattr(entry, "source_hash", "")
    source_hash = source_hash if isinstance(source_hash, str) else ""
    return (present or source_hash.startswith("src:ctx"),
            (source_hash, review_context_digest(snapshot, references) if present else None))


def answered_follow_ups(entries, out_dir: Path) -> dict[_ContextReviewSite, str]:
    """When the first follow-up review of each function of this run started.

    The new context of such a review can be a lead with no source to compare,
    and then its verdict must not serve another run. It still stands in its own.
    """
    from .source_anchor import parse_context_source_anchor
    if not any((parse_context_source_anchor(entry.source_hash) or ("", "", ""))[2] is None for entry in entries):
        return {}
    from .follow_up_resume import first_started
    return first_started(out_dir)


def _review_context_current(entry, target_path: Path | None, source_roots=None,
                            follow_ups: Mapping[_ContextReviewSite, str] = MappingProxyType({})) -> bool:
    """Require portable source/reference dependencies and their tag together.

    ``follow_ups`` is for a run's own journal: a verdict newer than the start
    of its function's follow-up review may name its inputs as incomplete. All
    the inputs that it does name are compared like any others.
    """
    from .review_context_inputs import context_inputs_current
    from .reference_inputs import reference_inputs_current
    from .source_anchor import context_source_anchor_version, parse_context_source_anchor

    from core.coverage.ordinary_commit import has_descriptor, row_admitted
    if has_descriptor(entry) and not row_admitted(entry):
        return False
    bound, (source_hash, digest) = _review_context_binding(entry)
    if not bound:
        return True
    from .binary_context_inputs import binary_context_bound
    if binary_context_bound(source_hash, getattr(entry, "review_claims", None)):
        # A cold row cannot recreate the original live module/view capability.
        return False
    anchor = parse_context_source_anchor(source_hash)
    history = getattr(entry, "review_claims", None)
    if anchor is None or not isinstance(history, dict):
        return False
    snapshot = history.get("source_inputs")
    if anchor[2] is None and isinstance(snapshot, dict) and snapshot.get("complete") is False:
        started = follow_ups.get(_review_context_site(entry))
        if started is None or entry.ts <= started:
            return False
        snapshot = {**snapshot, "complete": True}
    elif digest is None or anchor[2] != digest:
        return False
    version = context_source_anchor_version(source_hash)
    has_references = "reference_inputs" in history
    if has_references != (version == 3):
        return False
    if has_references and not reference_inputs_current(history["reference_inputs"]):
        return False
    if (not isinstance(snapshot, dict) or not isinstance(snapshot.get("sources"), list)
            or snapshot.get("version") != (2 if version == 3 else version)):
        return False
    primary_sources = [row for row in snapshot["sources"]
               if isinstance(row, dict) and row.get("root", "target") == "target" and row.get("file") == entry.file]
    return (len(primary_sources) == 1 and primary_sources[0].get("sha256") == anchor[0]
            and context_inputs_current(snapshot, target_path, source_roots=source_roots)[0]
            and (not has_references or reference_inputs_current(history["reference_inputs"])))


def _review_context_site(entry) -> _ContextReviewSite:
    line = getattr(entry, "line_start", 0)
    return (entry.file, entry.function, line if type(line) is int and line > 0 else 0)


def _review_context_barriers(entries: list) -> _ContextReviewBarriers:
    """Keep trusted context-review floors across both journal sources.

    A newer bound assessment supersedes older input assumptions even when
    its own currentness check fails. Untrusted rows cannot invalidate another
    source. Equal-time conflicting bindings remain ambiguous and earn no credit.
    """
    from core.coverage import journal_mac
    from .journal import is_agent_mark, is_function_grade, is_mechanical_echo

    barriers: _ContextReviewBarriers = {}
    for entry in entries:
        if (not is_function_grade(entry) or is_mechanical_echo(entry)
                or is_agent_mark(entry) or getattr(entry, "edge_callee", None)):
            continue
        bound, binding = _review_context_binding(entry)
        if not bound or journal_mac.entry_provenance(entry) != journal_mac.ROW_VERIFIED:
            continue
        file, function, line = _review_context_site(entry)
        sites = barriers.setdefault((file, function), {})
        previous = sites.get(line)
        if previous is None or entry.ts > previous[0]:
            sites[line] = (entry.ts, frozenset({binding}))
        elif entry.ts == previous[0]:
            sites[line] = (entry.ts, previous[1] | {binding})
    return barriers


def _review_context_preceded(entry, barriers: _ContextReviewBarriers) -> bool:
    """Do not let an older row, including a span-less one, restore credit."""
    file, function, line = _review_context_site(entry)
    bound, binding = _review_context_binding(entry)
    sites = barriers.get((file, function), {})
    applicable = ([sites[site] for site in (line, 0) if site in sites]
                  if line else list(sites.values()))
    for timestamp, bindings in applicable:
        if entry.ts < timestamp:
            return True
        if entry.ts == timestamp and (not bound or len(bindings) != 1 or binding not in bindings):
            return True
    return False


def _fold_journal_into_covered(
    covered: set,
    out_dir: Path | None,
    project_dir: Path | None,
    *,
    target_path: Path | None = None,
    current_spans: dict[str, tuple] | None = None,
    current_raw_ends: dict[str, int | None] | None = None,
    site_raw_ends: dict[str, dict[int, int | None | object]] | None = None,
    binary_hashes: dict[str, str] | None = None,
    binary_view_hashes: dict[str, str] | None = None,
    manual_binary_credits: dict[str, list[int]] | None = None,
    reuse_sink: dict | None = None,
    credits: dict | None = None,
    current_strategies_fn=None,
    current_model: str | None = None,
    own_run_reuse: bool = False,
    domain_ctx: dict | None = None,
    reuse_stats: dict | None = None,
    current_tools: frozenset[str] | None = None,
    source_roots: dict[str, Path] | None = None,
    require_c_foundation: bool = False,
    journal_dirs: list[Path] | None = None,
    strict_source_keys: set[str] | None = None,
    pins: list[str] | None = None,
) -> None:
    """Fold review-journal entries into the covered-function set so
    LLM-reviewed functions suppress gaps mid-run.

    Two sources, both best-effort (never raise):

    * Per-run journal (``out_dir/review-journal.jsonl``) — captures
      this run's own reviews, so mid-run resume after crash or
      context reset skips already-reviewed functions. Folded as-is:
      the source is assumed stable within a single run.
    * Project index (``project_dir/review-journal-index.json``) —
      captures every prior run's most recent review per function,
      so a fresh run doesn't re-review project-durable state.
      **Hash-aware**: an entry only suppresses the gap when its
      journaled ``source_hash`` still matches the function's current
      source (see ``_fold_project_index``). A function that changed
      since its review must be re-reviewed, not silently skipped.

    **Kind-aware**: only FUNCTION-GRADE entries (/audit reviews) fold.
    Finding-grade entries — /agentic's per-finding analyses, stamped
    ``producer="agentic"`` — never suppress a gap and are never
    reuse-imported: analysing one scanner finding in a function is not
    a review of the function. Before the kind gate their fate was
    accidental: hash-verified entries resurfaced via the reuse
    screen's strategy-set mismatch, unverifiable ones silently
    suppressed, and ``--no-verdict-reuse`` flipped everything to
    suppress. They still contribute file-level tool coverage (the
    priority tiers) via the coverage records — deprioritised, never
    skipped.

    Deletion note: this replaces the ``checked_by`` read that was
    removed under Phase 3 and the ``recreate_coverage_from_journal``
    shim that was likewise removed. Without one of these bridges,
    every audit re-reviews everything ever reviewed. The coverage
    store's ``import_journal`` at run completion is the durable
    persistence path — this helper is the mid-run read path.
    """
    # Load both sources before either can award credit. A later context-bound
    # review must not fall back to an older row in the other source when its
    # inputs are no longer current. Keep these exact loaded rows for the fold;
    # a second load would detach the barrier from the rows it governs.
    own_entries: list | None = None
    project_entries: list | None = None
    if out_dir is not None:
        try:
            from .journal import load_entries, require_complete_entries
            own_entries = (require_complete_entries(out_dir)
                           if own_run_reuse and reuse_sink is not None
                           else load_entries(out_dir, fresh=True))
        except Exception as exc:
            from core.coverage.journal import JournalIncomplete
            if isinstance(exc, JournalIncomplete):
                raise
            logger.warning("journal-fold: per-run rows unavailable", exc_info=True)
    if project_dir is not None:
        try:
            from core.coverage.journal import load_index_full
            project_entries = list(load_index_full(project_dir).values())
        except Exception:
            logger.warning("journal-fold: project rows unavailable", exc_info=True)
    if journal_dirs is not None:
        # Coverage may aggregate several run directories. Read all originals
        # before per-site latest collapse so an old mark cannot outvote a
        # newer withdrawal merely because run-directory order changed.
        from .journal import load_entries
        own_entries = [entry for directory in journal_dirs
                       for entry in load_entries(directory, fresh=True)]
    if pins and own_entries is not None:
        own_entries = _without_left_out(own_entries, pins, covered, credits)
    if pins and project_entries is not None:
        project_entries = _without_left_out(project_entries, pins, covered, credits)
    strict = strict_source_keys or set()
    if strict:
        from core.coverage.journal_mac import row_sha256
        candidates = [entry for entry in [*(own_entries or []), *(project_entries or [])]
                      if make_function_key(entry.file, entry.function) in strict]
        named = _latest_review_rows_per_site(candidates)
        latest = {(entry.file, entry.function, entry.line_start): entry for entry in named}
        ambiguous = set()
        for entry in candidates:
            site = (entry.file, entry.function, entry.line_start)
            selected = latest.get(site)
            if (selected is not None and entry.ts == selected.ts
                    and _latest_review_rows_per_site([entry])
                    and row_sha256(entry.to_dict()) != row_sha256(selected.to_dict())):
                ambiguous.add(site)
        # Legacy second-precision timestamps can tie across original runs.
        # Conflicting equal-time rows grant no named credit in either order.
        named = [entry for entry in named
                 if (entry.file, entry.function, entry.line_start) not in ambiguous]
        # No legacy hashless credit for newly reviewable declarations. Keep
        # original MAC/current-source/context checks in _verify_entries_fold.
        named = [entry for entry in named if target_path is not None
                 and (current_spans or {}).get(make_function_key(entry.file, entry.function))
                 and isinstance(entry.source_hash, str) and entry.source_hash]
        if own_entries is not None:
            own_entries = [entry for entry in own_entries
                           if make_function_key(entry.file, entry.function) not in strict] + named
            if project_entries is not None:
                project_entries = [entry for entry in project_entries
                                   if make_function_key(entry.file, entry.function) not in strict]
        elif project_entries is not None:
            project_entries = [entry for entry in project_entries
                               if make_function_key(entry.file, entry.function) not in strict] + named
    context_barriers = _review_context_barriers(
        [*(own_entries or []), *(project_entries or [])])
    # Coverage records only retain an unlocated existence mark. Once a
    # trusted contextual review exists, that lossy projection must defer to
    # the per-occurrence journal fold, including when its inputs went stale.
    # Located sibling reviews are credited independently below.
    for file, function in context_barriers:
        key = make_function_key(file, function)
        covered.discard(key)
        if credits is not None:
            credits.pop(key, None)
        if reuse_sink is not None:
            reuse_sink.pop(key, None)

    if out_dir is not None and own_entries is not None:
        try:
            if own_run_reuse and reuse_sink is not None:
                # Same-run resume: the process died between segments,
                # so the "source is stable within a single run"
                # assumption no longer holds — fold this run's own
                # journal through the same hash verification +
                # eligibility screen as the project index. Verified
                # entries become $0 re-import candidates; drifted
                # entries resurface for a real re-review.
                # Per-SITE latest, not per-key latest: same-named
                # items (macro redefinitions, C++ overloads) journal
                # one entry per line span under a shared
                # file:function key. latest_entries() would collapse
                # them to one arbitrary site, dropping the coverage
                # credit for its siblings and re-buying their reviews
                # on every resume.
                # SPEND-AUTHORIZING read: this fold decides which
                # functions re-import at $0 versus re-review at full
                # price, so a PARTIAL journal load must refuse (raise)
                # rather than silently re-buy every missing verdict —
                # require_complete_entries raises JournalIncomplete
                # with the compaction remedy, and the except arm
                # below re-raises it past the best-effort boundary.
                _verify_entries_fold(
                    covered,
                    _latest_review_rows_per_site(own_entries),
                    target_path=target_path,
                    follow_ups=answered_follow_ups(own_entries, out_dir),
                    source_roots=source_roots,
                    require_c_foundation=require_c_foundation,
                    current_spans=current_spans or {},
                    current_raw_ends=current_raw_ends or {},
                    site_raw_ends=site_raw_ends or {},
                    binary_hashes=binary_hashes or {},
                    binary_view_hashes=binary_view_hashes,
                    manual_binary_credits=manual_binary_credits,
                    reuse_sink=reuse_sink,
                    credits=credits,
                    current_strategies_fn=current_strategies_fn,
                    current_model=current_model,
                    domain_ctx=domain_ctx,
                    source_label="same-run",
                    reuse_stats=reuse_stats,
                    strategy_backfill=_strategy_backfill_from(own_entries),
                    # Slim-tier stubs hydrate from THIS run's sidecar
                    # for the context-staleness relevance diff.
                    sidecar_dir=out_dir,
                    current_tools=current_tools,
                    context_barriers=context_barriers,
                )
            else:
                # Reuse-DISABLED fold (cold-profile --no-verdict-reuse
                # + interrupt + resume, and every mid-run recompute):
                # same MAC-tier + exact-hash verification as the
                # reuse-enabled fold, with reuse_sink=None so no
                # import route exists. Plain set-fold credit here was
                # the one journal suppression surface without a
                # provenance gate: the journal is target-writable
                # during runs, and one planted unstamped "clean" row
                # silently retired the named function from the review
                # queue — the forged-clean-row lever journal_mac
                # exists to stop. Verified rows keep full credit
                # (including hashless historical suppression —
                # span-bound to the recorded site, so a row whose
                # span matches no checklist item re-reviews);
                # unstamped and unverifiable-token rows earn no
                # credit and resurface as gaps; dark /
                # provisional / mechanical-echo / agent-mark rows
                # resurface exactly as before (those screens live in
                # _verify_entries_fold, shared with the verified
                # folds).
                # fresh=True: this fold suppresses re-review on a
                # resume — resume decisions never read the
                # process-local journal load cache. Best-effort load
                # is correct here (unlike the spend-authorizing
                # own-run reuse fold above): a partial load
                # re-reviews, the safe direction.
                _verify_entries_fold(
                    covered,
                    _latest_review_rows_per_site(own_entries),
                    target_path=target_path,
                    follow_ups=answered_follow_ups(own_entries, out_dir),
                    source_roots=source_roots,
                    require_c_foundation=require_c_foundation,
                    current_spans=current_spans or {},
                    current_raw_ends=current_raw_ends or {},
                    site_raw_ends=site_raw_ends or {},
                    binary_hashes=binary_hashes or {},
                    binary_view_hashes=binary_view_hashes,
                    manual_binary_credits=manual_binary_credits,
                    reuse_sink=None,
                    credits=credits,
                    current_strategies_fn=current_strategies_fn,
                    current_model=current_model,
                    domain_ctx=domain_ctx,
                    source_label="reuse-disabled",
                    reuse_stats=reuse_stats,
                    # Slim-tier stubs hydrate from THIS run's sidecar
                    # (import-eligibility only — inert with the sink
                    # disabled, but keeps the call shape identical to
                    # the own-run fold).
                    sidecar_dir=out_dir,
                    current_tools=current_tools,
                    context_barriers=context_barriers,
                )
        except Exception as exc:
            from core.coverage.journal import JournalIncomplete
            if isinstance(exc, JournalIncomplete):
                # The own-run reuse fold authorizes spend: degrading
                # here converts every unloaded verdict into a fresh
                # full-price review. Refuse loudly instead — the
                # operator compacts and resumes.
                raise
            logger.warning(
                "journal-fold: failed to read per-run journal at %s — "
                "gap computation will treat this run's reviews as absent",
                out_dir, exc_info=True,
            )
    if project_dir is not None and project_entries is not None:
        try:
            _fold_project_index(
                covered, project_dir,
                target_path=target_path,
                source_roots=source_roots,
                require_c_foundation=require_c_foundation,
                current_spans=current_spans or {},
                current_raw_ends=current_raw_ends or {},
                site_raw_ends=site_raw_ends or {},
                binary_hashes=binary_hashes or {},
                binary_view_hashes=binary_view_hashes,
                manual_binary_credits=manual_binary_credits,
                reuse_sink=reuse_sink,
                credits=credits,
                current_strategies_fn=current_strategies_fn,
                current_model=current_model,
                domain_ctx=domain_ctx,
                reuse_stats=reuse_stats,
                current_tools=current_tools,
                context_barriers=context_barriers,
                full_entries=project_entries,
            )
        except Exception:
            logger.warning(
                "journal-fold: failed to read project index at %s — "
                "gap computation will treat all prior LLM reviews as absent",
                project_dir, exc_info=True,
            )


def _context_staleness(
    entry,
    key: str,
    domain_ctx: dict,
    current_strategies_fn,
    hydrate_fn=None,
    matched_span: tuple[int, int | None] | None = None,
) -> str | None:
    """AR-7 context-staleness: has the domain model gained knowledge
    this review lacked AND that is relevant to this function?

    Gate order:

    * legacy entry (no ``domain_model_hash``) — never stale. Absence
      of evidence keeps the historical suppression, same as the
      source-hash precedent: resurfacing every pre-gate review at
      once would be a re-review storm on upgrade.
    * canonical current model with matching hash — knowledge state
      unchanged, not stale. A per-run (non-canonical) model's hash
      has no cross-run semantics (amendment §3), so hash equality
      against it never counts as fresh and the relevance diff runs.
    * per-function slice stamp — the whole model changed, but when
      the entry carries a ``domain_slice_hash`` stamp and recomputing
      the SAME per-function prompt slice
      (``domain_ctx["slice_hash_fn"]``, backed by
      ``core.audit.context.domain_slice_hash_for`` — the code path
      the prompt assembly and the journal writer share) reproduces
      it byte-identically, a re-review would be briefed with exactly
      the domain context the prior verdict already saw — not stale.
      The recompute runs at *matched_span* — the span where the
      fold's source-hash verification actually succeeded, which for
      an unchanged function that merely moved is the checklist's
      CURRENT span. Recomputing at the entry's recorded span after
      a move fingerprints whatever code now sits on the OLD lines;
      an empty selection there reproduces an empty-selection stamp
      byte-for-byte and falsely certifies the slice unchanged while
      the real re-review prompt would select new model content.
      Callers that cannot name the verified span pass None and the
      short-circuit is skipped entirely. Strictly reuse-ADDING and
      fail-closed: no stamp, no matched span, a mismatching
      recompute, or a recompute error all fall through to the
      relevance diff below, the exact pre-stamp behaviour. A
      mismatch never blocks reuse by itself — the relevance diff
      still decides, so a model whose prose was merely reworded
      (slice changed, nothing relevant gained) keeps reusing exactly
      as it does today.
    * relevance diff — concepts absent from the entry's
      ``domain_concepts_available`` (and invariants absent from
      ``invariants_available``, via their parent concept) whose
      ``related_strategies`` intersect the function's CURRENT
      strategies mark the entry stale. Unstamped concepts (empty
      ``related_strategies``) intersect nothing — storm-safe: the
      source-hash and strategy-set gates still catch real drift.

    Slim-tier stubs (``journal compact --slim-clean`` offloads the
    snapshot lists to the run sidecar): the relevance diff must see
    the review's REAL snapshot, so an offloaded entry hydrates
    through *hydrate_fn* first — bare empty lists would read as "the
    review lacked every concept" and mass-mark stale (a re-review
    storm). When the lists are needed but cannot be hydrated (no
    sidecar route — project-index rows — or an unresolvable/tampered
    record), the entry reads STALE with an explicit reason: refusing
    the $0 reuse and re-reviewing is the journal's standing safe
    direction, never trusting unverifiable context. Hydration is
    lazy — a matching canonical hash still short-circuits fresh
    without touching the sidecar.
    """
    entry_hash = getattr(entry, "domain_model_hash", None)
    if not entry_hash:
        return None
    cur_hash = domain_ctx["hash"]
    if domain_ctx["canonical"] and (
            cur_hash[:len(entry_hash)] == entry_hash[:len(cur_hash)]):
        return None
    slice_stamp = getattr(entry, "domain_slice_hash", None)
    slice_fn = domain_ctx.get("slice_hash_fn")
    if slice_stamp and callable(slice_fn) and matched_span is not None:
        current_slice: str | None = None
        try:
            current_slice = slice_fn(entry, matched_span)
        except Exception:
            # Fail toward re-review: an unresolvable source span, a
            # renderer error, or a broken model all mean the slice
            # cannot be PROVEN unchanged — fall through to the
            # relevance diff, the pre-stamp behaviour.
            logger.debug(
                "domain slice recompute failed for %s", key,
                exc_info=True,
            )
        # Full-string equality, deliberately not the prefix compare
        # the whole-model hash uses: a truncated or foreign-length
        # stamp must mismatch, never prefix-match its way to reuse.
        if current_slice is not None and current_slice == slice_stamp:
            return None
    current = (
        current_strategies_fn(key, getattr(entry, "line_start", 0) or 0)
        if current_strategies_fn is not None
        else None
    )
    if not current:
        return None                      # can't assess relevance
    cur_set = set(current)
    try:
        from core.coverage.journal_sidecar import entry_context_offloaded
        context_offloaded = entry_context_offloaded(entry)
    except ImportError:
        context_offloaded = False
    if context_offloaded:
        hydrated = hydrate_fn(entry) if hydrate_fn is not None else None
        if hydrated is None:
            return (
                "context offloaded (domain model changed and the "
                "review's snapshot lists are in the run sidecar, "
                "which is unavailable here)"
            )
        entry = hydrated
    concepts_available = set(
        getattr(entry, "domain_concepts_available", None) or [])
    relevant = [
        cid for cid, related in domain_ctx["concepts"].items()
        if cid not in concepts_available and cur_set & set(related)
    ]
    invariants_available = set(
        getattr(entry, "invariants_available", None) or [])
    for inv_id, concept_id in domain_ctx["invariant_concept"].items():
        if inv_id in invariants_available:
            continue
        if cur_set & set(domain_ctx["concepts"].get(concept_id, [])):
            relevant.append(inv_id)
    if relevant:
        sample = ", ".join(sorted(relevant)[:3])
        return f"domain model gained relevant knowledge ({sample})"
    return None


#: Body prefixes a silence-derived clean starts with — a trace a
#: PRE-FIELD row (no ``clean_basis``) can carry of that derivation:
#: the gate-demotion markers the resolver keeps (it prepends nothing
#: to a gate-demoted row), the marker it prepends to a resolved plain
#: suspicious, the retired sarif-clean gate's body, and the in-loop
#: suspicious-demotion gate's body (that gate, the class-blind
#: ancestor of gate resolution, has since been removed, so only legacy
#: rows carry it). Matched at the START of the body only: these are
#: pipeline-written prefixes, while model prose that merely quotes a
#: marker mid-body is a review.
_SILENCE_CLEAN_BODY_PREFIXES = (
    "[gate violation:",
    "[self-contradiction:",
    "[suspicious-resolution:",
    "[sarif-clean gate]",
    "[suspicious-demotion:",
)
#: verdict_reuse.outcome_from_entry's body prefix: a pre-field row that
#: carries it is a reuse RE-JOURNAL, whose original basis (and body,
#: behind the prefix or an index offload marker) is out of sight.
_REUSED_BODY_PREFIX = "[reused:"
_INTEGER_DISPROOF_REVALIDATION_REASON = "integer disproof requires target ABI revalidation"


#: Body prefixes of cleans minted by gates that no longer exist because
#: they read a verdict off the model's prose: the review-time
#: rationale-consistency demotion recorded ``clean`` on a phrase match
#: and stamped this marker. Such a row is journaled ``verdict`` (or
#: pre-field) like a reviewed clean; refused once so the function is
#: re-reviewed — the fresh row never carries the marker. Matched at
#: the start of the body, after any ``[reused:`` re-journal lead.
_RETIRED_PROSE_CLEAN_BODY_PREFIXES = (
    "[rationale-consistency demotion:",
)


#: Origin-run row cache — NOT a module global. ``_verify_entries_fold``
#: creates one dict per fold and passes it down explicitly
#: (``origin_cache``): ``run_path -> (fingerprint, {(file, function,
#: ts): entry})``. The fold is synchronous and eager, so the cache dies
#: with the fold's frame; nested or overlapping folds each own theirs.
#: Within a cache the fingerprint — (name, dev, ino, size, mtime_ns) of
#: every journal shard, the journal loader's own sealed-shard identity —
#: makes the journal indexed at most once per content state (a fold over
#: N stubs of one run indexes it once, not N times) and re-indexed after
#: an append, a rewrite, a replaced file or a new shard. A direct caller
#: that passes no cache gets no retention: one index build per call.
#: Peak memory is the origin journals one fold touches.
#:
#: What is authenticated: the fingerprint only decides WHEN to re-read;
#: the read-back body is accepted only when the origin row's offloaded
#: fields (body, hypotheses, invariants_available,
#: domain_concepts_available) hash to the index stub's MAC-covered
#: pointer. Gate-body eligibility reads the stub's verdict (index
#: row) and that body (its ``[reused:`` leads and marker), so every
#: input is authenticated; a stale or mutated origin can only make the
#: read-back miss (the stub is then reused), never serve other content.


def _origin_journal_fingerprint(run_dir: Path) -> tuple:
    from core.coverage.journal import journal_shard_paths
    fp = []
    for shard in journal_shard_paths(run_dir):
        try:
            st = shard.stat()
        except OSError:
            continue
        fp.append((shard.name, st.st_dev, st.st_ino, st.st_size,
                   st.st_mtime_ns))
    return tuple(fp)


def _origin_run_body(entry, origin_cache: dict | None = None) -> str:
    """Body of a project-index stub, read back from its ORIGIN run.

    The index write boundary offloads clean/dormant bodies >= 512 B to a stub
    with no sidecar route (``journal._slim_index_row``), so a body
    marker is out of sight in the cross-run fold. The producing run
    journal keeps the row whole (or behind its own sidecar); it is
    accepted only when its offloaded fields hash to the stub's
    pointer, so a foreign or edited run dir cannot steer the result.
    ``""`` when the origin run is gone or does not match.

    ``origin_cache`` is the caller's row cache (see the note above);
    ``None`` indexes the origin journal afresh and retains nothing.
    """
    from core.coverage.journal import load_entries
    from core.coverage.journal_sidecar import (
        OFFLOAD_FIELDS, fields_sha256, hydrate_entry, offload_pointer,
    )
    ptr = offload_pointer(entry)
    run_path = getattr(entry, "run_path", None)
    if ptr is None or ptr.get("sidecar") != "" or not run_path:
        return ""
    try:
        run_dir = Path(run_path)
        if not run_dir.is_dir():
            return ""
        fingerprint = _origin_journal_fingerprint(run_dir)
        if not fingerprint:
            return ""
        cached = (origin_cache.get(run_path)
                  if origin_cache is not None else None)
        if cached is None or cached[0] != fingerprint:
            cached = (fingerprint, {
                (e.file, e.function, e.ts): e
                for e in load_entries(run_dir)})
            if origin_cache is not None:
                origin_cache[run_path] = cached
        origin = cached[1].get((entry.file, entry.function, entry.ts))
        if origin is None:
            return ""
        whole = hydrate_entry(run_dir, origin)
        if whole is None:
            return ""
        extracted = {
            f: getattr(whole, f) for f in OFFLOAD_FIELDS
            if getattr(whole, f, None)}
        if fields_sha256(extracted) != ptr.get("sha256"):
            return ""
        return whole.body or ""
    except Exception:  # noqa: BLE001 — run-dir content; reuse fold must not die
        logger.debug("origin-run body read failed", exc_info=True)
        return ""


def _gate_body_revalidation(
    entry, hydrate_fn=None, origin_cache: dict | None = None,
) -> str | None:
    """Revalidate pipeline stamps behind authenticated offloads and reuse leads.

    A source hash cannot renew target-dependent integer proofs. When the
    authenticated body is available, storage layout must not renew them.
    """
    verdict = getattr(entry, "verdict", None)
    if verdict not in {"clean", "suspicious", "dormant"}:
        return None
    body = getattr(entry, "body", "") or ""
    if not body and getattr(entry, "body_offload", None):
        hydrated = hydrate_fn(entry) if hydrate_fn is not None else None
        body = (getattr(hydrated, "body", "") or "") if hydrated else ""
        if not body:
            body = _origin_run_body(entry, origin_cache)
    lead = body
    while lead.startswith(_REUSED_BODY_PREFIX):
        end = lead.find("]")
        if end < 0:
            break
        lead = lead[end + 1:].lstrip()
    from .overflow_demotion import RETIRED_BOUNDS_DEMOTION_PREFIX, SOURCE_OVERFLOW_DISPROOF_PREFIX
    if lead.startswith(SOURCE_OVERFLOW_DISPROOF_PREFIX):
        return _INTEGER_DISPROOF_REVALIDATION_REASON
    if lead.startswith(RETIRED_BOUNDS_DEMOTION_PREFIX):
        return "unbound bounds demotion requires fresh review"
    if verdict == "clean" and lead.startswith(_RETIRED_PROSE_CLEAN_BODY_PREFIXES):
        return (
            "prose-minted clean (retired rationale-consistency gate) "
            "— re-review once"
        )
    return None


def _silence_derived_clean(
    entry, hydrate_fn=None, origin_cache: dict | None = None,
) -> str | None:
    """Why a clean entry may not be imported at $0 on its basis, or
    ``None``.

    First, gate stamps require revalidation whatever the clean's basis:
    retired prose/bounds gates must not survive through cached outcomes,
    and source integer disproofs lack a durable target-ABI binding. These
    stamps are checked behind reuse wrappers and authenticated offloads.

    Stamped rows answer from the structured ``clean_basis``: the
    silence-derived bases and ``unknown`` are refused
    (``core.coverage.journal.CLEAN_BASIS_NOT_REUSABLE``). Pre-field
    rows carry no basis; one is refused (re-review once — the fresh
    row is stamped) when it shows any sign its basis is out of sight
    or silence-derived:

    * a reuse re-journal (``reused`` flag or ``[reused:`` body) — the
      row it imported is hidden behind the prefix;
    * body offloaded and not hydratable;
    * a silence-derived body prefix (``_SILENCE_CLEAN_BODY_PREFIXES``);
    * a dispatch record — such a row's basis cannot be told from a
      resolution or propagation (a model clean decided in a refinement
      round also carries one, via the merged record; re-reviewing it
      once is the accepted cost).

    A pre-field clean with none of these (e.g. a propagated clean that
    kept the caller's own short prose) is imported once per completed
    run; the import carries basis ``unknown`` into its re-journal
    (``outcome_from_entry``), so the next run after that re-journal is
    merged into the project index refuses it. Known limitation: a run
    interrupted before its merge, a resume of it, or concurrent runs
    can each import the same row again — but never launder it into
    ``verdict`` (every import re-journals ``unknown``).
    """
    if getattr(entry, "verdict", None) != "clean":
        return None
    revalidation = _gate_body_revalidation(entry, hydrate_fn, origin_cache)
    if revalidation is not None:
        # Gate proof context is independent of the collector's basis;
        # even a reviewed verdict cannot renew an unbound target ABI.
        return revalidation
    basis = getattr(entry, "clean_basis", None)
    if basis:
        from core.coverage.journal import CLEAN_BASIS_NOT_REUSABLE
        if basis in CLEAN_BASIS_NOT_REUSABLE:
            return f"silence-derived clean ({basis})"
        return None
    body = getattr(entry, "body", "") or ""
    if getattr(entry, "reused", None) or body.startswith(
            _REUSED_BODY_PREFIX):
        return (
            "silence-derived clean? (pre-field reuse re-journal — "
            "original basis unknown)"
        )
    if not body and getattr(entry, "body_offload", None):
        hydrated = hydrate_fn(entry) if hydrate_fn is not None else None
        body = (getattr(hydrated, "body", "") or "") if hydrated else ""
        if not body:
            return (
                "silence-derived clean? (pre-field row, body offloaded "
                "— basis unknown)"
            )
    if body.startswith(_SILENCE_CLEAN_BODY_PREFIXES):
        return "silence-derived clean (pre-field row, gate-resolution body)"
    if getattr(entry, "tools_dispatched", None):
        return (
            "silence-derived clean? (pre-field row carrying a dispatch "
            "record)"
        )
    return None


def _reuse_ineligibility(
    entry,
    key: str,
    *,
    current_strategies_fn,
    current_model: str | None,
    domain_ctx: dict | None = None,
    recorded_strategies: list | None = None,
    hydrate_fn=None,
    matched_span: tuple[int, int | None] | None = None,
    origin_cache: dict | None = None,
) -> str | None:
    """Why a hash-verified prior entry may NOT be imported as a
    reused verdict. ``None`` when it is eligible.

    Keys checked (what the journal actually records):

    * verdict — ``error`` entries never reach here (filtered by the
      fold); everything else (clean/dormant/finding/suspicious) is a
      real verdict and eligible in principle.
    * proof context — marked bounds demotions and target-dependent integer
      disproofs require a fresh review, including suspicious/dormant rows
      and reused or offloaded bodies. Positive findings are not rejected
      as negative proof records.
    * ``context_reduced`` — the prior verdict came from the reduced-
      context timeout retry: lower-confidence by design, so it is
      re-reviewed rather than imported.
    * ``provisional`` — a cadence-tick promotion the producing run
      never finalized (interrupted before the confirming post-loop
      pass): unsettled, so it is re-reviewed rather than imported.
    * ``clean_basis`` — a clean minted from tool SILENCE (gate
      resolution, confidence propagation, or a legacy sarif-clean row) is not
      a review: it is re-reviewed rather than imported, so a producer
      fix also reaches projects whose source never changes. Pre-field
      cleans are screened (:func:`_silence_derived_clean`): traced rows
      refused, traceless ones imported at most once per completed run.
    * model — when THIS run pins an explicit model and the entry
      records one, they must match; a verdict from a different model
      is not this run's verdict. Runs on the default/session model
      cannot compare (no stable name) and skip the check.
    * strategies — the journal records the strategy set the review
      was briefed with; if the CURRENT strategy inference for the
      function differs (new sink reachability, changed metadata, a
      strategy landing), the review context materially changed and
      the entry is re-reviewed. The current inference is resolved at
      the entry's own site (``line_start``) so same-named siblings
      never cross-compare. ``recorded_strategies`` (when not None)
      substitutes for the entry's own record — the fold passes the
      strategy set backfilled from a sibling journal row when the
      entry itself recorded none (corrective re-journal entries; see
      ``_strategy_backfill_from``). Entries without recorded
      strategies and no backfill only match a currently-empty set.
    * domain-model context — when the domain model changed since the
      review AND gained concepts/invariants relevant to this
      function's current strategies (:func:`_context_staleness`),
      the review lacked knowledge that could overturn its verdict.
      Entries stamped with a ``domain_slice_hash`` whose recomputed
      per-function prompt slice is byte-identical short-circuit
      fresh — a whole-model change that never touched what THIS
      function's review prompt contains does not re-buy its verdict.
      The recompute runs at *matched_span* — the span where the
      fold's source-hash verification succeeded — so a moved-but-
      unchanged function is fingerprinted at its CURRENT location,
      never at the stale recorded lines (see
      :func:`_context_staleness`). ``None`` skips the short-circuit.
    """
    from .source_review_only import limited, _limited_reason
    if limited(getattr(entry, "review_claims", None)) or getattr(entry, "clean_basis", None) == "source_review_only":
        return _limited_reason(getattr(entry, "review_claims", None))
    from core.coverage.ordinary_commit import has_descriptor
    if has_descriptor(entry):
        from .ordinary_verdict_reuse import original_fold_selected
        if not original_fold_selected():
            return "ordinary_G_cached_completion_unsupported"
    receipts = getattr(entry, "evidence_tools", None) or []
    from .smt_evidence import is_legacy_guard_model_rule
    if any(is_legacy_guard_model_rule(part.strip())
           for receipt in receipts if isinstance(receipt, str)
           for part in receipt.split("+")):
        return "legacy guard-model receipt requires fresh review"

    if any("smt:check-overflow:literal-call" in receipt for receipt in receipts if isinstance(receipt, str)):
        return "literal caller proof requires full source revalidation"
    if getattr(entry, "verdict", None) in {"suspicious", "dormant"}:
        if any(part.strip().startswith("smt:disproof:")
               for receipt in receipts if isinstance(receipt, str)
               for part in receipt.split("+")):
            return _INTEGER_DISPROOF_REVALIDATION_REASON
        revalidation = _gate_body_revalidation(entry, hydrate_fn, origin_cache)
        if revalidation is not None:
            return revalidation
    if getattr(entry, "verdict", None) == "clean":
        from .smt_evidence import is_diagnostic_smt_rule
        from .overflow_demotion import SOURCE_OVERFLOW_DISPROOF_PREFIX
        # Reclassifying a producer must also invalidate old clean verdicts
        # credited to it. Source hashes and clean_basis alone cannot restore
        # proof authority that the underlying model never established.
        receipts = getattr(entry, "evidence_tools", None) or []
        if any("consistency:guard-presence" in receipt or "consistency:guard-predicate" in receipt
               for receipt in receipts if isinstance(receipt, str)):
            return "predicate consistency receipt requires source revalidation"
        if any(part.strip().startswith("smt:") and is_diagnostic_smt_rule(part.strip())
               for receipt in receipts if isinstance(receipt, str)
               for part in receipt.split("+")):
            return "diagnostic SMT receipt requires fresh review"
        # Prior integer disproofs have no durable target-ABI binding in the
        # journal schema. A source hash alone cannot reauthorize that clean
        # under a different or unknown target layout; require a fresh review.
        receipts = getattr(entry, "evidence_tools", None) or []
        body = getattr(entry, "body", "") or ""
        if any("smt:disproof:" in receipt or "smt:check-overflow" in receipt
               for receipt in receipts if isinstance(receipt, str)) or body.startswith(SOURCE_OVERFLOW_DISPROOF_PREFIX):
            return _INTEGER_DISPROOF_REVALIDATION_REASON
    if getattr(entry, "context_reduced", None):
        return "context_reduced verdict"
    if getattr(entry, "provisional", None):
        # Cadence-tick promotion whose run was interrupted before the
        # confirming post-loop pass — not a settled verdict; the
        # function re-reviews and re-earns.
        return "provisional verdict"
    silence = _silence_derived_clean(entry, hydrate_fn, origin_cache)
    if silence is not None:
        return silence
    entry_model = getattr(entry, "model", None)
    if current_model and entry_model:
        # Compare by bare identity: the journal records the resolved
        # wire name (``anthropic.claude-x``) while the run may pin the
        # route-prefixed override (``bedrock/anthropic.claude-x``) —
        # a raw string compare read that as a model change and
        # re-bought every prior verdict on every run (observed live:
        # 11/66 reused, identical model end to end).
        from core.security.llm_family import bare_model_id
        if bare_model_id(entry_model) != bare_model_id(current_model):
            return f"model changed ({entry_model} → {current_model})"
    if current_strategies_fn is not None:
        # Resolved at the entry's own SITE: same-named items (function
        # + prototype pairs, macro redefinitions) share one key but
        # infer different strategy sets — comparing every entry
        # against the first same-named item mispaired the check by
        # construction and refused valid reuse.
        current = current_strategies_fn(
            key, getattr(entry, "line_start", 0) or 0)
        recorded = (
            recorded_strategies if recorded_strategies is not None
            else (entry.strategies or [])
        )
        if current is not None and (
                frozenset(recorded) != frozenset(current)):
            # Set compare: the journaled order (and any duplicate) of
            # the strategy names is presentation, not review context —
            # only a different SET of strategy classes means the
            # briefing materially changed.
            return "strategy set changed"
    if domain_ctx is not None:
        stale = _context_staleness(
            entry, key, domain_ctx, current_strategies_fn,
            hydrate_fn=hydrate_fn, matched_span=matched_span)
        if stale is not None:
            return stale
    return None


#: Canonical reuse-block reason classes, from the reason strings
#: :func:`_reuse_ineligibility` returns. Keys feed per-reason counts in
#: the fold log line and the run summary (``reuse_stats``).
def _reuse_block_class(reason: str) -> str:
    if reason.startswith("legacy guard-model"):
        return "legacy_guard_model"
    if reason.startswith("unbound bounds demotion"):
        return "unbound_bounds_demotion"
    if reason.startswith("literal caller proof"):
        return "literal_caller"
    if reason.startswith("predicate consistency"):
        return "predicate_consistency"
    if reason.startswith("diagnostic SMT"):
        return "diagnostic_smt"
    if reason.startswith("integer disproof"):
        return "integer_abi_unbound"
    if reason.startswith("context_reduced"):
        return "context_reduced"
    if reason.startswith("provisional"):
        return "provisional"
    if reason.startswith("silence-derived"):
        return "silence_derived_clean"
    if reason.startswith("prose-minted clean"):
        return "retired_prose_clean"
    if reason.startswith("model changed"):
        return "model_changed"
    if reason in ("source_review_only", "knowledge_request_loss"):
        return reason
    if reason == "ordinary_G_cached_completion_unsupported":
        return "completion_unverified"
    if reason.startswith("strategy set"):
        return "strategy_changed"
    if reason.startswith("context offloaded"):
        return "context_offloaded"
    if reason.startswith("heuristic-derived"):
        return "heuristic_derived"
    if reason.startswith(("legacy silence-derived", "resolution tool coverage")):
        return "resolution_stale"
    if reason.startswith("domain model"):
        return "domain_model_context"
    return "other"


#: What the user reads for each class of :func:`_reuse_block_class` and of the
#: checks in the fold.
_REUSE_BLOCK_TEXT = {
    "completion_unverified": "the record of the finished review could not be checked",
    "context_offloaded": "the stored context of the review is not available",
    "context_reduced": "the model had seen only part of the context",
    "dark_unresolved": "the earlier result was left open",
    "diagnostic_smt": "a solver result has to be made again",
    "domain_model_context": "RAPTOR has learned more about this code",
    "heuristic_derived": "the earlier result came from a heuristic",
    "integer_abi_unbound": "an integer result has to be made again",
    "knowledge_request_loss": "the model had asked for information in a form RAPTOR cannot use",
    "legacy_guard_model": "a guard check has to be made again",
    "literal_caller": "a check of the callers has to be made again",
    "model_changed": "another model was used",
    "predicate_consistency": "a comparison of conditions has to be made again",
    "provisional": "the earlier result was not final",
    "reference_foundation": "the language rules shown to the model could not be confirmed",
    "resolution_stale": "a tool result has to be made again",
    "retired_prose_clean": "the earlier clean result came from an outdated check",
    "review_context_inputs": "code shown with the function has changed",
    "silence_derived_clean": "the earlier clean result came only from tools without findings",
    "source_binding": "the reviewed source could not be confirmed",
    "source_review_only": "the function had been reviewed from unparsed source",
    "strategy_changed": "other review questions apply now",
    "unbound_bounds_demotion": "a bounds check has to be made again",
}


def reuse_block_text(blocked: dict[str, int]) -> str:
    """``the model had seen only part of the context: 2, other reason: 1``"""
    return ", ".join(
        f"{_REUSE_BLOCK_TEXT.get(name, 'other reason')}: {count}"
        for name, count in sorted(blocked.items(), key=lambda row: (-row[1], row[0])))


def _strategy_backfill_from(
    entries: Iterable[Any],
) -> Callable[[Any], list | None]:
    """Build a sibling-row strategy lookup for corrective entries.

    Post-loop corrective re-journal writers (final-status corrections,
    deepen re-reviews and the other ``_find_gap_in_checklist``-fed
    commit paths) historically journaled ``strategies: []`` because
    their synthetic gap dicts never carried the field. The corrective
    row is the newest for its site, so the latest-per-site collapse
    hands the FOLD an empty strategy record for a function whose
    actual review was briefed with the full inferred set — and the
    eligibility screen then refuses reuse as ``strategy_changed`` on
    every subsequent run, on unchanged source, forever (observed live
    as a mass strategy_changed re-buy).

    The briefing is not lost: the shadowed sibling row (same file,
    function and site) still records it. This helper indexes every
    populated, function-grade, MAC-verified row per site and returns
    ``lookup(entry) -> list | None`` resolving the latest sibling that
    shares the empty entry's ``run_id`` (corrective rows are written
    seconds after the review they correct, in the same run, on the
    same source snapshot) or its exact ``source_hash``. The backfilled
    set substitutes for the empty record in the strategy comparison
    ONLY — the screen itself stays strict set-equality, so a genuine
    coverage regression (sibling recorded strategies the current
    inference no longer produces) still refuses reuse.

    MAC gate: an unverified sibling row could otherwise steer a
    verified verdict back into $0 reuse, so unstamped/tampered rows
    never backfill.
    """
    from core.coverage import journal_mac

    from .journal import is_function_grade, is_mechanical_echo

    by_site: dict[tuple, list] = {}
    for e in entries:
        if e.verdict == "error" or not is_function_grade(e):
            continue
        if getattr(e, "edge_callee", None):
            continue
        if not (e.strategies or []):
            continue
        # A mechanical echo row is not a briefing: its tag would both
        # poison the backfilled comparison (``post-loop-mechanical``
        # never matches a current inference) and, being the newest
        # row at its site, shadow the real populated sibling.
        if is_mechanical_echo(e):
            continue
        site = (e.file, e.function, getattr(e, "line_start", 0) or 0)
        by_site.setdefault(site, []).append(e)

    def lookup(entry: Any) -> list | None:
        site = (
            entry.file, entry.function,
            getattr(entry, "line_start", 0) or 0,
        )
        candidates = [
            c for c in by_site.get(site, ())
            if (c.run_id and c.run_id == entry.run_id)
            or (c.source_hash and c.source_hash == entry.source_hash)
        ]
        candidates.sort(key=lambda c: c.ts, reverse=True)
        for c in candidates:
            if journal_mac.entry_provenance(c) == journal_mac.ROW_VERIFIED:
                return sorted(c.strategies)
        return None

    return lookup


def _fold_project_index(
    covered: set,
    project_dir: Path,
    *,
    target_path: Path | None,
    current_spans: dict[str, tuple],
    current_raw_ends: dict[str, int | None] | None = None,
    site_raw_ends: dict[str, dict[int, int | None | object]] | None = None,
    binary_hashes: dict[str, str] | None = None,
    binary_view_hashes: dict[str, str] | None = None,
    manual_binary_credits: dict[str, list[int]] | None = None,
    reuse_sink: dict | None = None,
    credits: dict | None = None,
    current_strategies_fn=None,
    current_model: str | None = None,
    domain_ctx: dict | None = None,
    reuse_stats: dict | None = None,
    current_tools: frozenset[str] | None = None,
    context_barriers: _ContextReviewBarriers | None = None,
    full_entries: list | None = None,
    source_roots: dict[str, Path] | None = None,
    require_c_foundation: bool = False,
) -> None:
    """Fold the project journal index into ``covered``, hash-aware.

    A prior-run review only suppresses the gap when its journaled
    ``source_hash`` (SHA-256 short prefix, see ``core.staleness``)
    still matches the hash of the function's CURRENT source at the
    checklist's current span. A mismatch means the function changed
    since it was reviewed — it stays uncovered and resurfaces as a
    gap for re-review.

    Entries that CANNOT be verified keep the pre-hash behaviour
    (covered / suppressed):

    * ``source_hash`` empty — legacy entries and functions whose hash
      computation failed at review time never carried drift evidence;
      treating them as changed would resurface every legacy review at
      once (a full re-review storm) on upgrade, so absence of
      evidence keeps the historical suppression.
    * no ``target_path`` / function absent from the current checklist
      / file unreadable / current hash uncomputable — no current
      source to compare against; without evidence of drift the entry
      stays covered. (A function absent from the checklist produces
      no gap anyway; a deleted file likewise.)

    Hashes are compared on their common prefix so shorter historical
    prefixes still match their full-length recomputation. Files are
    read once each (batched via ``core.staleness.hash_spans``).

    Verdict reuse (``reuse_sink`` is a dict): hash-VERIFIED entries
    are additionally screened by :func:`_reuse_ineligibility`.
    Eligible entries are both folded into ``covered`` AND placed in
    ``reuse_sink`` (key → entry) so the orchestrator imports the
    prior verdict as a $0 outcome for this run. Ineligible-but-
    verified entries (reduced-context verdict, model / strategy /
    domain-model context change) are NOT covered — they resurface
    for a real re-review.
    With ``reuse_sink=None`` (reuse disabled) verified entries keep
    the plain fold behaviour: suppressed, nothing imported.
    Unverifiable entries are never placed in the sink — reuse
    requires positive hash evidence.

    Kind-aware collapse: the index is read through
    ``latest_function_grade_collapse``, not ``load_index`` — the plain
    latest-per-function collapse would let a newer /agentic
    finding-analysis shadow the /audit verdict this fold exists to
    honour (and finding-grade entries never fold; see
    ``_fold_journal_into_covered``).
    """
    from core.coverage.journal import (
        latest_function_grade_collapse,
        load_index_full,
    )

    if full_entries is None:
        full_entries = list(load_index_full(project_dir).values())
    if context_barriers is None:
        context_barriers = _review_context_barriers(full_entries)

    strategy_backfill = None
    if reuse_sink is not None:
        try:
            # Full history, not the per-site collapse: the collapse is
            # exactly what shadows the populated sibling rows the
            # backfill needs (the index stores one row per
            # file:function:model:strategy_hash, so the original
            # review's row survives beside its corrective).
            strategy_backfill = _strategy_backfill_from(full_entries)
        except Exception:
            logger.debug("strategy backfill build failed", exc_info=True)

    _verify_entries_fold(
        covered,
        list(latest_function_grade_collapse(full_entries).values()),
        target_path=target_path,
        source_roots=source_roots,
        require_c_foundation=require_c_foundation,
        current_spans=current_spans,
        current_raw_ends=current_raw_ends,
        site_raw_ends=site_raw_ends,
        binary_hashes=binary_hashes,
        binary_view_hashes=binary_view_hashes,
        manual_binary_credits=manual_binary_credits,
        reuse_sink=reuse_sink,
        credits=credits,
        current_strategies_fn=current_strategies_fn,
        current_model=current_model,
        domain_ctx=domain_ctx,
        source_label="prior-run",
        reuse_stats=reuse_stats,
        strategy_backfill=strategy_backfill,
        current_tools=current_tools,
        context_barriers=context_barriers,
    )


def _latest_review_rows_per_site(entries) -> list:
    """Per-SITE latest collapse over REVIEW-GRADE rows only.

    Per SITE, not per key: same-named items (macro redefinitions,
    C++ overloads) journal one entry per line span under a shared
    file:function key, and a per-key collapse would drop the
    coverage credit for siblings and re-buy their reviews on every
    fold.

    Non-review rows — mechanical echoes, agent-context marks,
    finding-grade entries — never participate in the collapse: they
    are screened again inside ``_verify_entries_fold`` (belt-and-
    braces), but if they entered here a LATER echo at a reviewed
    site would shadow the genuine review out of the fold entirely
    and resurface a properly-reviewed function. Error/dark/
    provisional rows stay in: they are genuine review rows whose
    latest-wins semantics (and downstream screens) are the point.
    """
    from .journal import is_agent_mark, is_function_grade, is_mechanical_echo

    per_site: dict[tuple, Any] = {}
    for e in entries:
        if (not is_function_grade(e) or is_mechanical_echo(e)
                or is_agent_mark(e)):
            continue
        k = (e.file, e.function, e.line_start)
        prev = per_site.get(k)
        if prev is None or e.ts > prev.ts:
            per_site[k] = e
    return list(per_site.values())


def _verify_entries_fold(
    covered: set,
    entries: list,
    *,
    target_path: Path | None,
    current_spans: dict[str, tuple],
    current_raw_ends: dict[str, int | None] | None = None,
    site_raw_ends: dict[str, dict[int, int | None | object]] | None = None,
    binary_hashes: dict[str, str] | None = None,
    binary_view_hashes: dict[str, str] | None = None,
    manual_binary_credits: dict[str, list[int]] | None = None,
    reuse_sink: dict | None,
    credits: dict | None = None,
    current_strategies_fn,
    current_model: str | None,
    source_label: str,
    domain_ctx: dict | None = None,
    reuse_stats: dict | None = None,
    strategy_backfill=None,
    sidecar_dir: Path | None = None,
    current_tools: frozenset[str] | None = None,
    context_barriers: _ContextReviewBarriers | None = None,
    source_roots: dict[str, Path] | None = None,
    require_c_foundation: bool = False,
    follow_ups: Mapping[_ContextReviewSite, str] = MappingProxyType({}),
) -> None:
    """Hash-verify journal *entries* and fold them into ``covered``.

    Shared verification core for the project-index fold (cross-run
    verdict reuse) and the same-run resume fold — both apply identical
    semantics (see ``_fold_project_index``'s docstring): only
    MAC-VERIFIED rows participate at all (unstamped and tampered rows
    resurface as gaps — the span hash is unkeyed, so hash-gated
    credit for them was a provenance-free review-suppression
    channel); for verified rows, hash-uncheckable entries keep
    suppression, hash mismatches resurface as gaps, and verified +
    eligible entries land in ``reuse_sink`` via ``setdefault`` so an
    earlier fold's candidate (the run's own latest verdict) is never
    overwritten by a later one (a prior run's).

    ``source_label`` names the entry source in log lines
    (``same-run`` / ``prior-run``).

    ``dark`` rows (the unresolved gate-resolution bucket) only earn
    coverage credit on the route that also RE-ADJUDICATES them: the
    $0 verdict-reuse import, whose imported outcomes the post-loop
    dark-verification pass walks. Every route that credits without
    importing — reuse disabled, binary rows, hashless rows —
    resurfaces them instead (``dark_unresolved`` in the not-reusable
    split): plain credit would suppress the very re-review that
    settles the row.

    ``reuse_stats`` (optional dict) accumulates ``function key →
    reason class`` for entries the eligibility screens refused
    (``provisional`` is screened before hashing, ``dark_unresolved``
    wherever the row has no import route; ``context_reduced`` /
    ``model_changed`` / ``strategy_changed`` / ``domain_model_context``
    refuse hash-verified entries) so callers can
    surface the split — an aggregate "N not reusable" hides which
    driver mass-fired (observed live: 1,461 re-reviews at one segment
    start with no way to tell strategy churn from legitimate
    reduced-context re-reviews). Keyed per function, not per entry:
    a key refused in both the same-run and the project-index fold is
    re-reviewed once and must count once.

    Finding-grade entries are dropped here as well as at the collapse
    (belt-and-braces): the same-run resume path feeds this fold from
    ``latest_entries`` on a run dir that could carry mixed producers.

    ``strategy_backfill`` (optional, see ``_strategy_backfill_from``)
    resolves the recorded strategy set for entries that journaled
    none — corrective re-journal rows whose writers dropped the
    field — from a verified sibling row, so the eligibility screen
    compares the review's REAL briefing instead of refusing every
    corrected function as ``strategy_changed`` forever.

    ``sidecar_dir`` (optional): the run directory whose
    ``review-journal-bodies.jsonl`` sidecar can hydrate slim-tier
    stubs for the context-staleness relevance diff. The same-run fold
    passes its own out dir; the project-index fold passes None —
    index rows carry no route back to their producing run's sidecar,
    so an offloaded index row whose domain hash drifted refuses reuse
    (``context_offloaded``) and re-reviews, the safe direction.
    """
    from core.coverage import journal_mac

    from .context import fallback_span_end
    from .journal import is_agent_mark, is_function_grade, is_mechanical_echo
    from .source_anchor import SOURCE_ANCHOR_PREFIX, hash_source_spans, parse_source_anchor

    # Fold-local origin-run row cache (see the note above
    # ``_origin_journal_fingerprint``): created here, passed down
    # explicitly, released with this frame.
    origin_cache: dict = {}

    def _hydrate_from_sidecar(entry: Any) -> Any:
        # None on any resolution failure — the staleness gate then
        # refuses reuse (fail toward re-review, never toward
        # trusting unverifiable context).
        if sidecar_dir is None:
            return None
        try:
            from core.coverage.journal_sidecar import hydrate_entry
            return hydrate_entry(sidecar_dir, entry)
        except Exception:  # noqa: BLE001 — sidecar is run-dir content; containment boundary
            logger.debug(
                "journal-fold: sidecar hydration failed", exc_info=True)
            return None

    hydrate_fn = (
        _hydrate_from_sidecar if sidecar_dir is not None else None)

    def _credit(key: str, line_start: int) -> None:
        covered.add(key)
        producer = getattr(entry, "producer", None)
        operator = (producer == "annotations" or
                    producer == "mark" and getattr(entry, "model", None) == "operator")
        if (operator and key in (binary_hashes or {}) and manual_binary_credits is not None):
            manual_binary_credits.setdefault(key, []).append(int(line_start or 0))
        if credits is not None:
            # Span-BOUND credit: the credit belongs to the reviewed
            # site, not to the key. Count-based credits let an
            # unreviewed same-named sibling absorb a reviewed
            # sibling's credit (checklist extraction lists functions
            # before same-named prototypes, so a reviewed 1-line
            # prototype suppressed its unreviewed 169-line body on
            # every recomputation — a real vulnerability was missed
            # that way). 0 = span-less legacy credit (wildcard).
            credits.setdefault(key, []).append(int(line_start or 0))

    tampered = 0
    # Demotions bucketed by entry_provenance_detail reason — the
    # fold's drift telemetry. A mass hash_mismatch fire points at
    # canonicalisation/schema drift or a reduced index copy; the
    # verified-tier legacy buckets show drift being ABSORBED (rows
    # retaining full authority via the generation ladder / raw form)
    # rather than forfeited.
    tampered_reasons: dict[str, int] = {}
    legacy_verified: dict[str, int] = {}
    unstamped_resurfaced = 0
    reuse_blocked: dict[str, int] = {}
    barriers = (context_barriers if context_barriers is not None
                else _review_context_barriers(entries))

    def _log_blocked_split() -> None:
        if not reuse_blocked:
            return
        # Per-reason split, not an aggregate: the drivers have very
        # different operator meaning (context_reduced re-reviews are
        # by design; a strategy_changed mass-fire signals unstable
        # strategy inference inputs; provisional marks an interrupted
        # producer run).
        split = ", ".join(
            f"{cls}={n}" for cls, n in sorted(reuse_blocked.items()))
        logger.info(
            "journal-fold: %d prior %s review(s) not "
            "reusable (%s) — resurfacing for re-review",
            sum(reuse_blocked.values()), source_label, split,
        )

    def _dark_resurface(key: str, why: str) -> None:
        # ``dark`` is the unresolved gate-resolution bucket
        # ("tool-blind, needs concrete verification"): coverage
        # credit is only safe when the row ALSO rides the $0
        # verdict-reuse import, because imported outcomes land in
        # the run's outcome list and the post-loop dark-verification
        # pass re-walks them. On every other route, credit would
        # suppress the very re-review that settles the row — the
        # function rests at "needs concrete verification" forever.
        # Resurface instead (over-review direction, matching error's
        # retry contract), counted into the not-reusable split so the
        # run summary names the driver.
        reuse_blocked["dark_unresolved"] = (
            reuse_blocked.get("dark_unresolved", 0) + 1
        )
        if reuse_stats is not None:
            reuse_stats.setdefault(key, "dark_unresolved")
        logger.debug(
            "journal-fold: %s row is dark with no re-adjudication "
            "route (%s) — resurfacing for re-review", key, why,
        )

    def _context_admitted(entry, key: str) -> bool:
        if _left_out_despite_release(entry, target_path):
            return False
        if (_review_context_preceded(entry, barriers)
                or not _review_context_current(entry, target_path, source_roots, follow_ups)):
            reuse_blocked["review_context_inputs"] = reuse_blocked.get("review_context_inputs", 0) + 1
            if reuse_stats is not None and not left_out_reason(entry):
                reuse_stats.setdefault(key, "review_context_inputs")
            return False
        if require_c_foundation:
            from .reference_foundation import foundation_required_for_file, review_has_current_foundation
            producer = getattr(entry, "producer", None)
            operator_review = ((producer == "mark" and getattr(entry, "model", None) == "operator")
                               or producer == "annotations")
            binary_review = (key in (binary_hashes or {}) and isinstance(entry.source_hash, str)
                             and entry.source_hash.startswith("bin:"))
            if not operator_review and not binary_review and foundation_required_for_file(entry.file):
                # Recompute source-selected reading from the same bound site.
                # An unreadable/stale span cannot fall back to foundation-only
                # cache credit. This does not infer expression types or ABI.
                from .refutation_source import capture_source_identity
                from .source_anchor import parse_source_anchor
                source = read_gap_source({"file": entry.file,
                    "line_start": getattr(entry, "line_start", None),
                    "line_end": getattr(entry, "line_end", None)}, target_path) if target_path is not None else ""
                anchor = parse_source_anchor(entry.source_hash)
                identity = capture_source_identity(target_path, entry.file, excerpt=source,
                    line_start=entry.line_start) if source and target_path is not None else None
                if (identity is None or anchor is None or identity.sha256 != anchor[0]
                        or not review_has_current_foundation(getattr(entry, "review_claims", None),
                                                            source=source, file=entry.file)):
                    reuse_blocked["reference_foundation"] = reuse_blocked.get("reference_foundation", 0) + 1
                    if reuse_stats is not None and not left_out_reason(entry):
                        reuse_stats.setdefault(key, "reference_foundation")
                    return False
        return True

    to_verify: dict[str, list] = {}
    for entry in entries:
        if entry.verdict == "error" or not is_function_grade(entry):
            continue
        if is_mechanical_echo(entry):
            # Post-loop pattern-scan echo rows are cross-layer
            # visibility, never reviews — no fold route may credit
            # or import them. With verdict reuse enabled their
            # ``post-loop-mechanical`` tag already refused reuse at
            # the strategy screen, but the plain-credit routes
            # (reuse disabled, unstamped tier, hashless verified)
            # had no screen and marked never-reviewed functions
            # covered.
            continue
        if is_agent_mark(entry):
            # Review-grade marks are operator-tier (the /annotate
            # authority rule): an agent context's --mark assertion
            # carries no evidence gate, so no fold route may credit
            # or import it. The operator's own mark rows
            # (model="operator", MAC-covered when stamped) keep the
            # full fold behaviour.
            continue
        if getattr(entry, "provisional", None):
            # A cadence-tick promotion the producing run never
            # finalized (interrupted before the confirming post-loop
            # pass). Unsettled in EVERY fold mode: no coverage credit
            # (with verdict reuse off, plain fold credit would
            # silently suppress the very re-review that settles it,
            # leaving the journal's latest row provisional on a
            # COMPLETED resumed run) and no verdict reuse (the
            # eligibility screen refuses it again for entries that
            # reach the sink). The function resurfaces and re-earns.
            # Counted into the not-reusable split (screened BEFORE
            # hashing, unlike the other classes) so the run summary
            # still names the driver.
            _pkey = make_function_key(entry.file, entry.function)
            reuse_blocked["provisional"] = (
                reuse_blocked.get("provisional", 0) + 1
            )
            if reuse_stats is not None:
                reuse_stats.setdefault(_pkey, "provisional")
            logger.debug(
                "journal-fold: %s row is a provisional (unfinalized) "
                "promotion — resurfacing for re-review", _pkey,
            )
            continue
        if getattr(entry, "edge_callee", None):
            # Tier-1 edge entries record an edge-contract review, not
            # a function review: they must neither suppress the
            # caller's function gap nor qualify for function verdict
            # reuse. Their own two-span staleness check lives in
            # edge_review._reviewed_edge_keys.
            continue
        key = make_function_key(entry.file, entry.function)
        # These gates precede every credit path, including verified hashless
        # rows and reuse-disabled folds. The barrier is authority owned by this
        # fold, never optional diagnostic bookkeeping in reuse_stats.
        if not _context_admitted(entry, key):
            continue
        dark_row = entry.verdict == "dark"
        if dark_row and reuse_sink is None:
            # Reuse disabled: no import route exists at all, so no
            # dark row in this fold can earn credit (the same screen
            # the plain fold applies).
            _dark_resurface(key, "verdict reuse disabled")
            continue
        # Row provenance (core.coverage.journal_mac): the journal is
        # target-writable during runs and import-restorable, so a
        # row's authority is gated on its MAC. Verified rows keep
        # full behaviour (hash-gated fold credit and, when eligible,
        # $0 verdict reuse); everything else — unstamped rows AND
        # token-present-but-unverifiable rows (edited content,
        # another install's key, or a newer-schema row this reader's
        # round-trip loses fields from) — earns NO fold credit and
        # resurfaces as a gap. There was previously a tolerant-reader
        # tier that kept fold credit for unverified rows behind the
        # exact source-hash gate, but the span hash is UNKEYED
        # (computable by anything that can read the target tree), so
        # a planted row carrying the current hash was
        # indistinguishable from a pre-MAC legacy row by construction
        # — a provenance-free review-suppression channel. Honest
        # unstamped rows (pre-MAC legacy, cross-install imports, key
        # deletion) re-earn on their next live review, which stamps —
        # over-review, the safe direction, and the same posture the
        # audit-log lane already takes for moved run dirs.
        # Unverifiable-token rows get the SAME treatment as unstamped
        # ones (not worse): the token is strippable, so a lower tier
        # would punish only honest newer-schema rows, not attackers.
        provenance, prov_reason = journal_mac.entry_provenance_detail(entry)
        if provenance == journal_mac.ROW_TAMPERED:
            tampered += 1
            tampered_reasons[prov_reason] = (
                tampered_reasons.get(prov_reason, 0) + 1)
            logger.debug(
                "journal-fold: %s row has a provenance token that "
                "does not verify (%s) — no fold credit, no verdict "
                "reuse; resurfacing for re-review",
                key, prov_reason,
            )
        elif (provenance == journal_mac.ROW_VERIFIED
                and prov_reason != journal_mac.REASON_CURRENT_FORM):
            # Legacy-generation / raw-form verification: SAME
            # authority as the current form — counted so the fold
            # log shows how much of the corpus rides the legacy
            # ladder (drift that is being absorbed, not forfeited).
            legacy_verified[prov_reason] = (
                legacy_verified.get(prov_reason, 0) + 1)
        if provenance != journal_mac.ROW_VERIFIED:
            if dark_row:
                # Keep the dark split visible: an unresolved row
                # resurfaces for the re-adjudication it was always
                # going to need.
                _dark_resurface(key, "unverified rows never credit")
            elif provenance == journal_mac.ROW_UNSTAMPED:
                unstamped_resurfaced += 1
            continue
        # Candidate spans, tried in order — a match on ANY verifies:
        # * the entry's OWN recorded span: same-named items (macro
        #   redefinitions, C++ overloads) live at different spans
        #   under one file:function key, and checking only a
        #   sibling's span from current_spans reads as permanent
        #   false staleness that re-buys the same reviews every fold;
        # * the checklist's CURRENT span: an unchanged function that
        #   merely moved down the file verifies there.
        spans = []
        # Hash windows ride in LOCKSTEP with the candidate spans
        # (same index = same candidate). The normalised span tuples
        # feed the matched-span bookkeeping below; HASHING must cover
        # the window the row's stamp was computed over — a missing
        # line_end means the fallback read window (fallback_span_end),
        # not a single line. Hashing the normalised single line here
        # would make a window-stamped row read as permanent drift
        # (every fold re-buys the same review); stamping the single
        # line was the converse defect (body edits below the header
        # never flipped the hash).
        hash_windows: list[tuple[int, int]] = []
        if getattr(entry, "line_start", None):
            spans.append(
                (entry.line_start, entry.line_end or entry.line_start))
            hash_windows.append(
                (entry.line_start,
                 fallback_span_end(entry.line_start, entry.line_end)))
        cur = current_spans.get(key)
        if cur is not None and cur not in spans:
            spans.append(cur)
            hash_windows.append(
                (cur[0],
                 fallback_span_end(
                     cur[0], (current_raw_ends or {}).get(key, cur[1]))))
        if isinstance(entry.source_hash, str) and entry.source_hash.startswith(SOURCE_ANCHOR_PREFIX):
            if parse_source_anchor(entry.source_hash) is None or target_path is None or not spans:
                reuse_blocked["source_binding"] = reuse_blocked.get("source_binding", 0) + 1
                if reuse_stats is not None and not left_out_reason(entry):
                    reuse_stats.setdefault(key, "source_binding")
                continue
        producer = getattr(entry, "producer", None)
        operator = (producer == "annotations" or
                    producer == "mark" and getattr(entry, "model", None) == "operator")
        if (isinstance(entry.file, str) and entry.file.startswith("binary:") and not operator
                and (not isinstance(entry.source_hash, str)
                     or not entry.source_hash.startswith("bin:inputs3:")
                     or (binary_view_hashes or {}).get(key) != entry.source_hash)):
            continue
        if entry.source_hash and entry.source_hash.startswith("bin:"):
            # Binary items: the hash anchors the BINARY's content +
            # the function's address/size. A rebuilt binary (or a
            # relocated/resized function) mismatches — the review is
            # stale and must NOT suppress the gap. A MISSING current
            # anchor also resurfaces: binary checklists always stamp
            # sha256+address, so its absence means the item vanished
            # from the current inventory (renamed/removed function or
            # unhashable binary) — crediting across that would keep a
            # verdict alive over arbitrary rebuilds.
            producer = getattr(entry, "producer", None)
            operator = (producer == "annotations" or
                        producer == "mark" and getattr(entry, "model", None) == "operator")
            expected = ((binary_hashes if operator else binary_view_hashes) or {}).get(key)
            if dark_row:
                # Binary rows never reach the reuse import below (the
                # branch credits and continues), so a dark binary row
                # has no re-adjudication route even with reuse on.
                _dark_resurface(key, "binary rows never import")
            elif expected is not None and expected == entry.source_hash:
                _credit(key, 0)
            else:
                logger.debug(
                    "journal-fold: %s bin-hash %s — resurfacing "
                    "(verified row, stale/missing anchor)",
                    key, "mismatch" if expected else "anchor missing",
                )
            continue
        if not entry.source_hash and is_generated(entry.file):
            # Older versions reviewed generated assembly without its text.
            reuse_blocked["source_binding"] = reuse_blocked.get("source_binding", 0) + 1
            if reuse_stats is not None and not left_out_reason(entry):
                reuse_stats.setdefault(key, "source_binding")
            continue
        if not entry.source_hash or target_path is None or not spans:
            # No hash evidence to check. The row is VERIFIED (the
            # provenance gate above resurfaced everything else), so
            # it keeps the historical suppression: this install's
            # writer recorded the review; hash computation failed at
            # review time or there is no current source to compare.
            if dark_row:
                # Reuse requires positive hash evidence, so a
                # hashless dark row can never be imported — and
                # without the import there is no dark pass to settle
                # it. Historical suppression is for SETTLED verdicts.
                _dark_resurface(key, "no hash evidence, no import")
            else:
                _credit(key, getattr(entry, "line_start", 0))
            continue
        to_verify.setdefault(entry.file, []).append(
            (entry, key, spans, hash_windows))

    if legacy_verified:
        split = ", ".join(
            f"{reason}={n}" for reason, n in sorted(legacy_verified.items()))
        logger.info(
            "journal-fold: %d row(s) verified under a legacy "
            "canonical form (%s) — full verdict authority retained. "
            "legacy_generation rows are re-stamped at the current "
            "generation by the index merge; raw_form rows keep fold "
            "authority but merge as reduced unstamped index copies "
            "until a skew-free merge (or `raptor-audit journal "
            "reindex <run-dir>`) re-projects them",
            sum(legacy_verified.values()), split,
        )
    if tampered:
        split = ", ".join(
            f"{reason}={n}" for reason, n in sorted(tampered_reasons.items()))
        logger.warning(
            "journal-fold: %d row(s) carried a provenance token that "
            "verifies under NO known canonicalisation generation "
            "(%s: edited content, another install's key, a newer row "
            "schema outside the shipped vocabulary, or an index copy "
            "written by a version-skewed merge that dropped a stamped "
            "field) — no fold credit, no verdict reuse; resurfaced "
            "for re-review. If these are project-index rows whose "
            "run journal still verifies, `raptor-audit journal "
            "reindex <run-dir>` re-projects the verifying copies",
            tampered, split,
        )
    if unstamped_resurfaced:
        logger.info(
            "journal-fold: %d unstamped row(s) resurfaced as gaps "
            "(no provenance token — pre-MAC legacy or cross-install; "
            "affected functions re-earn on their next live review, "
            "which stamps)",
            unstamped_resurfaced,
        )

    if not to_verify:
        _log_blocked_split()
        return

    from core.staleness import hash_spans

    stale = 0
    assert target_path is not None
    for file_path, items in to_verify.items():
        folder, name = source_place(target_path, file_path)
        resolved = _safe_join(Path(folder), name)
        if resolved is None or not resolved.is_file():
            # The reviewed file is GONE (deleted/renamed) or the path
            # doesn't resolve inside the target — that is drift, not
            # verification. Pre-fix these entries folded to covered
            # and their verdicts stood as coverage; compute_drift
            # flags the identical case as drift. Resurface instead.
            stale += len(items)
            # 4-tuples, matching the to_verify append above. A
            # shorter unpack here raised ValueError for ANY missing
            # file, and the fold-level except then aborted the ENTIRE
            # fold — every prior verdict re-bought because one
            # reviewed file was deleted.
            for _entry, key, _spans, _windows in items:
                logger.debug(
                    "journal-fold: %s source missing since %s review "
                    "— resurfacing as gap",
                    key, source_label,
                )
            continue
        flat_spans: list[tuple] = []
        span_counts: list[int] = []
        for _entry, _key, entry_spans, windows in items:
            # windows is index-aligned with entry_spans by
            # construction: hash the WINDOW, report the span.
            span_counts.append(len(entry_spans))
            flat_spans.extend(windows)
        # Two bounded full-file reads per file with bound rows, not per row.
        # Local version stamps guard this read interval; only the digest is
        # persisted, so moving identical source does not invalidate it.
        has_bound_rows = any(parse_source_anchor(item[0].source_hash) is not None for item in items)
        if has_bound_rows:
            all_hashes, source_digest = hash_source_spans(target_path, file_path, flat_spans)
        else:
            all_hashes, source_digest = hash_spans(resolved, flat_spans), None
        hash_idx = 0
        for (entry, key, entry_spans, _windows), n_spans in zip(
                items, span_counts):
            candidates = all_hashes[hash_idx:hash_idx + n_spans]
            hash_idx += n_spans
            stored = entry.source_hash
            bound_parts = parse_source_anchor(stored)
            if bound_parts is not None:
                if source_digest is None or source_digest != bound_parts[0]:
                    stale += 1
                    reuse_blocked["source_binding"] = reuse_blocked.get("source_binding", 0) + 1
                    if reuse_stats is not None and not left_out_reason(entry):
                        reuse_stats.setdefault(key, "source_binding")
                    continue
                stored = bound_parts[1]
            computable = [h for h in candidates if h]
            if not computable:
                # Every candidate span unverifiable: the recorded span
                # no longer exists in the file (out of range) or the
                # file is unreadable. Pre-fix the falsy hash slipped
                # the prefix-compare and the stale verdict was reused
                # as hash-verified at $0. Treat as drift.
                stale += 1
                logger.debug(
                    "journal-fold: %s span unverifiable since %s "
                    "review (hash %s → <none>) — resurfacing as gap",
                    key, source_label, stored,
                )
                continue
            # Exact, full-length compare. The old bidirectional
            # prefix compare (h[:len(stored)] == stored[:len(h)])
            # accepted an attacker-stored 1-char "hash" against ~1/16
            # of real hashes; a short prefix is not drift evidence,
            # it is no evidence.
            matched_span = next(
                (span for span, h in zip(entry_spans, candidates)
                 if h and h == stored),
                None,
            )
            if matched_span is None:
                stale += 1
                logger.debug(
                    "journal-fold: %s changed since %s review "
                    "(hash %s → %s) — resurfacing as gap",
                    key, source_label, stored, computable[0],
                )
                continue
            if not _context_admitted(entry, key):
                continue
            if reuse_sink is not None:
                recorded_strategies = None
                if not (entry.strategies or []) and (
                        strategy_backfill is not None):
                    recorded_strategies = strategy_backfill(entry)
                # The slice recompute must run at the span where the
                # source hash actually VERIFIED: for an unchanged
                # function that merely moved, that is the checklist's
                # current span — recomputing at the recorded span
                # would fingerprint whatever code now occupies the
                # old lines and could reproduce the stamp
                # byte-for-byte (an empty selection matches an
                # empty-selection stamp), falsely certifying the
                # slice unchanged. Whichever candidate verified, hand
                # back the RAW line_end (possibly None) so the
                # recompute mirrors the writer's stamp call — both
                # candidate lists normalise a missing line_end to
                # line_start, which would truncate the fallback read
                # window the stamp was computed over. Recorded-site
                # match: the entry's own raw line_end — but only when
                # it equals the checklist's CURRENT raw line_end at
                # THAT SITE (per site via site_raw_ends: the
                # same-named occurrence owning the key's
                # first-occurrence slot never speaks for the reviewed
                # site). When the two differ — a row stamped over a
                # measured line_end whose current item dropped it, or
                # the reverse — the recompute would certify the stamp
                # window while the re-review prompt reads a different
                # one: a model gaining a concept that selects only in
                # the widened region reproduces the stamp
                # byte-for-byte and reuses a stale verdict. No window
                # agreement (including a site absent from the current
                # checklist or a non-int raw on either side) skips
                # the short-circuit entirely — the relevance diff
                # decides, the pre-stamp behaviour. Current-span
                # match (the moved function): the CHECKLIST's raw
                # line_end via current_raw_ends — recomputing over a
                # single normalised line at the new location selects
                # nothing and reproduces an empty-selection stamp,
                # while the re-review prompt there reads the fallback
                # window over the function's real body.
                verified_span: tuple[int, int | None] | None = matched_span
                if getattr(entry, "line_start", None) and (
                        matched_span == (
                            entry.line_start,
                            entry.line_end or entry.line_start)):
                    entry_raw_end = entry.line_end
                    raw_comparable = entry_raw_end is None or (
                        isinstance(entry_raw_end, int)
                        and not isinstance(entry_raw_end, bool))
                    site_raw_end = (site_raw_ends or {}).get(
                        key, {}).get(entry.line_start, _RAW_END_UNKNOWN)
                    if raw_comparable and site_raw_end == entry_raw_end:
                        verified_span = (entry.line_start, entry.line_end)
                    else:
                        verified_span = None
                elif matched_span == current_spans.get(key):
                    verified_span = (
                        matched_span[0],
                        (current_raw_ends or {}).get(
                            key, matched_span[1]))
                reason = _reuse_ineligibility(
                    entry, key,
                    current_strategies_fn=current_strategies_fn,
                    current_model=current_model,
                    domain_ctx=domain_ctx,
                    recorded_strategies=recorded_strategies,
                    hydrate_fn=hydrate_fn,
                    matched_span=verified_span,
                    origin_cache=origin_cache,
                )
                if reason is not None:
                    cls = _reuse_block_class(reason)
                    reuse_blocked[cls] = reuse_blocked.get(cls, 0) + 1
                    if reuse_stats is not None and not left_out_reason(entry):
                        # Keyed by function so a key refused in BOTH
                        # folds (own journal + project index — normal
                        # for a resumed project run) counts once: it
                        # is re-reviewed once. First refusal wins.
                        reuse_stats.setdefault(key, cls)
                    logger.debug(
                        "journal-fold: %s hash-verified but not "
                        "reusable (%s) — resurfacing for re-review",
                        key, reason,
                    )
                    continue
                # Eligibility can consult current context through callbacks.
                # Recheck delivered code after those callbacks, before either
                # importing the verdict or giving its occurrence credit.
                if not _context_admitted(entry, key):
                    continue
                from core.coverage.ordinary_commit import has_descriptor
                if has_descriptor(entry):
                    from .ordinary_verdict_reuse import capture_original_fold_candidate
                    try:
                        capture_original_fold_candidate(
                            entry, key, target_path, verified_span, current_model,
                            recorded_strategies, domain_ctx, current_tools)
                    except (ValueError, TypeError, AttributeError):
                        logger.debug("journal-fold: original G candidate refused for %s", key, exc_info=True)
                        continue
                reuse_sink.setdefault(key, entry)
                if has_descriptor(entry):
                    # Provisional G candidates keep their genuine review gap.
                    # Only a later original durable import ACK suppresses it.
                    continue
            # Credit the span WHERE VERIFICATION SUCCEEDED: for an
            # unchanged function that merely moved, the current
            # checklist span matched — binding the entry's recorded
            # span would leave the moved item unsuppressed.
            _credit(key, matched_span[0])

    if stale:
        logger.info(
            "journal-fold: %d %s review(s) stale (source "
            "changed) — resurfacing as gaps for re-review",
            stale, source_label,
        )
    _log_blocked_split()


def _build_file_tool_coverage(
    records: list[dict[str, Any]],
) -> dict[str, set]:
    """Map each file to the set of tools that covered it."""
    coverage: dict[str, set] = {}
    for record in records:
        tool = record.get("tool", "unknown")
        # Same null-value tolerance as _build_covered_set.
        for file_path in record.get("files") or {}:
            coverage.setdefault(file_path, set()).add(tool)
        for file_path in record.get("files_examined") or []:
            coverage.setdefault(file_path, set()).add(tool)
    return coverage


def _build_sink_reachability(
    context_map: dict[str, Any] | None,
) -> dict[str, list[str]]:
    """Extract file:name → reachable_sinks from all context map sources.

    Checks entry_points, the sinks array, and sink_discovery transitive_reach
    so that non-entry-point functions that reach dangerous targets are also
    prioritised.
    """
    if not context_map:
        return {}
    result: dict[str, list[str]] = {}

    for ep in context_map.get("entry_points", []):
        sinks = ep.get("reachable_sinks")
        if sinks:
            # Entry points carry either "name" or "function" (the
            # LLM-produced context map uses both spellings); reading
            # one key drops the other spelling's sink reachability.
            key = make_function_key(
                ep.get('file', ''),
                ep.get('name') or ep.get('function') or '')
            result[key] = list(sinks)

    for sink in context_map.get("sinks", []):
        f = sink.get("file", "")
        fn = sink.get("function", "")
        target = sink.get("target", "")
        if f and fn and target:
            key = make_function_key(f, fn)
            result.setdefault(key, [])
            if target not in result[key]:
                result[key].append(target)

    sd = context_map.get("sink_discovery", {})
    for tr in sd.get("transitive_reach", []):
        f = tr.get("file", "")
        fn = tr.get("function", "")
        sinks = tr.get("reachable_sinks", [])
        if f and fn and sinks:
            key = make_function_key(f, fn)
            result.setdefault(key, [])
            for s in sinks:
                if s not in result[key]:
                    result[key].append(s)

    return result




def _derive_entry_points(checklist: dict[str, Any]) -> set:
    """Derive entry points from checklist when no context map is available.

    Uses header_api (C/C++ public API from headers) when present,
    otherwise falls back to visibility-based heuristic.
    """
    header_api_raw = checklist.get("header_api")
    header_api = frozenset(header_api_raw) if header_api_raw else None

    entries = set()
    for file_info in checklist.get("files", []):
        file_path = file_info.get("path", "")
        lang = file_info.get("language", "")
        items = file_info.get("items", file_info.get("functions", []))

        for item in items:
            name = item.get("name", "")
            if not name:
                continue
            if item.get("kind", "") == "interstitial":
                # The visibility fallback below reads "not static" as
                # exported API, but an interstitial span has no
                # linkage at all — deriving an entry point from it let
                # file-scope residue bypass the dead-code demotion via
                # the entry-point tier whenever the kind reached
                # priority computation.
                continue
            metadata = item.get("metadata") or {}
            visibility = metadata.get("visibility", "")

            if lang in ("c", "cpp"):
                if header_api is not None:
                    if name in header_api:
                        entries.add(f"{file_path}:{name}")
                elif visibility != "static":
                    entries.add(f"{file_path}:{name}")
            elif (lang == "go" and name[:1].isupper()) or (lang == "rust" and visibility == "pub"):
                entries.add(f"{file_path}:{name}")

    return entries


_FUZZ_HEAVY_ITERATIONS = 10_000


def _fuzz_info_for(
    fuzz_coverage: dict[str, Any] | None,
    file_path: str,
    function_name: str,
) -> tuple:
    """Return (iterations, crashes) for a function, or (0, 0) if no data."""
    if not fuzz_coverage:
        return (0, 0)
    file_data = fuzz_coverage.get("files", {}).get(file_path, {})
    func_data = file_data.get("functions", {}).get(function_name)
    if not func_data:
        return (0, 0)
    return (func_data.get("iterations", 0), func_data.get("crashes", 0))


def _compute_priority(
    *,
    file_coverage: set,
    reachable_sinks: list[str] | None,
    sloc: int,
    is_entry_point: bool = False,
    item_kind: str = "",
    visibility: str = "",
    binary_absent: bool = False,
    fuzz_iterations: int = 0,
    fuzz_crashes: int = 0,
    parser_shaped: bool = False,
    script_handler: bool = False,
) -> int:
    """Assign priority (lower = higher priority).

    Order: entry points with sinks > entry points > sink-reachable >
    uncovered > partial > stale > fully covered > fuzz-heavy > dead.

    Fuzz coverage deprioritizes but never skips: a function with many
    iterations and zero crashes has been exercised by a harness already,
    so the LLM should focus elsewhere first. Functions with crashes get
    NO deprioritization — they're interesting.

    ``parser_shaped`` functions share the entry-point tier regardless
    of visibility: the entry-point heuristic keys on non-static /
    header-API membership, so the ``static`` decode workhorse that
    actually walks the untrusted bytes used to compete on SLOC alone
    while its thin exported siblings claimed the file's review slots.

    ``script_handler`` marks an interstitial item that compute_gaps'
    language + content gate classified as script-per-file handler
    code: it competes on the normal tiers instead of the dead-code
    demotion.
    """
    if is_entry_point:
        # ``sloc`` 0 means UNMEASURED (no line_end in the checklist),
        # not trivial — an unknown-span entry point keeps the top
        # tier, same falsy-zero guard as the trivial check below.
        if sloc and sloc <= _SMALL_ENTRY_SLOC:
            return PRIORITY_NO_TOOL_COVERAGE
        return PRIORITY_ENTRY_POINT

    # Dead-code demotion BEFORE the size/sink promotions: the binary
    # oracle's ``absent`` verdict (function compiled out) and the
    # extractor's interstitial residue are dead regardless of how
    # large the body is or what sinks it lexically mentions — the
    # large-sloc arm used to hand oracle-absent functions the TOP
    # tier.
    #
    # The interstitial arm is language-conditional in both directions:
    # for compiled/object languages the file-scope residue really is
    # declarations-and-braces glue — the demotion is earned, and
    # lifting it would re-buy full review slots on items with nothing
    # to review. For script-per-file languages the top-level span IS
    # the request handler (``script_handler``, set by compute_gaps'
    # content gate), and a blanket demotion wrote off the code the
    # requests actually execute.
    if binary_absent or (item_kind == "interstitial" and not script_handler):
        return PRIORITY_DEAD_CODE

    if sloc >= _LARGE_SLOC:
        return PRIORITY_ENTRY_POINT

    if parser_shaped and sloc > _SMALL_ENTRY_SLOC:
        return PRIORITY_ENTRY_POINT

    if reachable_sinks:
        return PRIORITY_NO_TOOL_COVERAGE

    if not file_coverage:
        base = PRIORITY_NO_TOOL_COVERAGE
    elif len(file_coverage) < 2:
        base = PRIORITY_PARTIAL_TOOL_COVERAGE
    else:
        base = PRIORITY_FULLY_COVERED

    if sloc and sloc <= _TRIVIAL_SLOC:
        base = max(base, PRIORITY_FULLY_COVERED)

    if (
        fuzz_iterations >= _FUZZ_HEAVY_ITERATIONS
        and fuzz_crashes == 0
    ):
        base = max(base, PRIORITY_FULLY_COVERED)

    return base
