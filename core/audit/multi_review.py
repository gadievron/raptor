"""Multi-model review for /audit — consensus, adversarial, cross-model.

Bridges core.audit into core.llm.multi_model.dispatch. Three patterns:

1. Self-consistency: same model N times, majority vote on status.
2. Cross-model: different models review same function, merge verdicts.
3. Adversarial: after finding/suspicious, a ConditionalReviewer tries
   to refute the hypothesis.

All three go through run_multi_model() with an AuditVerdictAdapter
that merges per-function review results.

Reuse contract: The adapter, reviewer, and task factory are independent
of skill-vs-orchestrator execution. Both the CLI multi-review subcommand
and the future Python orchestrator call run_audit_multi_review().
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from core.llm.multi_model.adapters import BaseVerdictAdapter
from core.llm.multi_model.dispatch import run_multi_model
from core.schema_constants import POSITIVE_STATUSES

if TYPE_CHECKING is True:
    from core.audit.original_panel_handoff import _PanelTaskCleanup
    from core.llm.multi_model.types import (
        CostGate,
        ModelHandle,
        MultiModelResult,
    )
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# Status → normalized verdict for the multi-model substrate
_STATUS_TO_VERDICT = {
    "finding": "positive",
    "suspicious": "positive",
    "clean": "negative",
    "error": "unknown",
    "dormant": "inconclusive",
}


@dataclass(frozen=True)
class AuditModelHandle:
    """Wraps a model name to satisfy ModelHandle protocol."""
    model_name: str
    real_model: str = ""
    slot: int | None = None

    @property
    def effective_model(self) -> str:
        return self.real_model or self.model_name


class AuditVerdictAdapter(BaseVerdictAdapter):
    """Audit's verdict adapter on the shared BaseVerdictAdapter.

    Each model produces a list of single-item results:
        [{file, function, status, hypothesis, evidence, body}]

    The substrate base provides merge() and correlate() (with the
    distinct-model gate the hand-rolled copy lacked: one model
    answering twice no longer masquerades as a multi-model panel).
    Audit keeps only its POLICY pieces:

    - item_id / normalize_verdict (audit's status vocabulary);
    - the calibrated select_primary — per-model per-decision-class
      reliability weights + /validate priors when a scorecard store
      is supplied (see ``core.audit.calibrated_merge``), the legacy
      prefer-positive rule otherwise. Every merged item carries
      ``merge_decision`` telemetry naming which path decided it.
    - extract_analysis_record: audit consumers (reasoning divergence,
      the journal) read full per-model records, not the base's
      truncated summary.

    merge() wraps the base only to (a) skip malformed items instead of
    sinking the panel and (b) annotate ``_model`` for the calibrated
    estimator; the fold itself is inherited.
    """

    def __init__(
        self,
        *,
        scorecard: Any = None,
        priors_by_class: dict[str, Any] | None = None,
    ) -> None:
        self._scorecard = scorecard
        self._priors_by_class = priors_by_class

    def item_id(self, item: dict[str, Any]) -> str:
        file = item.get("file", "")
        function = item.get("function", "")
        if not file or not function:
            msg = f"item missing file/function: {item}"
            raise ValueError(msg)
        return f"{file}:{function}"

    def normalize_verdict(self, item: dict[str, Any]) -> str:
        status = item.get("status", "")
        return _STATUS_TO_VERDICT.get(status, "unknown")

    def select_primary(
        self, model_results: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Pick the panel's primary verdict.

        Calibrated path first (when a scorecard store is wired and the
        panel carries enough signal); legacy prefer-positive rule
        otherwise: keep finding > suspicious > clean, and with 3+
        responsive models a single dissenting "finding" against
        majority "clean" is downgraded to "suspicious".

        Error results never vote: they are excluded from both the
        calibrated posterior and the lone-dissent denominator (one
        finding plus two content-filter errors is not a dissent — no
        model disagreed).
        """
        live = [r for r in model_results if r.get("status") != "error"]
        pool = live or model_results

        if self._scorecard is not None and len(live) >= 2:
            try:
                from core.audit.calibrated_merge import calibrated_decision
                decision = calibrated_decision(
                    live,
                    scorecard=self._scorecard,
                    priors_by_class=self._priors_by_class,
                )
            except Exception:
                logger.debug("calibrated merge failed — falling back "
                             "to prefer-positive", exc_info=True)
                decision = None
            if decision is not None:
                primary = decision.primary
                primary["merge_decision"] = decision.telemetry
                return primary

        priority = {"finding": 0, "suspicious": 1, "dormant": 2,
                    "clean": 3, "error": 4}
        best = min(
            pool,
            key=lambda r: priority.get(r.get("status", ""), 99),
        )
        if (
            len(live) >= 3
            and best.get("status") == "finding"
        ):
            finding_count = sum(
                1 for r in live if r.get("status") == "finding"
            )
            if finding_count == 1:
                best = {**best, "status": "suspicious"}
        best = {**best}
        best["merge_decision"] = {
            "method": "prefer_positive",
            "fallback_reason": (
                "no_scorecard" if self._scorecard is None
                else "cold_start_or_tie"
            ),
        }
        return best

    def extract_analysis_record(
        self, result: dict[str, Any], model_name: str,
    ) -> dict[str, Any]:
        """Full per-model record (audit consumers read ``body``,
        ``hypothesis``, ``evidence_tool`` — not just the base's
        truncated verdict summary)."""
        record = {
            "model": model_name,
            **{k: v for k, v in result.items() if k != "_model"},
        }
        # The base correlate reads the normalized ``verdict`` and
        # surfaces minority reasoning via the ``reasoning`` key; audit
        # review results carry ``status`` and ``body`` instead — add
        # both aliases so agreement/insight extraction works.
        record.setdefault("verdict", self.normalize_verdict(result))
        record.setdefault("reasoning", result.get("body", ""))
        return record

    def merge(
        self, per_model_results: dict[str, list[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        """Inherited fold with audit pre/post-processing.

        Pre: drop malformed items (missing file/function) instead of
        crashing the panel, and annotate ``_model`` so the calibrated
        estimator can look up per-model reliability inside
        select_primary. Post: strip the annotation from the primary.
        """
        cleaned: dict[str, list[dict[str, Any]]] = {}
        for model_name, results in per_model_results.items():
            keep = []
            for item in results:
                try:
                    self.item_id(item)
                except (ValueError, KeyError):
                    continue
                keep.append({**item, "_model": model_name})
            cleaned[model_name] = keep
        merged = super().merge(cleaned)
        for item in merged:
            item.pop("_model", None)
        return merged


@dataclass(slots=True)
class OriginalSelfConsistencyAdapter(AuditVerdictAdapter):
    """Two original slots of one model do not imply model diversity."""
    _source_model: str

    def __post_init__(self):
        self._scorecard = None
        self._priors_by_class = None

    def correlate(self, merged, per_model_results):
        value = AuditVerdictAdapter.correlate(self,merged,per_model_results)
        signals = value['confidence_signals']
        for key in signals:
            signals[key] = 'single_model'
        value['summary'].update(agreed=0,disputed=0,mixed=0,single_model=len(signals),models=[self._source_model])
        value['self_consistency'] = {'model':self._source_model,'slots':list(per_model_results)}
        return value


class AdversarialReviewer:
    """ConditionalReviewer that challenges positive verdicts.

    Only fires on items classified as 'disputed' or status=finding/suspicious.
    The review function is supplied by the consumer (it makes an LLM call
    asking the model to REFUTE the hypothesis).

    Reuse: both the CLI multi-review and the orchestrator supply their own
    refute_fn — this class handles the gating and item-filtering logic.
    """

    name: str = "audit_adversarial"
    cutoff_ratio: float = 0.85

    def __init__(
        self,
        refute_fn: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        cutoff_ratio: float = 0.85,
    ) -> None:
        self._refute_fn = refute_fn
        self.cutoff_ratio = cutoff_ratio

    def should_review(self, item: dict[str, Any]) -> bool:
        status = item.get("status", "")
        return status in POSITIVE_STATUSES

    def review(
        self, merged_items: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Run refutation on each item. Annotate with adversarial_review."""
        results = []
        for item in merged_items:
            if not self.should_review(item):
                results.append(item)
                continue
            try:
                refutation = self._refute_fn(item)
            except Exception as exc:  # noqa: BLE001 — one failed refutation must not sink the panel
                logger.warning(
                    "adversarial review failed for %s:%s: %s",
                    item.get("file"), item.get("function"), exc,
                )
                refutation = {"refuted": False, "reason": f"error: {exc}"}

            from .claim_verification import unverified_critique

            refutation = unverified_critique(refutation)
            annotated = {**item, "adversarial_review": refutation}
            if refutation.get("needs_evidence"):
                # Route to dark verification: the refuter says the
                # question cannot be settled by reading — the dark
                # pass executes a concrete witness later.
                annotated["adversarial_needs_evidence"] = True
            results.append(annotated)
        return results


def build_task_factory(
    context_fn: Callable[[str, str], dict[str, Any]],
    review_fn: Callable[..., dict[str, Any]],
    file_path: str,
    function_name: str,
    original_panel_session=None,
) -> Callable[[ModelHandle], list[dict[str, Any]]]:
    """Build a task closure for run_multi_model.

    Args:
        context_fn: (file, function) -> context dict. Thread-safe read.
        review_fn: (context, model_name) -> review result dict. Makes LLM call.
        file_path: File being reviewed.
        function_name: Function being reviewed.

    Returns:
        A task function suitable for run_multi_model's first arg.
    """
    context = context_fn(file_path, function_name)

    lifetime_cleanup: _PanelTaskCleanup | None = None
    if original_panel_session is not None:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        lifetime_cleanup=_PANEL_LOOKUP_BINDING[2]('original_panel_task_cleanup')(original_panel_session)
    def task(model: ModelHandle) -> list[dict[str, Any]]:
        started_record=None
        try:
            if original_panel_session is not None:
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING,_original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                started_record=_PANEL_LOOKUP_BINDING[2]('start_original_panel_task')(original_panel_session,model)
            if original_panel_session is not None:
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                effective = _PANEL_LOOKUP_BINDING[2]('original_panel_handle_model')(original_panel_session,model)
            else:
                effective = getattr(model,'effective_model',model.model_name)
            result = (review_fn(context,effective,_original_handle=model)
                if original_panel_session is not None else review_fn(context,effective))
            merged = {"file": file_path, "function": function_name}
            merged.update(result)
            if original_panel_session is not None:
                from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
                if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
                    raise ValueError('original_panel_lookup_binding_changed')
                _PANEL_LOOKUP_BINDING[2]('bind_original_task_copy')(original_panel_session, model, result, merged)
            return [merged]

        finally:
            if original_panel_session is not None and lifetime_cleanup is not None:
                # Definition-retained C storage and original START record:
                # a changed admission/helper binding cannot suppress cleanup.
                lock,states,pins,variable,getframe,exception,codes,namespace,key_type,protected_types,physical_cleanup,failed_start_cleanup=lifetime_cleanup
                primary=exception()
                removed: list[object] = []
                try:
                    current=getframe()
                    key=variable.get()
                    with lock:
                        maps_ok=(type(states) is dict and type(pins) is dict
                            and len(states)<=4096 and len(pins)<=4096
                            and all(type(identity) is int for identity in dict.keys(states))
                            and all(type(identity) is int for identity in dict.keys(pins)))
                        live=dict.get(states,id(key)) if maps_ok else None
                        pin=dict.get(pins,id(key)) if maps_ok else None
                        removed.extend((live,pin))
                        original=started_record
                        # A real original task can refuse START. FINALLY still records actual physical
                        # exit from the independent pre-enqueue pin and original WorkItem frame. This
                        # is poisoned/revoked cleanup DATA, never a synthetic successful START.
                        parent=None
                        worker_frame=None
                        if original is None and maps_ok and type(pin) is tuple and len(pin)==3:
                            getdict,workitem_type,workitem_dictionary,workitem_code,future_type,future_dictionary,condition_type,condition_dictionary,lock_type,weak_reference,worker_context=failed_start_cleanup
                            parent=current.f_back
                            worker_frame=None
                            if worker_context is not None:
                                worker_frame=parent
                                parent=worker_frame.f_back if worker_frame is not None else None
                                if (worker_frame is None or worker_frame.f_code is not worker_context[2]
                                        or worker_frame.f_globals is not worker_context[3]
                                        or parent is None or parent.f_code is not workitem_code
                                        or type(worker_frame.f_locals.get('self')) is not worker_context[0]
                                        or parent.f_locals.get('ctx') is not worker_frame.f_locals.get('self')):
                                    parent=None
                            fixed=pin[1]
                            if (pin[0] is key and type(key) is key_type and type(fixed) is tuple and len(fixed)==17
                                    and fixed[0] is original_panel_session and fixed[6] is model
                                    and current.f_code in codes and current.f_globals is namespace
                                    and parent is not None and parent.f_code is workitem_code):
                                workitem=parent.f_locals.get('self')
                                if type(workitem) is workitem_type:
                                    workraw=getdict(workitem_dictionary,workitem,workitem_type)
                                    if (type(workraw) is dict and len(workraw)<=32
                                            and frozenset(map(id,map(type,dict.keys(workraw)))).issubset((id(str),))):
                                        function=arguments=keywords=None
                                        future=dict.get(workraw,'future')
                                        if worker_context is None:
                                            function=dict.get(workraw,'fn');arguments=dict.get(workraw,'args');keywords=dict.get(workraw,'kwargs')
                                        elif worker_frame is not None:
                                            task_value: object = dict.get(workraw,'task')
                                            worker=worker_frame.f_locals.get('self')
                                            worker_raw=getdict(worker_context[1],worker,worker_context[0])
                                            if (type(worker_raw) is dict and len(worker_raw)<=32
                                                    and frozenset(map(id,map(type,dict.keys(worker_raw)))).issubset((id(str),))):
                                                worker_initargs: object = dict.get(worker_raw,'initargs')
                                                frame_task: object = worker_frame.f_locals.get('task')
                                                if (dict.get(worker_raw,'initializer') is None
                                                        and type(worker_initargs) is tuple and len(worker_initargs)==0
                                                        and type(task_value) is tuple and len(task_value)==3
                                                        and frame_task is task_value
                                                        and worker_frame.f_locals.get('fn') is task_value[0]
                                                        and worker_frame.f_locals.get('args') is task_value[1]
                                                        and worker_frame.f_locals.get('kwargs') is task_value[2]):
                                                    function,arguments,keywords=task_value
                                        if (function is fixed[8]
                                                and type(arguments) is tuple and len(arguments)==2
                                                and arguments[0] is fixed[5] and arguments[1] is model
                                                and type(keywords) is dict and not keywords
                                                and type(future) is future_type):
                                            future_raw=getdict(future_dictionary,future,future_type)
                                            if (type(future_raw) is dict and len(future_raw)<=32
                                                    and frozenset(map(id,map(type,dict.keys(future_raw)))).issubset((id(str),))):
                                                condition=dict.get(future_raw,'_condition')
                                                if type(condition) is condition_type:
                                                    condition_raw=getdict(condition_dictionary,condition,condition_type)
                                                    if (type(condition_raw) is dict and len(condition_raw)<=32
                                                            and frozenset(map(id,map(type,dict.keys(condition_raw)))).issubset((id(str),))):
                                                        condition_lock=dict.get(condition_raw,'_lock')
                                                        if type(condition_lock) is lock_type:
                                                            metadata=(future,condition,condition_lock,future_raw)
                                                            original=(key,fixed,(future,id(current),
                                                                (weak_reference(workitem),id(parent)),False,None,True,True,metadata))
                        del parent
                        del worker_frame
                        if (maps_ok and type(original) is tuple and len(original)==3
                                and original[0] is key and type(key) is key_type
                                and type(original[1]) is tuple and len(original[1])==17
                                and type(original[2]) is tuple and len(original[2])==8
                                and current.f_code in codes and current.f_globals is namespace):
                            fixed,initial=original[1],original[2]
                            if (fixed[0] is original_panel_session and fixed[6] is model
                                    and type(initial[1]) is int and initial[1]==id(current)):
                                valid=(type(pin) is tuple and len(pin)==3 and pin[0] is key
                                    and pin[1] is fixed and type(pin[2]) is tuple and len(pin[2])==8
                                    and pin[2][0] is initial[0] and pin[2][1] is initial[1]
                                    and pin[2][2] is initial[2] and pin[2][7] is initial[7]
                                    and type(pin[2][3]) is bool and type(pin[2][5]) is bool
                                    and type(pin[2][6]) is bool)
                                state=pin[2] if valid else initial  # type: Any  # type: ignore[index]  # Original tuple/physical_valid guards retain opaque slot shape.
                                poisoned=(not valid or live is not pin or state[5] is True)
                                revoked=(not valid or state[6] is True)
                                updated=(key,fixed,(initial[0],initial[1],initial[2],True,state[4],
                                    poisoned,revoked,initial[7]))
                                dict.__setitem__(states,id(key),updated)
                                dict.__setitem__(pins,id(key),updated)
                    # Inline original cleanup. Caller supplies retained tuple physical_cleanup
                    # and original_panel_session; no live module helper/lookup is invoked.
                    lock,states,pins,children,child_pins,quiet_children,quiet_sessions,lifetime_index,physical_lock_type,physical_setters=physical_cleanup
                    removed_physical: list[object] = []
                    with lock:
                        physical_namespaces=(states,pins,children,child_pins,quiet_children,quiet_sessions)
                        physical_maps_ok=all(type(mapping) is dict and len(mapping)<=4096
                            and all(type(k) is int for k in dict.keys(mapping)) for mapping in physical_namespaces)
                        physical_index_ok=(type(lifetime_index) is dict and len(lifetime_index)<=4096
                            and all(type(k) is tuple and len(k)==4 and type(k[0]) is int
                                and type(k[1]) is str and type(k[2]) is str and type(k[3]) is int
                                for k in dict.keys(lifetime_index)))
                        physical_parent=dict.get(pins,id(original_panel_session)) if physical_maps_ok else None  # type: Any
                        physical_live=dict.get(states,id(original_panel_session)) if physical_maps_ok else None
                        physical_snapshot=[]  # type: list[Any]
                        physical_valid=(physical_maps_ok and physical_index_ok and type(physical_parent) is tuple and len(physical_parent)==3
                            and physical_parent is physical_live and physical_parent[0] is original_panel_session
                            and type(physical_parent[1]) is tuple and len(physical_parent[1])==4
                            and type(physical_parent[1][2]) is tuple and len(physical_parent[1][2])==3
                            and type(physical_parent[1][2][0]) is str and type(physical_parent[1][2][1]) is str
                            and type(physical_parent[1][2][2]) is int
                            and type(physical_parent[2]) is tuple and len(physical_parent[2])==4
                            and physical_parent[2][1] is True and type(physical_parent[2][0]) is tuple
                            and 0<len(physical_parent[2][0])<=16)
                        if physical_valid:
                            for physical_token in physical_parent[2][0]:
                                physical_child=dict.get(child_pins,id(physical_token))  # type: Any
                                if (type(physical_child) is not tuple or len(physical_child)!=3
                                        or physical_child is not dict.get(children,id(physical_token))
                                        or physical_child[0] is not physical_token
                                        or type(physical_child[1]) is not tuple or len(physical_child[1])!=17
                                        or physical_child[1][0] is not original_panel_session
                                        or type(physical_child[2]) is not tuple or len(physical_child[2])!=8
                                        or (physical_child[2][3] is not True and physical_child[2][1] is not None)
                                        or type(physical_child[2][7]) is not tuple or len(physical_child[2][7])!=4
                                        or physical_child[2][7][0] is not physical_child[2][0]
                                        or type(physical_child[2][7][2]) is not physical_lock_type):
                                    physical_valid=False
                                    break
                                physical_snapshot.append(physical_child)
                    # Never acquire a Future condition while holding semantic owners. The actual
                    # C dictionary and original lock were retained before worker dispatch.
                    if physical_valid:
                        for physical_child in physical_snapshot:
                            physical_state=physical_child[2]
                            physical_metadata=physical_state[7]
                            physical_witness=physical_state[4]
                            physical_observed=(type(physical_witness) is tuple and len(physical_witness)==3
                                and physical_witness[0] is physical_state[0] and type(physical_witness[1]) is int
                                and (physical_witness[2] is physical_setters[0] or physical_witness[2] is physical_setters[1]))
                            with physical_metadata[2]:
                                physical_raw=physical_metadata[3]
                                if (type(physical_raw) is not dict or len(physical_raw)>32
                                        or not frozenset(map(id,map(type,dict.keys(physical_raw)))).issubset((id(str),))
                                        or dict.get(physical_raw,'_condition') is not physical_metadata[1]
                                        or type(dict.get(physical_raw,'_state')) is not str
                                        or dict.get(physical_raw,'_state') not in ('FINISHED','CANCELLED','CANCELLED_AND_NOTIFIED')
                                        or (not physical_observed and not (physical_state[1] is None
                                            and dict.get(physical_raw,'_state') in ('CANCELLED','CANCELLED_AND_NOTIFIED')))):
                                    physical_valid=False
                                    break
                    if physical_valid:
                        with lock:
                            if (dict.get(pins,id(original_panel_session)) is physical_parent
                                    and dict.get(states,id(original_panel_session)) is physical_parent
                                    and all(dict.get(child_pins,id(row[0])) is row
                                        and dict.get(children,id(row[0])) is row for row in physical_snapshot)):  # type: ignore[index]  # Original tuple/physical_valid guards retain opaque slot shape.
                                for physical_child in physical_snapshot:
                                    physical_token=physical_child[0]
                                    physical_state=physical_child[2]
                                    closed=(physical_token,(id(original_panel_session),id(physical_child[1][1]),physical_child[1][3]),
                                        (True,True,physical_state[5] is True,physical_state[6] is True,physical_observed))
                                    dict.__setitem__(quiet_children,id(physical_token),closed)
                                    removed_physical.extend((dict.pop(children,id(physical_token),None),
                                        dict.pop(child_pins,id(physical_token),None)))
                                physical_runtime=physical_parent[1][0]  # type: ignore[index]  # Original tuple/physical_valid guards retain opaque slot shape.
                                dict.__setitem__(quiet_sessions,id(original_panel_session),
                                    (original_panel_session,physical_parent[2][0],id(physical_runtime),  # type: ignore[index]  # Original tuple/physical_valid guards retain opaque slot shape.
                                        all(row[2][5] is False and type(row[2][4]) is tuple for row in physical_snapshot)))
                                removed_physical.extend((dict.pop(states,id(original_panel_session),None),
                                    dict.pop(pins,id(original_panel_session),None)))
                                physical_runtime=physical_parent[1][0]  # type: ignore[index]  # Original tuple/physical_valid guards retain opaque slot shape.
                                physical_occurrence=physical_parent[1][2]  # type: ignore[index]  # Original tuple/physical_valid guards retain opaque slot shape.
                                physical_index=(id(physical_runtime),*physical_occurrence)
                                if dict.get(lifetime_index,physical_index) is original_panel_session:
                                    removed_physical.append(dict.pop(lifetime_index,physical_index,None))
                    removed_physical.clear()
                    del current
                except BaseException as cleanup_error:
                    if primary is None:
                        raise
                    cleanup_protected=(not isinstance(cleanup_error,Exception)
                        or isinstance(cleanup_error,protected_types))
                    primary_protected=(not isinstance(primary,Exception)
                        or isinstance(primary,protected_types))
                    if cleanup_protected and not primary_protected:
                        raise
                    try:
                        BaseException.add_note(primary,'Original panel task cleanup failed')
                    except BaseException:
                        pass
                finally:
                    # Malformed or exception-bearing records cannot lose their
                    # last references while semantic locks are held.
                    removed.clear()

    return task


def run_audit_multi_review(
    *,
    file_path: str,
    function_name: str,
    models: list[str],
    context_fn: Callable[[str, str], dict[str, Any]],
    review_fn: Callable[[dict[str, Any], str], dict[str, Any]],
    refute_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    cost_gate: CostGate | None = None,
    max_parallel: int = 3,
    scorecard: Any = None,
    priors_by_class: dict[str, Any] | None = None,
    original_panel_session=None,
) -> MultiModelResult:
    """Run multi-model review for a single function.

    This is the primary entry point for both the CLI subcommand and the
    future orchestrator. It wires the audit-specific adapter and optional
    adversarial reviewer into run_multi_model().

    Args:
        file_path: Relative path to the source file.
        function_name: Name of the function to review.
        models: List of model names to dispatch to.
        context_fn: Returns context dict for (file, function). Called once.
        review_fn: (context, model_name) -> review result. Called N times.
        refute_fn: If provided, adversarial reviewer is enabled.
        cost_gate: Optional cost gate.
        max_parallel: Max concurrent model calls.
        scorecard: Optional ModelScorecard store — enables the
            calibrated merge decision (reliability-weighted posterior
            instead of prefer-positive).
        priors_by_class: Optional per-decision-class Beta priors for
            the calibrated merge (typically from /validate ground
            truth via ``calibrated_merge.priors_from_journal``).

    Returns:
        MultiModelResult with merged items, correlation, and optional
        adversarial annotations.
    """
    if not models:
        msg = "models list must not be empty"
        raise ValueError(msg)
    if original_panel_session is not None:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _PANEL_LOOKUP_BINDING[2]('bind_original_panel_handles')  # Validate constructors before calling them.
    handles = [AuditModelHandle(model_name=m) for m in models]
    if original_panel_session is not None:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _PANEL_LOOKUP_BINDING[2]('bind_original_panel_handles')(original_panel_session,handles)
    adapter = AuditVerdictAdapter(
        scorecard=scorecard, priors_by_class=priors_by_class,
    )
    task = build_task_factory(context_fn, review_fn, file_path, function_name, original_panel_session)

    reviewers = []
    if refute_fn is not None:
        reviewers.append(AdversarialReviewer(refute_fn))

    return run_multi_model(
        task=task,
        models=handles,  # type: ignore[arg-type]
        adapter=adapter,
        reviewers=reviewers,
        cost_gate=cost_gate,
        max_parallel=max_parallel,
        original_panel_session=original_panel_session,
    )


def run_self_consistency(
    *,
    file_path: str,
    function_name: str,
    model: str,
    n_samples: int = 3,
    context_fn: Callable[[str, str], dict[str, Any]],
    review_fn: Callable[[dict[str, Any], str], dict[str, Any]],
    refute_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    cost_gate: CostGate | None = None,
    original_panel_session=None,
) -> MultiModelResult:
    """Self-consistency: same model N times, majority vote.

    Wang et al. (ICLR 2023, arXiv:2203.11171) showed that sampling
    multiple independent reasoning chains and taking the majority
    verdict outperforms a single chain.
    """
    if n_samples < 2:
        msg = "n_samples must be >= 2 for self-consistency"
        raise ValueError(msg)
    if original_panel_session is not None:
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _PANEL_LOOKUP_BINDING[2]('bind_original_panel_handles')
        handles = [AuditModelHandle(model_name=model,slot=i) for i in range(n_samples)]
        _PANEL_LOOKUP_BINDING[2]('bind_original_panel_handles')(original_panel_session,handles)
        adapter = OriginalSelfConsistencyAdapter(model)  # type: AuditVerdictAdapter
    else:
        handles = [AuditModelHandle(model_name=f"{model}#sc{i}",real_model=model) for i in range(n_samples)]
        adapter = AuditVerdictAdapter()
    task = build_task_factory(context_fn,review_fn,file_path,function_name,original_panel_session)

    reviewers = []
    if refute_fn is not None:
        reviewers.append(AdversarialReviewer(refute_fn))

    return run_multi_model(
        task=task,
        models=handles,  # type: ignore[arg-type]
        adapter=adapter,
        reviewers=reviewers,
        cost_gate=cost_gate,
        max_parallel=n_samples,
        original_panel_session=original_panel_session,
    )


def compute_reasoning_divergence(
    result: MultiModelResult,
) -> dict[str, Any] | None:
    """Compute reasoning divergence across multi-model annotations.

    Uses token-set Jaccard distance to detect when models agreed on a
    status but reasoned about different things to get there — the
    "right answer for wrong reason" failure mode.

    Returns None if divergence can't be computed (too few models,
    too short reasoning, or semantic_entropy unavailable).
    """
    if not result.items:
        return None

    item = result.items[0]
    analyses = item.get("multi_model_analyses", [])
    if len(analyses) < 2:
        return None

    reasonings: dict[str, str] = {}
    for idx, analysis in enumerate(analyses):
        model_name = analysis.get("model", f"model-{idx}")
        body = analysis.get("body", analysis.get("reasoning", ""))
        if body:
            reasonings[model_name] = body

    if len(reasonings) < 2:
        return None

    try:
        from core.llm.semantic_entropy import divergence
        return divergence(reasonings, min_models=2)
    except ImportError:
        logger.debug("semantic_entropy not available for divergence")
        return None


def consensus_status(result: MultiModelResult) -> str | None:
    """Extract the consensus status from a multi-review result.

    Returns the final status after merge + adversarial, or None if
    no items were produced.
    """
    if not result.items:
        return None
    return result.items[0].get("status")


def is_disputed(result: MultiModelResult) -> bool:
    """Check whether any item in the result is disputed.

    Reads the base adapter's correlation shape
    (``confidence_signals: {item_id: signal}``).
    """
    if not result.correlation:
        return False
    signals = result.correlation.get("confidence_signals", {})
    return any(v == "disputed" for v in signals.values())
