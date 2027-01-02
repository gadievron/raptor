"""Corroborate GCC resource-lifecycle diagnostics with Clang's checkers.

GCC's ``-fanalyzer`` detects several resource-lifecycle violations as
single-TU warnings.  These are candidates: the analyser's path budget
may produce false positives on complex control flow.  A second,
independent path-sensitive analysis from Clang's ``--analyze`` that
reports the same family at the same source point is corroborating
evidence.

This family is **unreliable**: compiler silence does NOT refute a finding.
Corroboration upgrades confidence; absence of corroboration is inconclusive.

Covers:
  CWE-590  free of non-heap            (-Wanalyzer-free-of-non-heap)
  CWE-762  mismatched deallocation     (-Wanalyzer-mismatching-deallocation)
  CWE-562  stack address escape        (-Wanalyzer-use-of-pointer-in-stale-stack-frame)
  CWE-675  double fclose               (-Wanalyzer-double-fclose)
  CWE-772  file leak                   (-Wanalyzer-file-leak)
  CWE-468  undefined ptrdiff           (-Wanalyzer-undefined-behavior-ptrdiff)
  CWE-761  putenv of stack variable    (-Wanalyzer-putenv-of-auto-var)
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from heapq import nsmallest
from pathlib import Path
from typing import Any, TYPE_CHECKING

from core.atomic_fs import write_bytes_atomically
from core.run.scratch import scratch_dir

if TYPE_CHECKING:
    from core.audit.preprocessor_view import ExpandedView

from .budget import WorkBudget, bounded_futures
from .compiler import DIAGNOSTICS_CUT, CompilerRequest, run_compiler_analysis
from .compiler_families import _id_matches
from .pipeline import Detector, DetectorResult, Stage, StageResult, run_detector

_GCC_IDS: frozenset[str] = frozenset((
    "-Wanalyzer-free-of-non-heap",
    "-Wanalyzer-mismatching-deallocation",
    "-Wanalyzer-use-of-pointer-in-stale-stack-frame",
    "-Wanalyzer-double-fclose",
    "-Wanalyzer-file-leak",
    "-Wanalyzer-undefined-behavior-ptrdiff",
    "-Wanalyzer-putenv-of-auto-var",
))

_GCC_ID_TO_CWE: dict[str, str] = {
    "-Wanalyzer-free-of-non-heap": "CWE-590",
    "-Wanalyzer-mismatching-deallocation": "CWE-762",
    "-Wanalyzer-use-of-pointer-in-stale-stack-frame": "CWE-562",
    "-Wanalyzer-double-fclose": "CWE-675",
    "-Wanalyzer-file-leak": "CWE-772",
    "-Wanalyzer-undefined-behavior-ptrdiff": "CWE-468",
    "-Wanalyzer-putenv-of-auto-var": "CWE-562",
}

_CLANG_IDS: tuple[str, ...] = (
    "unix.Malloc",
    "unix.MismatchedDeallocator",
    "core.StackAddressEscape",
    "unix.Stream",
    "security.PointerSub",
    "security.PutenvStackArray",
)

_MAX_TUS = 50
_MAX_SEEDS_PER_TU = 256


@dataclass
class ResourceAnalysis:
    target: Path
    seeds: dict[str, list[dict[str, Any]]]
    request_for: Callable[[str, Path], CompilerRequest] | None
    sandbox_run: Callable[..., Any] | None
    locate: Callable[[dict[str, Any], str], tuple[str, int] | None] | None
    prepare_view: Callable[[str, Path], "ExpandedView"] | None
    scratch_root: str | None = None
    max_workers: int = 4
    candidates: dict[str, set[tuple[str, int]]] = field(default_factory=dict)
    candidate_cwes: dict[str, dict[tuple[str, int], str]] = field(
        default_factory=dict,
    )
    diagnostics: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    limitations: list[dict[str, str]] = field(default_factory=list)
    budget: WorkBudget | None = None


def _select_candidates(state: ResourceAnalysis) -> StageResult:
    assert state.locate is not None
    selected = nsmallest(_MAX_TUS, state.seeds.items(), key=lambda item: item[0])
    if len(state.seeds) > _MAX_TUS:
        skipped = len(state.seeds) - _MAX_TUS
        state.limitations.append({
            "tu": "",
            "reason": f"resource analyser cap skipped {skipped} TU(s)",
        })
    for tu, diagnostics in selected:
        points: set[tuple[str, int]] = set()
        cwes: dict[tuple[str, int], str] = {}
        if len(diagnostics) > _MAX_SEEDS_PER_TU:
            state.limitations.append({
                "tu": tu,
                "reason": "resource candidate location budget exhausted",
            })
        for diagnostic in diagnostics[:_MAX_SEEDS_PER_TU]:
            diag_id = diagnostic.get("id") or ""
            if diag_id not in _GCC_IDS or diagnostic.get("kind") != "warning":
                continue
            point = state.locate(diagnostic, tu)
            if point is not None:
                points.add(point)
                cwes[point] = _GCC_ID_TO_CWE.get(diag_id, "")
        if points:
            state.candidates[tu] = points
            state.candidate_cwes[tu] = cwes
    if not state.candidates:
        return StageResult("skipped", "no GCC resource candidates")
    if state.request_for is None:
        state.limitations.append({
            "tu": "",
            "reason": "resource corroboration requires Clang",
        })
        return StageResult("skipped", "Clang unavailable")
    return StageResult()


def _corroborate(state: ResourceAnalysis) -> StageResult:
    request_for, sandbox_run = state.request_for, state.sandbox_run
    prepare_view, locate = state.prepare_view, state.locate
    assert request_for is not None and sandbox_run is not None
    assert prepare_view is not None and locate is not None

    def one(tu: str) -> tuple[list[dict[str, Any]], bool]:
        with scratch_dir("resource_", dir=state.scratch_root) as scratch:
            view = prepare_view(tu, scratch)
            if not view.ok:
                detail = "; ".join(str(e) for e in view.errors[:2])[:160]
                raise RuntimeError(
                    "GCC preprocessed source view unavailable"
                    + (": " + detail if detail else ""),
                )
            source = (scratch / "view.c").resolve()
            write_bytes_atomically(
                source,
                view.text.encode("utf-8", errors="replace"),
            )
            execution = run_compiler_analysis(
                request_for(tu, source), sandbox_run,
            )
            record = execution.value.record
            if (
                execution.status != "complete"
                or record is None
                or any(
                    "error" in str(d.get("kind", ""))
                    for d in record["diags"]
                )
            ):
                errors = [
                    str(d.get("message", ""))
                    for d in (record or {}).get("diags", [])
                    if "error" in str(d.get("kind", ""))
                ][:2]
                detail = "; ".join(errors)[:160]
                raise RuntimeError(
                    "Clang analysis did not complete successfully"
                    + (": " + detail if detail else ""),
                )
            matches: list[dict[str, Any]] = []
            for diagnostic in record["diags"]:
                clang_id = diagnostic.get("id") or ""
                if not _id_matches(clang_id, _CLANG_IDS):
                    continue
                path = Path(diagnostic.get("file", ""))
                if not path.is_absolute():
                    path = source.parent / path
                if path != source:
                    continue
                line = diagnostic.get("line", 0)
                if (
                    not isinstance(line, int)
                    or isinstance(line, bool)
                    or line <= 0
                ):
                    continue
                origin = view.origin_of(line)
                if origin is None:
                    continue
                mapped = {
                    **diagnostic,
                    "file": str(state.target / origin[0]),
                    "line": origin[1],
                }
                point = locate(mapped, tu)
                if point is None:
                    continue
                seed_cwe = state.candidate_cwes.get(tu, {}).get(point)
                if seed_cwe:
                    mapped["corroborated_cwe"] = seed_cwe
                    matches.append(mapped)
            return matches, bool(record.get("output_cut"))

    attempted: set[str] = set()
    for tu, future in bounded_futures(
        sorted(state.candidates),
        one,
        workers=state.max_workers,
        budget=state.budget,
    ):
        attempted.add(tu)
        try:
            state.diagnostics[tu], output_cut = future.result()
            if output_cut:
                state.limitations.append({
                    "tu": tu,
                    "reason": DIAGNOSTICS_CUT,
                })
        except Exception as exc:
            state.limitations.append({
                "tu": tu,
                "reason": f"resource corroboration failed: {str(exc)[:200]}",
            })
    skipped = len(state.candidates) - len(attempted)
    if skipped:
        state.limitations.append({
            "tu": "",
            "reason": f"resource analysis budget skipped {skipped} TU(s)",
        })
    state.limitations.sort(key=lambda item: (item["tu"], item["reason"]))
    return StageResult("partial" if state.limitations else "complete")


DETECTOR = Detector(
    "resource-analyzer",
    "1",
    (Stage("candidates", _select_candidates), Stage("clang", _corroborate)),
)

RULE_ID = "raptor.detector.resource"
CANDIDATE_IDS = _GCC_IDS


def run_resource_analysis(
    target: Path,
    seeds: dict[str, list[dict[str, Any]]],
    *,
    request_for: Callable[[str, Path], CompilerRequest] | None,
    sandbox_run: Callable[..., Any],
    locate: Callable[[dict[str, Any], str], tuple[str, int] | None],
    prepare_view: Callable[[str, Path], "ExpandedView"],
    scratch_root: str | None = None,
    max_workers: int = 4,
    budget: WorkBudget | None = None,
) -> DetectorResult[ResourceAnalysis]:
    """Corroborate GCC resource-lifecycle candidates with Clang checkers.

    Seeds are GCC ``-fanalyzer`` diagnostics for free-of-non-heap,
    mismatching-deallocation, stale-stack-frame, double-fclose, file-leak,
    ptrdiff-UB, and putenv-of-auto-var from the baseline compiler scan.
    Clang's ``--analyze`` runs on the GCC-preprocessed source and matching
    at the same source point confirms the finding across two independent
    checkers.
    """
    state = ResourceAnalysis(
        Path(target).resolve(),
        seeds,
        request_for,
        budget.runner(sandbox_run) if budget is not None else sandbox_run,
        locate,
        prepare_view,
        scratch_root,
        max_workers,
        budget=budget,
    )
    try:
        return run_detector(DETECTOR, state)
    finally:
        state.seeds = {}
        state.request_for = None
        state.sandbox_run = None
        state.locate = None
        state.prepare_view = None
