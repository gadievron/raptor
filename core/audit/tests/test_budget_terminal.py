"""Budget exhaustion is TERMINAL for the /audit review loop.

Covers the observed field failure: the LLM client's cap was exhausted
mid-run (spend from timed-out attempts lives only in the client's
ledger), but the loop kept running — full block-level prep per
remaining function, a doomed LLM call, an "error" journal verdict,
repeat. These tests pin the fixed behaviour:

* a budget-exceeded error from review_fn stops the loop immediately;
* budget-killed functions are NOT journaled — they stay gap-eligible;
* per-function prep is not paid after exhaustion;
* the post-loop passes (deepen dispatch via _check_budget, error
  retry) stop dispatching too;
* error-verdict journal entries never suppress future gaps.

Hermetic: no network, no real LLM calls — review_fn is stubbed and the
budget client is a fake for pure probe controls. Batched ready-graph
controls use the genuine SDK/lifecycle/accounting with a controlled budget probe.
"""

from __future__ import annotations

from contextlib import contextmanager

import concurrent.futures
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from core.audit.gaps import compute_gaps
from core.audit.orchestrator import (
    OrchestratorConfig,
    OrchestratorResult,
    ReviewOutcome,
    _check_budget,
    _retry_error_outcomes,
    run_orchestrator,
)
from core.audit.tests.reuse_foundation_fixtures import current_foundation_fields
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.coverage.journal import (
    ReviewJournalEntry,
    append_entry,
    load_entries,
    now_iso,
)
from core.llm.budget_errors import LLMCallAdmissionRefused
from core.llm.client import (
    LLMBudgetExceededError,
    is_budget_exceeded_error,
)





class _FakeBudgetClient:
    """Stands in for LLMClient — only the budget probe is consulted."""

    def __init__(self, exhausted: bool = False) -> None:
        self.exhausted = exhausted

    def is_budget_exhausted(self, estimated_cost: float = 0.1) -> bool:
        return self.exhausted


def _make_fn_body(name: str, start: int) -> str:
    lines = [f"int {name}(char *input, int len) {{"]
    lines += [f"  int v{i} = len + {i};" for i in range(20)]
    lines += ["  char buf[64];", "  memcpy(buf, input, len);",
              "  return buf[0];", "}"]
    return "\n".join(lines)


def _setup_target(tmp_path: Path, n_functions: int = 3):
    """Target with *n_functions* non-trivial functions (no batching)."""
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    names = [f"handler_{i}" for i in range(n_functions)]
    src_lines: list[str] = []
    items = []
    line = 1
    for name in names:
        body = _make_fn_body(name, line)
        n = body.count("\n") + 1
        items.append(
            {"name": name, "line_start": line, "line_end": line + n - 1},
        )
        src_lines.append(body)
        line += n
    (target / "src" / "big.c").write_text("\n".join(src_lines) + "\n")

    out = tmp_path / "out"
    out.mkdir()
    checklist = {"target_path": str(target),
                 "files": [{"path": "src/big.c", "items": items}]}
    (out / "checklist.json").write_text(json.dumps(checklist))
    return target, out, names


def _config(target: Path, out: Path, **kw) -> OrchestratorConfig:
    defaults: dict = {
        "target_path": target,
        "out_dir": out,
        "resume": False,
        "max_workers": 1,
        "batch_sloc_threshold": 0,  # force the executor path, no batching
        "prefilter": False,         # every function reaches review_fn
        "validate": False,
        # Review-budget behavior is under test, not post-loop discovery
        # through an ambient model client after a partial completion.
        "open_discovery": False,
        # Budget rails are under test, not the Joern channel: on a
        # joern-equipped host run_orchestrator otherwise starts a REAL
        # server (JVM spawn + CPG build + pre-sweep + stop, ~9s on the
        # C fixtures here — the same incidental-substrate cost class as
        # the mechanical-detector seam the batched test already stubs).
        # The production knob keeps the whole lifecycle off; the Joern
        # channel has its own wiring tests.
        "joern_overrides": {"enabled": False},
    }
    defaults.update(kw)
    return OrchestratorConfig(**defaults)


def _journal_functions(out: Path) -> set[str]:
    return {e.function for e in load_entries(out)}


class TestBudgetExceededError:
    def test_typed_and_string_detection(self):
        assert is_budget_exceeded_error(LLMBudgetExceededError("nope"))
        assert is_budget_exceeded_error(
            RuntimeError("LLM budget exceeded: $6.25 spent > $6.00 limit"),
        )
        assert not is_budget_exceeded_error(RuntimeError("api timeout"))
        assert not is_budget_exceeded_error(ValueError("budget exceeded"))

    def test_subclasses_runtime_error(self):
        # Legacy string-matching handlers catch RuntimeError — the typed
        # class must stay inside that net.
        assert issubclass(LLMBudgetExceededError, RuntimeError)


@pytest.mark.slow
class TestBudgetStopsReviewLoop:
    @pytest.fixture(autouse=True)
    def _no_unrelated_detector_battery(self, monkeypatch):
        # These cases exercise budget rails, per-function preparation and
        # real journal/gap handling. Detector behavior has its own suites.
        import core.audit.orchestrator as orch

        monkeypatch.setattr(
            orch, "_run_mechanical_detectors", lambda *a, **k: ({}, set()),
        )

    def test_loop_stops_and_unreviewed_stay_gaps(self, tmp_path: Path):
        target, out, names = _setup_target(tmp_path, n_functions=3)

        calls = []

        def review_fn(ctx, config):
            calls.append(ctx["function"])
            if len(calls) >= 2:
                raise LLMBudgetExceededError(
                    "LLM budget exceeded: $6.25 spent > $6.00 limit",
                )
            from core.audit.context import format_context_for_prompt

            delivered = []
            format_context_for_prompt(ctx, knowledge_delivery_sink=delivered.append)
            assert len(delivered) == 1
            return ReviewOutcome(
                file=ctx["file"], function=ctx["function"],
                status="clean", body="ok", cost_usd=0.5,
                review_result=delivered[0],
            )

        result = run_orchestrator(_config(target, out), review_fn)

        # Loop stopped at the budget error: one success, no error
        # verdicts, and the budget-killed function was not retried.
        assert result.reviewed == 1
        assert result.errors == 0
        assert result.terminated_by == "llm_budget_exceeded"
        assert len(calls) == 2

        # Only the successful review reached the journal — the killed
        # and never-attempted functions were NOT journaled.
        journaled = _journal_functions(out)
        assert len(journaled) == 1

        # Gap recomputation still surfaces the two unreviewed functions.
        checklist = json.loads((out / "checklist.json").read_text())
        gaps = compute_gaps(checklist, [], out_dir=out)
        gap_names = {g["name"] for g in gaps}
        assert gap_names == set(names) - journaled
        assert len(gap_names) == 2

    def test_prep_not_run_when_exhausted_from_start(
        self, tmp_path: Path, monkeypatch, sdk_clients,
    ):
        target, out, names = _setup_target(tmp_path, n_functions=2)

        prep_calls = []
        import core.audit.orchestrator as orch
        real_prep = orch._try_block_level_context

        def spy_prep(*a, **kw):
            prep_calls.append(a)
            return real_prep(*a, **kw)

        monkeypatch.setattr(orch, "_try_block_level_context", spy_prep)

        review_calls = []

        probe = _FlippableBudgetClient()
        probe.exhausted = True
        cfg = _config(target, out)
        with _native_budget_probe_case(cfg, probe, sdk_clients, monkeypatch) as (bundle, _):
            result = run_orchestrator(cfg, _original_budget_review(bundle))
            review_calls.extend(bundle.state["requests"])

        assert review_calls == []
        assert prep_calls == []
        assert result.terminated_by == "llm_budget_exceeded"
        assert _journal_functions(out) == set()
        checklist = json.loads((out / "checklist.json").read_text())
        gaps = compute_gaps(checklist, [], out_dir=out)
        assert {g["name"] for g in gaps} == set(names)

    def test_prep_not_run_after_midrun_exhaustion(
        self, tmp_path: Path, monkeypatch, sdk_clients,
    ):
        """Once the client ledger crosses the cap, later functions must
        not pay block-level prep (the observed ~40min post-exhaustion
        waste)."""
        # Reuse the owned arithmetic C geometry already exercised by the
        # batched controls. batch_sloc_threshold=0 below still forces genuine
        # per-function preparation/execution; the unchanged .1 poll margin
        # must fund an actual first full prepared request, not just its usage.
        target, out, names = _setup_trivial_target(tmp_path, n_files=1, fns_per_file=3)

        client = _FakeBudgetClient(exhausted=False)
        prep_calls = []
        import core.audit.orchestrator as orch

        import sys
        prep_code = orch._try_block_level_context.__code__
        previous_main = sys.getprofile()
        previous_threads = threading.getprofile()

        def observe_main(frame, event, arg):
            if previous_main is not None:
                previous_main(frame, event, arg)
            if event == "call" and frame.f_code is prep_code:
                prep_calls.append(prep_code)

        def observe_thread(frame, event, arg):
            if previous_threads is not None:
                previous_threads(frame, event, arg)
            if event == "call" and frame.f_code is prep_code:
                prep_calls.append(prep_code)

        review_calls = []
        initial_readings = []
        # This control guards entry to original per-function preparation;
        # tiny arithmetic source does not claim an expensive block plan.
        # Disable triage skip and end-phase reserves so the unchanged narrow
        # native next-call margin exercises one actual source review.
        cfg = _config(target, out, triage=False, deepen_reserve_fraction=0.0,
                      study_reserve_fraction=0.0)
        with _native_budget_probe_case(cfg, client, sdk_clients, monkeypatch) as (bundle, _):
            assert not bundle.client.is_budget_exhausted()

            def on_wire(request):
                from core.audit import primary_review_input as primary
                receipt = primary._active_primary.get()
                assert receipt is not None
                assert primary.native_primary_input(receipt.context) is receipt
                initial_readings.append(_observe_initial_c_reading(receipt.context))
                review_calls.append(request)
                client.exhausted = True
            bundle.state["handler"] = on_wire
            threading.setprofile(observe_thread)
            sys.setprofile(observe_main)
            try:
                result = run_orchestrator(cfg, _original_budget_review(bundle))
            finally:
                sys.setprofile(previous_main)
                threading.setprofile(previous_threads)

        assert len(initial_readings) == len(review_calls) == 1
        wire, = bundle.state["budget_quotes"]
        observation, = [row for row in bundle.state["prepared_budget_observations"]
                        if all(row["identity"][key] == wire[key]
                               for key in ("call_id", "attempt_id", "work_id"))]
        assert observation["returned"] is True and observation["error"] is None
        assert observation["quote"].reservation_tokens == wire["reserved_tokens"]
        assert observation["quote"].reservation_usd == wire["reserved_usd"]
        cap = bundle.client.config.max_cost_per_scan
        cost = bundle.provider._calculate_cost_split(1000, 3)
        assert cap == _budget_fixture_cap(cost, 1)
        assert 0 < cost <= wire["reserved_usd"] <= cap
        assert wire["reserved_tokens"] <= bundle.client.config.max_tokens_per_scan
        assert bundle.client.reported_spend_usd == pytest.approx(cost)
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.is_budget_exhausted()
        assert len(prep_calls) == 1  # only the pre-exhaustion function
        assert result.reviewed == 1
        assert result.terminated_by == "llm_budget_exceeded"
        journaled = _journal_functions(out)
        assert journaled == {initial_readings[0]["function"]}
        checklist = json.loads((out / "checklist.json").read_text())
        gaps = compute_gaps(checklist, [], out_dir=out)
        assert {gap["name"] for gap in gaps} == set(names) - journaled
        assert len(gaps) == 2


class TestCheckBudgetConsultsClient:
    def test_client_ledger_trips_gate(self, tmp_path: Path):
        """result.total_cost_usd can sit far below the cap while the
        client ledger (which includes failed/timed-out attempts) is
        exhausted — the gate must trip on the client ledger too. This
        is what stops the deepen phase from dispatching post-exhaustion
        (its dispatch loops poll _check_budget per item)."""
        config = OrchestratorConfig(
            target_path=tmp_path, out_dir=tmp_path,
            max_cost_usd=6.0,
            llm_budget_client=_FakeBudgetClient(exhausted=True),
        )
        result = OrchestratorResult()
        result.total_cost_usd = 3.75  # successful outcomes only
        assert _check_budget(config, 0.0, result) is True
        assert result.terminated_by == "llm_budget_exceeded"

    @pytest.mark.parametrize("skip_max_seconds", [False, True])
    @pytest.mark.parametrize("has_client", [False, True])
    def test_recorded_client_budget_stop_stays_terminal(
        self, tmp_path: Path, skip_max_seconds: bool, has_client: bool,
    ):
        config = OrchestratorConfig(
            target_path=tmp_path, out_dir=tmp_path,
            llm_budget_client=_FakeBudgetClient(exhausted=False) if has_client else None,
        )
        result = OrchestratorResult()
        result.terminated_by = "llm_budget_exceeded"
        assert _check_budget(
            config, 0.0, result, skip_max_seconds=skip_max_seconds,
        ) is True
        assert result.terminated_by == "llm_budget_exceeded"

    def test_not_exhausted_gate_stays_open(self, tmp_path: Path):
        config = OrchestratorConfig(
            target_path=tmp_path, out_dir=tmp_path,
            max_cost_usd=6.0,
            llm_budget_client=_FakeBudgetClient(exhausted=False),
        )
        result = OrchestratorResult()
        result.total_cost_usd = 3.75
        assert _check_budget(config, 0.0, result) is False
        assert result.terminated_by == "complete"


class TestErrorRetryStopsOnBudget:
    def test_retry_pass_stops_after_first_budget_error(self, tmp_path: Path):
        target, out, names = _setup_target(tmp_path, n_functions=3)
        checklist = json.loads((out / "checklist.json").read_text())

        config = _config(target, out)
        result = OrchestratorResult()
        for name in names:
            outcome = ReviewOutcome(
                file="src/big.c", function=name,
                status="error", body="api blip",
                error_class="api_error",  # recoverable → retried
            )
            result.outcomes.append(outcome)
            result.errors += 1

        calls = []

        def review_fn(ctx, config):
            calls.append(ctx["function"])
            raise LLMBudgetExceededError(
                "LLM budget exceeded: $6.25 spent > $6.00 limit",
            )

        result = _retry_error_outcomes(
            result, config, review_fn, checklist,
            None, None, 0.0, None,
        )

        # ONE attempt, then the pass stops — not one per error outcome.
        assert len(calls) == 1
        assert result.terminated_by == "llm_budget_exceeded"


class TestErrorVerdictsStayGapEligible:
    def _entry(self, function: str, verdict: str,
               item: dict) -> ReviewJournalEntry:
        # Journal writers record the reviewed checklist item's REAL
        # span — the fold's per-site credits are span-bound, so a
        # hashless verified row suppresses exactly the recorded site
        # (a row claiming a span no checklist item occupies earns
        # nothing; see test_hashless_row_at_unknown_site below).
        return ReviewJournalEntry(
            ts=now_iso(), run_id="run1", file="src/big.c",
            function=function, verdict=verdict, source_hash="",
            line_start=item["line_start"], line_end=item["line_end"],
        )

    def test_journal_error_verdict_still_a_gap(self, tmp_path: Path):
        _target, out, names = _setup_target(tmp_path, n_functions=2)
        checklist = json.loads((out / "checklist.json").read_text())
        items = checklist["files"][0]["items"]

        from dataclasses import replace

        checklist["target_path"] = str(_target)
        append_entry(out, self._entry(names[0], "error", items[0]))
        # The clean peer is a current review; the error row remains retryable.
        clean = replace(self._entry(names[1], "clean", items[1]),
                        **current_foundation_fields(_target, "src/big.c",
                            items[1]["line_start"], items[1]["line_end"]))
        append_entry(out, clean)

        gaps = compute_gaps(checklist, [], out_dir=out)
        gap_names = {g["name"] for g in gaps}
        assert names[0] in gap_names   # error → retry next run
        assert names[1] not in gap_names

    def test_hashless_row_at_unknown_site_stays_a_gap(self, tmp_path: Path):
        """A verified journal row with NO source hash suppresses only
        the site it recorded. When the recorded span matches no
        checklist item, the function re-reviews (over-review, the
        safe direction) — a wildcard credit here would let a reviewed
        1-line prototype suppress its unreviewed same-named body, the
        documented missed-vulnerability failure the span-bound
        credits exist to prevent."""
        _target, out, names = _setup_target(tmp_path, n_functions=2)
        checklist = json.loads((out / "checklist.json").read_text())

        append_entry(out, self._entry(
            names[1], "clean", {"line_start": 999, "line_end": 1010}))

        gaps = compute_gaps(checklist, [], out_dir=out)
        assert names[1] in {g["name"] for g in gaps}

    def test_coverage_import_skips_error_verdicts(self, tmp_path: Path):
        """The run-completion journal→coverage-store projection must not
        mark budget/API-error verdicts as reviewed — that would
        misrepresent coverage for anything derived from the store."""
        from core.coverage.importer import import_journal
        from core.coverage.journal import merge_into_index
        from core.coverage.store import CoverageStore

        _target, out, names = _setup_target(tmp_path, n_functions=2)
        checklist = json.loads((out / "checklist.json").read_text())
        items = checklist["files"][0]["items"]
        project_dir = tmp_path / "project"
        project_dir.mkdir()

        append_entry(out, self._entry(names[0], "error", items[0]))
        append_entry(out, self._entry(names[1], "clean", items[1]))
        merge_into_index(project_dir, out)

        store = CoverageStore(tmp_path / "coverage.json")
        marks = import_journal(store, project_dir, checklist)
        assert marks == 1  # the clean entry only


class _FlippableBudgetClient:
    """Fake client whose exhaustion flips after N is_budget_exhausted
    consultations-worth of reviews — flipped externally by the test's
    review_fn once the first batch has been paid for."""

    def __init__(self) -> None:
        self.exhausted = False

    def is_budget_exhausted(self, estimated_cost: float = 0.1) -> bool:
        return self.exhausted


def _setup_trivial_target(tmp_path: Path, n_files: int, fns_per_file: int):
    """Target of trivial (batchable) functions spread across files."""
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    files = []
    names = []
    for f in range(n_files):
        items = []
        src_lines: list[str] = []
        line = 1
        for i in range(fns_per_file):
            name = f"tiny_{f}_{i}"
            names.append(name)
            body = f"int {name}(int x) {{\n  return x + {i};\n}}"
            n = body.count("\n") + 1
            items.append(
                {"name": name, "line_start": line, "line_end": line + n - 1},
            )
            src_lines.append(body)
            line += n
        rel = f"src/f{f}.c"
        (target / rel).write_text("\n".join(src_lines) + "\n")
        files.append({"path": rel, "items": items})

    out = tmp_path / "out"
    out.mkdir()
    (out / "checklist.json").write_text(json.dumps({"target_path": str(target.resolve()), "files": files}))
    return target, out, names



def _observe_initial_c_reading(ctx):
    """Require the original review's complete selected and fitted C reading."""
    from core.audit.orchestrator import _raw_ihv_review_source
    from core.audit.reference_foundation import _initial_selection, review_has_current_foundation
    from core.audit.reference_inputs import reference_inputs_from_delivery

    assert ctx["language"] == "c"
    source = _raw_ihv_review_source(ctx["source"], ctx["line_start"])
    selection = _initial_selection(source, ctx["file"])
    assert selection.complete, "C budget/reuse control requires an available original C parser"
    answers = ctx["language_reference_answers"]
    assert type(answers) is tuple and answers
    assert all(answer.selection_origin == "initial" for answer in answers)
    references = reference_inputs_from_delivery(ctx["language_reference_delivery"], answers)
    assert references["complete"] is True
    assert review_has_current_foundation({"reference_inputs": references},
                                        source=source, file=ctx["file"]), (
        "original selected C reading was not completely fitted before SDK response")
    # Diagnostic observation only: never replace context, claims or journal data.
    return {"file": ctx["file"], "function": ctx["function"],
            "required": list(selection.entry_ids),
            "delivered": [row["id"] for row in references["entries"]]}


def _budget_fixture_cap(cost, completed_reviews):
    """Place the native .1 next-call poll between two known settlements."""
    assert cost > 0 and completed_reviews in (1, 4)
    cap = 0.1 + (completed_reviews - 0.5) * cost
    assert (completed_reviews - 1) * cost + 0.1 <= cap
    assert completed_reviews * cost + 0.1 > cap
    return cap


def _install_budget_wire(bundle, monkeypatch):
    """Observe original durable admission on the actual synchronous HTTPX thread."""
    from core.llm.prepared_budget import quote_prepared_request

    local = threading.local()
    used = set()
    lock = threading.Lock()
    original_admit = bundle.client._persist_attempt_admission
    original_acquire = bundle.client._acquire_prepared_budget
    bundle.state["budget_quotes"] = []
    bundle.state["prepared_budget_observations"] = []

    def observe_acquire(quote, identity, hold, **admission):
        # Observe the actual native quote/identity before durable admission or
        # HTTPX. This does not grant, resize, release or settle a reservation.
        record = {"quote": quote, "identity": dict(identity),
                  "returned": False, "error": None}
        with lock:
            if len(bundle.state["prepared_budget_observations"]) < 20:
                bundle.state["prepared_budget_observations"].append(record)
        try:
            result = original_acquire(quote, identity, hold, **admission)
        except BaseException as error:
            record["error"] = error
            raise
        record["returned"] = True
        return result

    monkeypatch.setattr(bundle.client, "_acquire_prepared_budget", observe_acquire)

    def observe_admit(reservation, **identity):
        result = original_admit(reservation, **identity)
        # The original hook and MockTransport run on the same HTTPX send
        # thread. Refuse a missing observation; never infer a last global row.
        local.identity = {key: identity[key] for key in
                          ("call_id", "attempt_id", "work_id")}
        return result

    monkeypatch.setattr(bundle.client, "_persist_attempt_admission", observe_admit)

    def response_transform(request, response):
        identity = local.identity
        del local.identity
        quote = quote_prepared_request(request, bundle.provider)
        rows = [row for row in bundle.client._attempt_reservation_store.pending()
                if row["attempt_id"] == identity["attempt_id"]]
        row, = rows
        assert all(row[key] == value for key, value in identity.items())
        assert row["reservation_tokens"] == quote.reservation_tokens
        assert row["reservation_usd"] == quote.reservation_usd
        with lock:
            assert identity["attempt_id"] not in used
            used.add(identity["attempt_id"])
        body = json.loads(request.content)
        prompt_tokens, completion_tokens = 1000, 3
        assert body["max_tokens"] >= completion_tokens
        assert len(request.content) >= prompt_tokens
        cost = bundle.provider._calculate_cost_split(prompt_tokens, completion_tokens)
        assert prompt_tokens + completion_tokens <= quote.reservation_tokens
        assert 0 < cost <= quote.reservation_usd
        message = response["choices"][0]["message"]
        payload = json.dumps({"status": "clean", "body": "Bounded source review.", "reading_list": []})
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = payload
        else:
            message["content"] = payload
        response["usage"] = {"prompt_tokens": prompt_tokens,
                             "completion_tokens": completion_tokens,
                             "total_tokens": prompt_tokens + completion_tokens}
        bundle.state["budget_quotes"].append({**identity,
            "reserved_tokens": quote.reservation_tokens,
            "reserved_usd": quote.reservation_usd, "cost": cost})
        return response

    bundle.state["transform_request"] = response_transform


def _assert_budget_transport(bundle):
    # The orchestrator can consume an original typed pre-wire stop as its
    # terminal result. Retain that same object outside the callback boundary.
    for observation in bundle.state["prepared_budget_observations"]:
        if observation["error"] is not None:
            raise observation["error"]
    # SDKs can wrap a genuine local callback error as ConnectionError.
    # Raise that original object before checking the durable pending ledger;
    # this neither refunds nor reconciles an unknown-billing attempt.
    if bundle.state["transport_failures"]:
        raise bundle.state["transport_failures"][0]
    assert not bundle.state["transport_errors"]
    assert bundle.state["transport_entries"] == bundle.state["transport_returns"]
    assert bundle.state["transport_returns"] == len(bundle.state["budget_quotes"])


@contextmanager
def _budget_probe_body(bundle):
    try:
        yield
    except BaseException as error:
        protected = (not isinstance(error, Exception)
                     or isinstance(error, (LLMBudgetExceededError, LLMCallAdmissionRefused)))
        if not protected and bundle.state["transport_failures"]:
            original = bundle.state["transport_failures"][0]
            if original is not error:
                raise original from error
        raise
    _assert_budget_transport(bundle)


@contextmanager
def _native_budget_probe_case(config, probe, sdk_clients, monkeypatch, *, completed_reviews=1):
    """Original SDK/governor with request-bound usage and real ledger stops."""
    import time
    from core.audit import knowledge_resume_normal as normal, pipeline
    from core.audit.attempt_reservations import AttemptReservations
    from core.audit.resume import save_run_config
    from core.audit.run_lock import acquire_run_lock
    from core.llm import transcript
    from core.llm.client import LLMClient
    from core.run.metadata import load_run_metadata, tracked_run
    from core.run.report_identity import valid_identity

    initial_cap = 0.05 if probe.exhausted else 0.12
    bundle = sdk_clients(run_dir=None, prepared=False, model_name="gpt-4o",
                         token_cap=300000, cap=initial_cap)
    cost = bundle.provider._calculate_cost_split(1000, 3)
    cap = initial_cap if probe.exhausted else _budget_fixture_cap(cost, completed_reviews)
    assert 0 < cap <= initial_cap
    bundle.client.config.max_cost_per_scan = cap
    config.models = [bundle.client.config.primary_model.model_name]
    _install_budget_wire(bundle, monkeypatch)
    assert type(bundle.client) is LLMClient
    caps = (bundle.client.config.max_cost_per_scan,
            bundle.client.config.max_tokens_per_scan,
            bundle.client.config.max_calls_per_scan)
    assert caps == (cap, 300000, 20)
    handle = acquire_run_lock(config.out_dir, "owned-ready-graph-budget-control")
    assert handle is not None and handle.held
    runtime = None
    try:
        with tracked_run(config.out_dir, "audit", target=str(config.target_path.resolve())):
            # Use the original writer, never synthesized lifecycle identities.
            # Outcome tally limits and the SDK governor are distinct test inputs.
            save_run_config(config.out_dir, {
                "version": 1, "target_path": str(config.target_path.resolve()),
                "models": config.models,
                "sdk_model": bundle.client.config.primary_model.model_name,
                "max_cost_usd": config.max_cost_usd,
                "max_seconds": config.max_seconds,
                "max_workers": config.max_workers,
                "batch_sloc_threshold": config.batch_sloc_threshold,
                "prefilter": config.prefilter, "triage": config.triage,
                "validate": config.validate, "open_discovery": config.open_discovery,
                "sdk_governor": {"max_cost_usd": caps[0], "max_tokens": caps[1],
                                 "max_calls": caps[2]},
            })
            # Only construction returns the maintained fixture's real LLMClient;
            # the original pipeline binds its original durable reservation store.
            monkeypatch.setattr(transcript, "build_llm_client", lambda **kwargs: bundle.client)
            options = pipeline.AuditPipelineOpts(
                target_path=config.target_path, out_dir=config.out_dir,
                models=[bundle.client.config.primary_model.model_name],
                max_cost_usd=caps[0], max_tokens=caps[1], max_calls=caps[2],
                repo_trusted=False, dynamic_validation=False, automatic_witnesses=False)
            client, models, _ = pipeline._make_llm_client(options)
            assert client is bundle.client and models == options.models
            native_config = pipeline._build_orchestrator_config(
                options, client, models, options.mode)
            assert native_config.llm_budget_client is client
            assert native_config._knowledge_checkpoint_requirement == "required"
            assert native_config._knowledge_checkpoint_policy == "bc63-core-v1"
            # Select exactly the original pipeline's implemented native source
            # policy; this does not issue a unit, source or Full capability.
            config._knowledge_checkpoint_requirement = native_config._knowledge_checkpoint_requirement
            config._knowledge_checkpoint_policy = native_config._knowledge_checkpoint_policy
            config.llm_budget_client = client
            # No config.llm_client: this remains a caller-managed review callback,
            # not an implicit batch-glance model route.
            assert config.llm_client is None
            store = client._attempt_reservation_store
            assert type(store) is AttemptReservations
            metadata = load_run_metadata(config.out_dir)
            assert metadata["status"] == "running"
            assert valid_identity(metadata["reporting_identity"])
            assert store.identity == {key: metadata["reporting_identity"][key]
                                      for key in ("run_id", "pass_id", "attempt_id")}
            assert store.out_dir == config.out_dir.resolve()
            # Bootstrap before the watchdog: its time bounds the ready-graph
            # stop/drain, not first-use policy hashing or lifecycle setup.
            runtime = normal.initialize_original_normal_runtime(
                config, deadline_monotonic=time.monotonic() + 30)
            assert runtime is normal.original_normal_runtime(config)
            assert runtime._accounting_config is config

            with _budget_probe_body(bundle):
                yield bundle, runtime
            assert store.pending() == []
            assert (client.reported_spend_usd > 0) is bool(bundle.state["requests"])
            assert (client.config.max_cost_per_scan,
                    client.config.max_tokens_per_scan,
                    client.config.max_calls_per_scan) == caps
    finally:
        try:
            if runtime is not None:
                runtime.close("owned-ready-graph-budget-control-finished")
        finally:
            handle.release()


def _original_budget_review(bundle):
    # Import after the orchestrator bootstrap; use original factory directly.
    from core.audit.tests.test_original_ordinary_source_producer import make_original_source_review
    return make_original_source_review(bundle.client)


def _wait_for_audit_boundary(boundary, timeout, errors, message):
    """Observe a phase boundary while preserving captured runner failures."""
    deadline = time.monotonic() + timeout
    while True:
        if errors:
            raise errors[0]
        if boundary.is_set():
            if errors:
                raise errors[0]
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if errors:
                raise errors[0]
            raise AssertionError(message)
        boundary.wait(min(remaining, 0.05))


def _observe_ready_graph(monkeypatch, *, after_review=None):
    """Observe the actual executor/graph without changing task ownership."""
    from core.audit import executor

    original = executor.run_executor_sync
    observations = []

    def observe(graph, *args, **kwargs):
        row = {"graph": graph, "initial_pending": graph.pending,
               "initial_total": len(graph), "executor_returned": threading.Event()}
        observations.append(row)
        if after_review is not None:
            original_review_one = kwargs["review_one_fn"]

            def observe_review_one(*review_args, **review_kwargs):
                try:
                    return original_review_one(*review_args, **review_kwargs)
                finally:
                    after_review()

            kwargs["review_one_fn"] = observe_review_one
        try:
            return original(graph, *args, **kwargs)
        finally:
            row["final_pending"] = graph.pending
            row["executor_returned"].set()

    monkeypatch.setattr(executor, "run_executor_sync", observe)
    return observations


class TestBatchedPassBudgetTerminal:
    """Trivial-function budget stop on the maintained ready-graph executor.

    The old eager per-file batch pool was removed: trivial functions now join
    the same graph as other units. Undispatched tasks remain pending gaps;
    the executor drains admitted work instead of waiting for cancelled pool
    futures. The separate TestQueueDrainCancellation retains the exact stdlib
    primitive that motivated the historical deadlock regression.
    """

    # Original SDK/governor/runtime plus the actual 24-unit ready graph.
    @pytest.mark.integration
    def test_queued_batches_not_dispatched_after_exhaustion(
        self, tmp_path: Path, monkeypatch, sdk_clients,
    ):
        target, out, names = _setup_trivial_target(tmp_path, n_files=6, fns_per_file=4)
        import core.audit.orchestrator as orch
        from core.audit import capabilities

        # Budget dispatch is under test, not host-tool discovery or study.
        monkeypatch.setattr(
            capabilities, "probe_capabilities",
            lambda *a, **kw: capabilities.AuditCapabilities(),
        )
        monkeypatch.setattr(orch, "_study_consumer", lambda *a, **kw: None)
        monkeypatch.setattr(
            orch, "_run_mechanical_detectors",
            # Full variadic signature + the real (dict, set) return
            # contract: a wrong-shaped stub dies inside the phase's
            # blanket except and "works" by swallowed crash instead of
            # by stubbing.
            lambda *args, **kwargs: ({}, set()),
        )
        probe = _FlippableBudgetClient()
        calls: list[str] = []
        issued_units = []
        initial_readings = []
        prep_after_stop = []
        original_prep = orch._try_block_level_context

        def observe_prep(*args, **kwargs):
            if probe.exhausted:
                prep_after_stop.append(args)
            return original_prep(*args, **kwargs)

        monkeypatch.setattr(orch, "_try_block_level_context", observe_prep)
        graphs = _observe_ready_graph(monkeypatch)

        def on_wire(request):
            from core.audit import primary_review_input as primary
            receipt = primary._active_primary.get()
            assert receipt is not None
            ctx = receipt.context
            assert primary.native_primary_input(ctx) is receipt
            initial_readings.append(_observe_initial_c_reading(ctx))
            lease = runtime._resume_original_issued_unit(runtime._gap_key(
                {"file": ctx["file"], "name": ctx["function"], "line_start": ctx["line_start"]}))
            assert lease is not None and lease.runtime is runtime
            assert not lease.retired.is_set() and not lease.lease.closed.is_set()
            issued_units.append(lease)
            calls.append(ctx["function"])
            if len(calls) >= 4:
                probe.exhausted = True


        # Isolate review-loop ledger stops from unrelated end-phase reserves.
        cfg = _config(target, out, batch_sloc_threshold=15, triage=False,
                      deepen_reserve_fraction=0.0, study_reserve_fraction=0.0,
                      iris=False, sage_recall=False, immediate_verify=False,
                      sweep_validate_findings=False, max_refinements=0,
                      study_concept_seeding=False)
        with _native_budget_probe_case(cfg, probe, sdk_clients, monkeypatch, completed_reviews=4) as (bundle, runtime):
            bundle.state["handler"] = on_wire
            review_fn = _original_budget_review(bundle)
            result = run_orchestrator(cfg, review_fn)

        # Same admission/tally oracle as the historical incident, now measured
        # against actual function units rather than an obsolete four-item batch.
        assert 0 < len(calls) <= 8, (
            f"{len(calls)} reviews dispatched — queued work ran after exhaustion")
        assert probe.exhausted and prep_after_stop == []
        assert len(initial_readings) == len(calls)
        assert len(issued_units) == len(calls)
        assert all(unit.retired.is_set() and unit.lease.closed.is_set() for unit in issued_units)
        assert result.reviewed == len(calls)
        assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        assert result.terminated_by == "llm_budget_exceeded"
        assert len(_journal_functions(out)) == len(calls)
        assert len(graphs) == 1
        assert graphs[0]["initial_total"] == graphs[0]["initial_pending"] == len(names)
        assert graphs[0]["final_pending"] == len(names) - len(calls) > 0
        checklist = json.loads((out / "checklist.json").read_text())
        gaps = compute_gaps(checklist, [], out_dir=out)
        assert {g["name"] for g in gaps} == set(names) - set(calls)

    # Inventory, original SDK review and custody retirement cross component
    # boundaries. Their startup time is separate from the eight-second drain
    # regression deadline below, just as in the other ready-graph control.
    @pytest.mark.integration
    def test_exhaustion_with_queued_batches_terminates(
        self, tmp_path: Path, monkeypatch, sdk_clients,
    ):
        """An admitted unit retires; undispatched ready tasks stay gaps.

        No old pool is installed or fake future is cancelled. The genuine
        executor's pending-task count proves a backlog still exists when
        exhaustion fires; a watchdog bounds draining the already admitted unit.
        """
        import core.audit.orchestrator as orch
        from core.audit import capabilities
        target, out, names = _setup_trivial_target(tmp_path, n_files=6, fns_per_file=4)
        monkeypatch.setattr(capabilities, "probe_capabilities",
                            lambda *a, **kw: capabilities.AuditCapabilities())
        monkeypatch.setattr(orch, "_study_consumer", lambda *a, **kw: None)
        monkeypatch.setattr(orch, "_run_mechanical_detectors", lambda *args, **kwargs: ({}, set()))
        probe = _FlippableBudgetClient()
        calls: list[str] = []
        pending_at_stop = []
        issued_units = []
        initial_readings = []
        released = threading.Event()
        entered = threading.Event()
        review_returned = threading.Event()
        drain_released = threading.Event()

        def after_review():
            # The genuine review (including SDK/custody retirement) has
            # returned or raised. Hold the executor before its stop/drain
            # work so the drain deadline measures that phase alone.
            review_returned.set()
            assert drain_released.wait(timeout=15), "review drain barrier was not released"

        graphs = _observe_ready_graph(monkeypatch, after_review=after_review)

        def on_wire(request):
            from core.audit import primary_review_input as primary
            receipt = primary._active_primary.get()
            assert receipt is not None
            ctx = receipt.context
            assert primary.native_primary_input(ctx) is receipt
            initial_readings.append(_observe_initial_c_reading(ctx))
            lease = runtime._resume_original_issued_unit(runtime._gap_key(
                {"file": ctx["file"], "name": ctx["function"], "line_start": ctx["line_start"]}))
            assert lease is not None and lease.runtime is runtime
            assert not lease.retired.is_set() and not lease.lease.closed.is_set()
            issued_units.append(lease)
            calls.append(ctx["function"])
            assert len(graphs) == 1
            pending_at_stop.append(graphs[0]["graph"].pending)
            probe.exhausted = True
            entered.set()
            # The original admitted unit is still active at this boundary.
            # Release it only after the observer has seen the pending backlog.
            assert released.wait(timeout=15)


        # Isolate review-loop ledger stops from unrelated end-phase reserves.
        cfg = _config(target, out, batch_sloc_threshold=15, triage=False,
                      deepen_reserve_fraction=0.0, study_reserve_fraction=0.0,
                      joern_overrides={"enabled": False}, iris=False, sage_recall=False,
                      immediate_verify=False, sweep_validate_findings=False,
                      max_refinements=0, study_concept_seeding=False)
        with _native_budget_probe_case(cfg, probe, sdk_clients, monkeypatch) as (bundle, runtime):
            bundle.state["handler"] = on_wire
            review_fn = _original_budget_review(bundle)
            box, errors = [], []
            def run():
                try:
                    box.append(run_orchestrator(cfg, review_fn))
                except BaseException as error:
                    errors.append(error)

            runner = threading.Thread(target=run, daemon=True, name="audit-under-test")
            failure = None
            runner.start()
            try:
                _wait_for_audit_boundary(
                    entered, 90, errors, "review did not reach the genuine ready executor")
                assert pending_at_stop and pending_at_stop[0] == len(names)
                released.set()
                # Bound original SDK/custody retirement independently of
                # the ready-executor drain deadline.
                _wait_for_audit_boundary(
                    review_returned, 90, errors, "genuine admitted review did not return")
                assert len(issued_units) == 1
                assert issued_units[0].retired.is_set() and issued_units[0].lease.closed.is_set()
                drain_released.set()
                _wait_for_audit_boundary(
                    graphs[0]["executor_returned"], 8, errors,
                    "ready executor hung after budget exhaustion with queued work")
                runner.join(timeout=30)
                assert not runner.is_alive(), "orchestrator finalization hung after ready executor returned"
                if errors:
                    raise errors[0]
                assert len(box) == 1
            except BaseException as error:
                failure = error
                raise
            finally:
                released.set()
                drain_released.set()
                runner.join(timeout=120)
                if runner.is_alive() and failure is None:
                    raise AssertionError("audit runner survived owned barrier cleanup")
            result = box[0]

        assert len(initial_readings) == len(calls) == len(issued_units) == 1
        assert issued_units[0].retired.is_set() and issued_units[0].lease.closed.is_set()
        assert graphs[0]["final_pending"] == len(names) - len(calls) > 0
        assert result.reviewed == len(calls)
        assert result.total_cost_usd == pytest.approx(bundle.client.reported_spend_usd)
        assert result.terminated_by == "llm_budget_exceeded"
        assert len(_journal_functions(out)) == len(calls)
        checklist = json.loads((out / "checklist.json").read_text())
        gaps = compute_gaps(checklist, [], out_dir=out)
        assert {g["name"] for g in gaps} == set(names) - set(calls)


class TestQueueDrainCancellation:
    """Pins the stdlib contract the batched pass's harvest loop is
    built around: ``shutdown(cancel_futures=True)`` cancels queued
    futures by DRAINING the work queue, so no worker ever calls
    ``set_running_or_notify_cancel`` on them and no completion waiter
    is ever notified. Both ``as_completed`` and ``wait`` treat such a
    future as still pending forever — the harvest loop must drop
    futures via ``.cancelled()`` instead of waiting on them."""

    def test_drain_cancelled_future_never_notifies_waiters(self):
        gate = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = None
            try:
                running = pool.submit(gate.wait, 10)  # occupies the worker
                queued = pool.submit(lambda: None)    # sits in the queue
                pool.shutdown(wait=False, cancel_futures=True)

                # The drain cancelled it — visible to .cancelled() ...
                assert queued.cancelled()

                # ... but as_completed never yields it,
                with pytest.raises(concurrent.futures.TimeoutError):
                    next(concurrent.futures.as_completed([queued], timeout=0.2))

                # and wait() still classifies it as not_done.
                done, not_done = concurrent.futures.wait(
                    {queued}, timeout=0.2,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                assert done == set()
                assert not_done == {queued}
            finally:
                gate.set()
                if running is not None:
                    assert running.result(timeout=5) is True


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
