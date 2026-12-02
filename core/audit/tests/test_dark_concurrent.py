"""Tests for dark concurrent execution (5c).

``_submit_dark_probes_early`` submits probes via a ThreadPoolExecutor
before Phase I.  ``_drain_dark_probes`` waits with a bounded timeout,
applies verdicts under ``result._lock``, and returns handled ids so
``_run_dark_verification`` skips them.
"""

from __future__ import annotations

from contextlib import ExitStack

import threading
from pathlib import Path
from typing import Any
from unittest.mock import patch

from core.audit.orchestrator import (
    OrchestratorConfig,
    OrchestratorResult,
    ReviewOutcome,
    _drain_dark_probes,
    _submit_dark_probes_early,
)


def _config(tmp_path: Path) -> OrchestratorConfig:
    d = tmp_path / "out"
    d.mkdir(exist_ok=True)
    return OrchestratorConfig(
        out_dir=str(d),
        target_path=str(tmp_path),
        immediate_verify=True,
    )


def _outcome(
    *,
    status: str = "dark",
    file: str = "a.c",
    function: str = "foo",
    hypothesis: str = "overflow",
    body: str = "heap overflow",
    cwe: str = "",
) -> ReviewOutcome:
    rr: dict[str, Any] = {"status": status, "body": body}
    if cwe:
        rr["cwe_class"] = cwe
    return ReviewOutcome(
        file=file, function=function, status=status,
        body=body, hypothesis=hypothesis,
        review_result=rr,
    )


from core.audit.dark_verify import DarkVerifyResult


class _VerifyResult(DarkVerifyResult):
    """Typed independent-oracle stand-in for application-path tests."""

    def __init__(self, verdict: str, match_detail: str = "", finding_key="a.c:foo"):
        super().__init__(finding_key=finding_key, verdict=verdict,
                         match_detail=match_detail, violation_observed=verdict == "confirmed")



class TestSubmitDarkProbes:
    def test_no_client_returns_empty(self, tmp_path):
        result = OrchestratorResult(outcomes=[_outcome()])
        outcomes, futures, executor = _submit_dark_probes_early(
            result, _config(tmp_path), llm_client=None,
            include_diagnostics=True,
        )
        assert outcomes == []
        assert futures == []
        assert executor is None

    def test_no_eligible_outcomes(self, tmp_path):
        o = _outcome(status="clean")
        result = OrchestratorResult(outcomes=[o])

        def client(prompt, system):
            return "witness"

        with patch("core.audit.orchestrator.dark_verify_applicable",
                   return_value=False, create=True):
            outcomes, futures, executor = _submit_dark_probes_early(
                result, _config(tmp_path), llm_client=client,
                include_diagnostics=True,
            )
        assert outcomes == []
        assert futures == []
        assert executor is None

    def test_dark_outcomes_submitted(self, tmp_path):
        """Dark-status outcomes are eligible and futures are created."""
        o1 = _outcome(status="dark", file="a.c", function="f1")
        o2 = _outcome(status="dark", file="b.c", function="f2")
        result = OrchestratorResult(outcomes=[o1, o2])

        def _fake_build_witness_prompt(**kw):
            return "prompt", "system"

        def _fake_parse_witness_response(resp, **kw):
            return None

        with (
            patch("core.audit.orchestrator.build_witness_prompt",
                  side_effect=_fake_build_witness_prompt, create=True),
            patch("core.audit.orchestrator.parse_witness_response",
                  side_effect=_fake_parse_witness_response, create=True),
            patch("core.audit.orchestrator.language_for_file",
                  return_value="c", create=True),
            ExitStack() as cleanup,
        ):
            outcomes, futures, executor = _submit_dark_probes_early(
                result, _config(tmp_path),
                llm_client=lambda p, s: "response",
                include_diagnostics=True,
            )
            if executor is not None:
                cleanup.callback(executor.shutdown, wait=True)
            assert len(outcomes) == 2
            assert len(futures) == 2
            assert executor is not None
            # Collect results while the callback dependencies remain owned.
            for f in futures:
                f.result(timeout=5)


class TestDrainDarkProbes:
    def test_empty_futures_noop(self, tmp_path):
        result = OrchestratorResult(outcomes=[])
        handled = _drain_dark_probes(
            result, _config(tmp_path), [], [], None,
        )
        assert handled == set()

    def test_confirmed_promotes_to_finding(self, tmp_path):
        """A confirmed probe promotes dark→finding with correct counters."""
        o = _outcome(status="dark")
        result = OrchestratorResult(
            outcomes=[o], dormant=1, findings=0,
        )
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            fut = executor.submit(lambda: _VerifyResult("confirmed"))
            fut.result()  # Wait for completion.

            handled = _drain_dark_probes(
                result, _config(tmp_path),
                dark_outcomes=[o],
                futures=[fut],
                executor=executor,
            )
            assert id(o) in handled
            assert o.status == "finding"
            assert result.findings == 1
            assert result.dormant == 0
            assert "dark_verify:sanitizer-violation" in (o.evidence_tool or "")

    def test_nonreproduction_preserves_dark(self, tmp_path):
        """A failed witness prediction leaves the original dark verdict."""
        o = _outcome(status="dark")
        result = OrchestratorResult(
            outcomes=[o], dormant=1, clean=0,
        )
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            fut = executor.submit(lambda: _VerifyResult("refuted"))
            fut.result()

            handled = _drain_dark_probes(
                result, _config(tmp_path),
                dark_outcomes=[o],
                futures=[fut],
                executor=executor,
            )
            assert id(o) in handled
            assert o.status == "dark"
            assert result.clean == 0
            assert result.dormant == 1

    def test_none_result_handled_but_no_verdict(self, tmp_path):
        """A probe returning None is still marked handled (no duplicate)."""
        o = _outcome(status="dark")
        result = OrchestratorResult(outcomes=[o], dormant=1)
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            fut = executor.submit(lambda: None)
            fut.result()

            handled = _drain_dark_probes(
                result, _config(tmp_path),
                dark_outcomes=[o], futures=[fut], executor=executor,
            )
            assert id(o) in handled
            assert o.status == "dark"
            assert result.dormant == 1

    def test_timeout_abandons_slow_probes(self, tmp_path):
        """Probes exceeding the timeout are cancelled and not applied."""
        o = _outcome(status="dark")
        result = OrchestratorResult(outcomes=[o], dormant=1)
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            barrier = threading.Event()

            def _slow():
                barrier.wait(timeout=10)
                return _VerifyResult("confirmed")

            try:
                fut = executor.submit(_slow)

                handled = _drain_dark_probes(
                    result, _config(tmp_path),
                    dark_outcomes=[o], futures=[fut], executor=executor,
                    timeout=0.1,
                )
                barrier.set()  # Release the blocked thread.
                assert id(o) in handled  # Submitted work is never retried after timeout.
                assert o.status == "dark"
                assert result.dormant == 1
            finally:
                barrier.set()

    def test_counter_consistency_under_concurrency(self, tmp_path):
        """Multiple confirmed probes applied serially maintain counter
        consistency even though futures completed on different threads."""
        outcomes = [_outcome(status="dark", function=f"f{i}") for i in range(5)]
        result = OrchestratorResult(
            outcomes=outcomes, dormant=5, findings=0,
        )
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            futures = [
                executor.submit(lambda o=o: _VerifyResult("confirmed", finding_key=f"{o.file}:{o.function}"))
                for o in outcomes
            ]
            concurrent.futures.wait(futures, timeout=5)

            handled = _drain_dark_probes(
                result, _config(tmp_path),
                dark_outcomes=outcomes, futures=futures, executor=executor,
            )
            assert len(handled) == 5
            assert result.findings == 5
            assert result.dormant == 0
            assert all(o.status == "finding" for o in outcomes)

    def test_results_file_written(self, tmp_path):
        """Drain writes dark-verify-early-results.json when probes apply."""
        import json
        import concurrent.futures

        o = _outcome(status="dark")
        result = OrchestratorResult(outcomes=[o], dormant=1)
        cfg = _config(tmp_path)

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            fut = executor.submit(lambda: _VerifyResult("confirmed"))
            fut.result()

            _drain_dark_probes(
                result, cfg,
                dark_outcomes=[o], futures=[fut], executor=executor,
            )
            results_path = Path(cfg.out_dir) / "dark-verify-early-results.json"
            assert results_path.exists()
            data = json.loads(results_path.read_text())
            assert len(data) == 1
            assert data[0]["verdict"] == "confirmed"


class TestDarkHandledSkip:
    """_run_dark_verification skips outcomes already handled by drain."""

    def test_handled_ids_excluded(self, tmp_path, monkeypatch):
        """Outcomes whose id() is in dark_handled are not re-probed."""
        import core.audit.orchestrator as _orch

        o1 = _outcome(status="dark", function="f1")
        o2 = _outcome(status="dark", function="f2")
        result = OrchestratorResult(outcomes=[o1, o2])

        probed: list[str] = []

        def _fake_build(*, file, function, hypothesis, body, language, model_id=""):
            probed.append(function)
            return "prompt", "system"

        def _fake_parse(resp, *, finding_key, file, function, language):
            return None

        monkeypatch.setattr(
            "core.audit.orchestrator.build_witness_prompt",
            _fake_build, raising=False,
        )
        monkeypatch.setattr(
            "core.audit.orchestrator.parse_witness_response",
            _fake_parse, raising=False,
        )
        monkeypatch.setattr(
            "core.audit.orchestrator.language_for_file",
            lambda f: "c", raising=False,
        )
        monkeypatch.setattr(
            "core.audit.orchestrator.dark_verify_applicable",
            lambda _: False, raising=False,
        )

        _orch._run_dark_verification(
            result, _config(tmp_path),
            llm_client=lambda p, s: "resp",
            dark_handled={id(o1)},
            include_diagnostics=True,
        )
        assert "f1" not in probed


class TestExecutorLifetime:
    def test_submit_failure_shuts_down_and_cancels_queued(
            self, tmp_path, monkeypatch):
        """A failing submit must not leave earlier-queued probes
        runnable behind the raise: shutdown with cancel_futures."""
        import concurrent.futures as cf

        import pytest

        calls: dict[str, Any] = {}

        class _Boom(Exception):
            pass

        class _FakeExecutor:
            def __init__(self, max_workers: int) -> None:
                self.submits = 0

            def submit(self, fn: Any, *args: Any) -> Any:
                self.submits += 1
                if self.submits == 2:
                    raise _Boom("second submit fails")
                return cf.Future()

            def shutdown(self, wait: bool = True, *,
                         cancel_futures: bool = False) -> None:
                calls["shutdown"] = {
                    "wait": wait, "cancel_futures": cancel_futures,
                }

        monkeypatch.setattr(cf, "ThreadPoolExecutor", _FakeExecutor)
        o1 = _outcome(file="a.c", function="f1")
        o2 = _outcome(file="b.c", function="f2")
        result = OrchestratorResult(outcomes=[o1, o2])
        with pytest.raises(_Boom):
            _submit_dark_probes_early(
                result, _config(tmp_path),
                llm_client=lambda p, s: "response",
                include_diagnostics=True,
            )
        assert calls["shutdown"] == {"wait": False, "cancel_futures": True}

    def test_post_pass_finally_retires_dark_executor(self):
        """The post-pass finally must retire the executor on EVERY
        exit path (an exception between the early submit and the 5c
        drain abandoned a live LLM-probe pool), and the executor name
        must be bound BEFORE that try so the finally can never
        NameError on an early exception."""
        import ast
        import inspect

        import core.audit.orchestrator as _orch

        tree = ast.parse(inspect.getsource(_orch))
        retiring = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Try) and node.finalbody:
                dumped = ast.dump(
                    ast.Module(body=node.finalbody, type_ignores=[]))
                if "_dark_executor" in dumped and "shutdown" in dumped:
                    retiring = node
                    break
        assert retiring is not None, (
            "no finally retires the dark-probe executor"
        )
        # cancel_futures: queued probes must not start behind the exit.
        shutdown_calls = [
            n for n in ast.walk(retiring)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "shutdown"
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == "_dark_executor"
        ]
        assert shutdown_calls, "finally does not call _dark_executor.shutdown"
        kw = {k.arg: getattr(k.value, "value", None)
              for k in shutdown_calls[0].keywords}
        assert kw.get("cancel_futures") is True
        inits = [
            n.lineno for n in ast.walk(tree)
            if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "_dark_executor"
                    for t in n.targets)
            and isinstance(n.value, ast.Constant)
            and n.value.value is None
        ]
        assert inits, "no `_dark_executor = None` initialisation found"
        assert min(inits) < retiring.lineno, (
            "_dark_executor must be initialised before the retiring try"
        )
