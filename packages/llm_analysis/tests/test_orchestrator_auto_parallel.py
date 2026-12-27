"""Auto max_parallel resolution routes by dispatch transport.

The named-model path derives from the model's RPM/transport caps; the
unnamed path is Claude Code CLI dispatch, which must use the claudecode
subprocess ceiling (with the tuning override still winning) — not a
hardcoded worker count that drifts from the transport cap.
"""

from __future__ import annotations

from packages.llm_analysis.orchestrator import _resolve_auto_max_parallel


def test_named_model_routes_to_derive_max_workers(monkeypatch):
    calls: list[str] = []

    def _fake_derive(model: str) -> int:
        calls.append(model)
        return 7

    monkeypatch.setattr(
        "core.llm.concurrency.derive_max_workers", _fake_derive,
    )
    assert _resolve_auto_max_parallel("some-model") == 7
    assert calls == ["some-model"]


def test_cc_dispatch_routes_to_cc_worker_cap(monkeypatch):
    monkeypatch.setattr(
        "core.llm.concurrency.derive_cc_max_workers", lambda: 5,
    )

    def _boom(model: str) -> int:
        raise AssertionError("derive_max_workers must not run for CC dispatch")

    monkeypatch.setattr("core.llm.concurrency.derive_max_workers", _boom)
    assert _resolve_auto_max_parallel("") == 5


def test_cc_dispatch_honours_tuning_override(monkeypatch):
    # End-to-end through the real derive_cc_max_workers: tuning wins.
    monkeypatch.setattr(
        "core.llm.concurrency._read_tuning_max_llm_workers", lambda: 9,
    )
    assert _resolve_auto_max_parallel("") == 9


def test_cc_dispatch_default_is_transport_cap(monkeypatch):
    monkeypatch.delenv("RAPTOR_CC_MAX_WORKERS", raising=False)
    monkeypatch.setattr(
        "core.llm.concurrency._read_tuning_max_llm_workers", lambda: None,
    )
    from core.llm.concurrency import CC_MAX_WORKERS_DEFAULT

    assert _resolve_auto_max_parallel("") == CC_MAX_WORKERS_DEFAULT
