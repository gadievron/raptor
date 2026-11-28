"""Standalone /fuzz emits the /validate crash handoff artifact.

Regression: ``crashes_for_validation.json`` was produced only by the
agentic fuzz phase; a standalone fuzz run left nothing for a later
/validate on the same target to import.
"""

from pathlib import Path

import pytest


def test_emit_validate_handoff_reuses_agentic_producer(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import raptor_agentic
    import raptor_fuzzing

    calls: dict[str, object] = {}

    def _fake(*, binary_path: Path, fuzzing_result: dict,
              fuzz_out: Path, limit: int) -> dict:
        calls["binary_path"] = binary_path
        calls["fuzzing_result"] = fuzzing_result
        calls["limit"] = limit
        artifact = Path(fuzz_out) / "crashes_for_validation.json"
        artifact.write_text("{}", encoding="utf-8")
        return {"findings": artifact}

    monkeypatch.setattr(
        raptor_agentic, "_prepare_fuzz_crashes_for_validate", _fake)

    crashes = tmp_path / "crashes"
    crashes.mkdir()
    out = tmp_path / "out"
    out.mkdir()

    result = raptor_fuzzing._emit_validate_handoff(
        tmp_path / "app", crashes, out, 10)

    assert result == out / "crashes_for_validation.json"
    assert result.exists()
    assert calls["fuzzing_result"] == {"crashes_dir": str(crashes)}
    assert calls["limit"] == 10


def test_emit_validate_handoff_skips_without_crashes_dir(
        tmp_path: Path) -> None:
    import raptor_fuzzing

    assert raptor_fuzzing._emit_validate_handoff(
        tmp_path / "app", None, tmp_path, 10) is None


def test_emit_validate_handoff_swallows_producer_failure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Best-effort contract: a handoff failure never degrades the run."""
    import raptor_agentic
    import raptor_fuzzing

    def _boom(**kwargs: object) -> dict:
        raise RuntimeError("replay sandbox unavailable")

    monkeypatch.setattr(
        raptor_agentic, "_prepare_fuzz_crashes_for_validate", _boom)

    crashes = tmp_path / "crashes"
    crashes.mkdir()
    assert raptor_fuzzing._emit_validate_handoff(
        tmp_path / "app", crashes, tmp_path, 10) is None
