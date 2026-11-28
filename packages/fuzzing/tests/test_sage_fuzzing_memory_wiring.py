"""The fuzzing pipeline wires the SAGE-backed memory, not the dead class.

Regression: ``SageFuzzingMemory`` (producer ``record_campaign`` → SAGE,
recallers ``recall_similar`` / ``recall_exploit_patterns``) was a fully
dead subsystem — the autonomous fuzzing path instantiated plain
``FuzzingMemory`` so nothing ever stored to or recalled from the
``raptor-campaigns`` domain.
"""

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _hermetic_env(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SAGE_ENABLED", raising=False)


def test_make_fuzzing_memory_prefers_sage_backed(tmp_path: Path) -> None:
    import raptor_fuzzing
    from core.sage.memory import SageFuzzingMemory

    memory = raptor_fuzzing._make_fuzzing_memory(tmp_path / "mem.json")
    assert isinstance(memory, SageFuzzingMemory)


def test_make_fuzzing_memory_falls_back_on_constructor_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import raptor_fuzzing
    from core.sage import memory as sage_memory
    from packages.autonomous import FuzzingMemory

    def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("sidecar misconfigured")

    monkeypatch.setattr(sage_memory.SageFuzzingMemory, "__init__", _boom)
    memory = raptor_fuzzing._make_fuzzing_memory(tmp_path / "mem.json")
    assert type(memory) is FuzzingMemory


def test_recall_priors_reads_sage_rows(tmp_path: Path) -> None:
    """The planning-time recall consumes what record_campaign produced."""
    import raptor_fuzzing

    class _FakeMemory:
        def __init__(self) -> None:
            self.queries: list[str] = []

        def recall_similar(self, query_text: str) -> list[dict]:
            self.queries.append(query_text)
            return [
                {"content": "Fuzzing campaign for zlib on 2026-01-01. "
                            "Strategy: AFL_CMPLOG. Crashes found: 5."},
                {"content": "row2"}, {"content": "row3"}, {"content": "row4"},
            ]

    fake = _FakeMemory()
    rows = raptor_fuzzing._recall_fuzzing_priors(fake, "zlib")
    assert len(rows) == 3  # capped
    assert "zlib" in fake.queries[0]
    assert "AFL_CMPLOG" in rows[0]["content"]


def test_recall_priors_silent_without_recaller(tmp_path: Path) -> None:
    import raptor_fuzzing
    from packages.autonomous import FuzzingMemory

    memory = FuzzingMemory(tmp_path / "mem.json")
    assert raptor_fuzzing._recall_fuzzing_priors(memory, "zlib") == []
