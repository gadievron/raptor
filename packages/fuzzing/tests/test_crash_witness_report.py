"""Which witness refusals /fuzz may report, and which must end the run."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.security.mac_key import (
    ExistingKeyRefused,
    KeyBusyRefused,
    ParentDataExclusionRefused,
)
from packages.fuzzing import witness_adapter
from packages.fuzzing.orchestrator import FuzzingOrchestrator
import raptor_fuzzing


class _Store:
    def __init__(self, error=None, verified=True):
        self.error, self.verified = error, verified

    def put(self, _witness, _data):
        if self.error:
            raise self.error

    def get_witness(self, _bytes_hash):
        return SimpleNamespace(provenance_verified=self.verified)


@pytest.fixture
def record(tmp_path, monkeypatch):
    monkeypatch.setattr(witness_adapter, "witness_from_crash",
                        lambda *_args, **_kwargs: (SimpleNamespace(bytes_hash="h"), b""))
    crashes = [SimpleNamespace(crash_id="0"), SimpleNamespace(crash_id="1")]
    report = {"crashes": 2, "recorded": 0, "unsigned": 0, "requested": True}

    def run(store):
        raptor_fuzzing._record_crash_witnesses(store, crashes, tmp_path, {}, report)
        return raptor_fuzzing._witness_line(report)
    return run


def test_a_busy_key_is_named(record):
    assert record(_Store(KeyBusyRefused("key not loaded"))) == (
        "0 of 2 recorded, the others NOT recorded: key not loaded")


def test_recorded_crashes_are_counted(record):
    assert record(_Store()) == "2 of 2 recorded"


@pytest.mark.parametrize("refusal", [ExistingKeyRefused, ParentDataExclusionRefused])
def test_uncertain_key_state_is_never_a_missing_record(record, refusal):
    with pytest.raises(refusal):
        record(_Store(refusal("uncertain")))


def test_records_without_a_valid_signature_are_named(record):
    assert record(_Store(verified=False)) == (
        "2 of 2 recorded, 2 of them NOT signed (evidence only)")


def test_a_failed_write_is_no_key_refusal(record):
    assert record(_Store(OSError("disk full"))) == (
        "0 of 2 recorded, the others NOT recorded: see the warnings above")


@pytest.mark.parametrize("wanted", [True, False])
@pytest.mark.parametrize("run, module, runner, recorder", [
    ("_run_atheris", "atheris_runner", "AtherisRunner", "_record_atheris_witnesses"),
    ("_run_cargofuzz", "cargofuzz_runner", "CargoFuzzRunner", "_record_cargofuzz_witnesses"),
    ("_run_jazzer", "jazzer_runner", "JazzerRunner", "_record_jazzer_witnesses"),
])
def test_other_engines_honour_the_flag(tmp_path, monkeypatch, run, module, runner, recorder, wanted):
    monkeypatch.setattr(f"packages.fuzzing.{module}.{runner}", MagicMock())
    monkeypatch.setattr("packages.fuzzing.telemetry.FuzzingTelemetry", MagicMock())
    recorded = MagicMock(return_value=0)
    monkeypatch.setattr(FuzzingOrchestrator, recorder, recorded)
    engine = FuzzingOrchestrator.__new__(FuzzingOrchestrator)
    engine._record_witnesses = wanted
    getattr(engine, run)(MagicMock(), tmp_path, 1, None, None)
    assert recorded.called is wanted
