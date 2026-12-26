"""Original config-location helper terminal behavior; no config/key file reads."""
from pathlib import Path

import pytest

from core.llm import detection
from core.llm.budget_errors import LLMBudgetExceededError
from core.sandbox import _protected_paths


@pytest.mark.parametrize("seam", ["resolver", "abspath", "realpath"])
def test_original_models_config_preserves_exact_budget(monkeypatch, seam):
    original = LLMBudgetExceededError("synthetic terminal")
    calls = []

    def fail(*args, **kwargs):
        calls.append(seam)
        raise original

    caught = None
    with monkeypatch.context() as patch:
        patch.delenv("RAPTOR_CONFIG", raising=False)
        patch.setattr(detection, "_models_config_path", lambda: Path("/synthetic/config.json"))
        if seam == "resolver":
            patch.setattr(detection, "_models_config_path", fail)
        else:
            patch.setattr(_protected_paths.os.path, seam, fail)
        try:
            _protected_paths.models_config_read_paths()
        except LLMBudgetExceededError as error:
            caught = error
    assert calls == [seam]
    assert caught is original


@pytest.mark.parametrize("error_type", [OSError, RuntimeError, ValueError])
def test_original_models_config_ordinary_locator_failure_stays_optional(monkeypatch, error_type):
    def fail():
        raise error_type("synthetic locator failure")

    monkeypatch.setattr(detection, "_models_config_path", fail)
    assert _protected_paths.models_config_read_paths() == ()


def test_original_models_config_spellings_remain_deduplicated(monkeypatch):
    with monkeypatch.context() as patch:
        patch.delenv("RAPTOR_CONFIG", raising=False)
        patch.setattr(detection, "_models_config_path", lambda: Path("/synthetic/config.json"))
        patch.setattr(_protected_paths.os.path, "realpath", lambda path: "/synthetic/config.json")
        result = _protected_paths.models_config_read_paths()
    assert result == ("/synthetic/config.json",)
