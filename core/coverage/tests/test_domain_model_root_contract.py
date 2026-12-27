"""Domain-model readers admit object roots without changing JSON parsing."""
import json

import pytest

from core.coverage import journal
from core.json import load_json


@pytest.mark.parametrize("value", [{}, {"invariants": [], "nested": [1, None]}, [], "text", 3, True, None])
def test_domain_model_root(value, tmp_path):
    path = tmp_path / "domain-model.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    assert journal.load_domain_model(tmp_path, run_only=True) == (value if isinstance(value, dict) else None)
    assert load_json(path) == value


def test_domain_model_preserves_dictionary_identity(monkeypatch, tmp_path):
    path = tmp_path / "domain-model.json"
    path.write_text("{}", encoding="utf-8")
    value = {"nested": [None, 1]}
    calls = []

    def load(candidate, **kwargs):
        calls.append((candidate, kwargs))
        return value

    monkeypatch.setattr(journal, "load_json", load)
    assert journal.load_domain_model(tmp_path, run_only=True) is value
    assert calls == [(path, {"max_bytes": journal._MAX_DOMAIN_MODEL_BYTES})]


def test_domain_model_missing_and_malformed(tmp_path):
    assert journal.load_domain_model(tmp_path, run_only=True) is None
    (tmp_path / "domain-model.json").write_text("{broken", encoding="utf-8")
    assert journal.load_domain_model(tmp_path, run_only=True) is None


def test_domain_model_keeps_read_budget(monkeypatch, tmp_path):
    (tmp_path / "domain-model.json").write_text('{"large":"' + "x" * 32 + '"}', encoding="utf-8")
    monkeypatch.setattr(journal, "_MAX_DOMAIN_MODEL_BYTES", 8)
    assert journal.load_domain_model(tmp_path, run_only=True) is None
