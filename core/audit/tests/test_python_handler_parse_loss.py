"""Unavailable Python syntax is not evidence that handlers are absent."""
import pytest

from core.audit import fail_open_lang as lang
from core.audit import fail_open_verify as verify
from core.audit.fail_open_census import run_fail_open_census


@pytest.fixture(autouse=True)
def unavailable_worker(monkeypatch):
    # These cases isolate the original parser-loss contract. Transport and
    # worker recovery are exercised separately without launching native tools.
    from core.inventory import python_parse_worker as worker
    monkeypatch.setattr(worker, "parse_captured_python", lambda source: worker.PythonParseResult("", ""))


@pytest.mark.parametrize(("failure", "reason"), [
    (RecursionError, "parser-resource-limit"),
    (MemoryError, "parser-resource-limit"),
    (SyntaxError, "source-parse-failed"),
    (ValueError, "source-parse-failed"),
])
def test_parse_failure_cannot_refute_or_confirm(monkeypatch, failure, reason):
    def unavailable(*args, **kwargs):
        raise failure()
    monkeypatch.setattr(lang.ast, "parse", unavailable)
    losses = []
    assert lang.python_handlers("def gate(): pass", "gate.py", parse_losses=losses) == []
    assert losses == [reason]
    result = verify._run_python_check("def gate(): pass", "gate.py", "gate", "fails open", None, None)
    assert result.outcome == "inconclusive"
    assert "analysis-incomplete" in result.reason
    assert reason in result.reason


def test_empty_complete_file_has_no_loss():
    losses = []
    assert lang.python_handlers("value = 1", "empty.py", parse_losses=losses) == []
    assert losses == []
    result = verify._run_python_check("def gate(): pass", "gate.py", "gate", "fails open", None, None)
    assert "hypothesis-unbindable" in result.reason


def test_census_records_failed_file_and_keeps_valid_sibling(monkeypatch):
    original = lang.ast.parse
    def parse(source, *args, **kwargs):
        if source == "unavailable":
            raise RecursionError()
        return original(source, *args, **kwargs)
    monkeypatch.setattr(lang.ast, "parse", parse)
    result = run_fail_open_census({"a.py": "unavailable", "b.py": "try:\n    work()\nexcept Exception:\n    pass\n"})
    telemetry = result["telemetry"]
    assert telemetry["files_scanned"] == 2
    assert telemetry["incomplete_files"] == 1
    assert telemetry["parse_failures"] == {"parser-resource-limit": 1}
    assert telemetry["handlers_seen"] == 1


def test_extraction_exhaustion_is_disclosed(monkeypatch):
    def exhausted(*args, **kwargs):
        raise RecursionError()
    monkeypatch.setattr(lang, "_python_handlers_from_tree", exhausted)
    losses = []
    assert lang.python_handlers("value = 1", "gate.py", parse_losses=losses) == []
    assert losses == ["handler-extraction-resource-limit"]


def test_raise_parse_loss_cannot_activate_broad_fallback(monkeypatch):
    handler = lang.python_handlers("try:\n    check()\nexcept Exception:\n    pass\n", "gate.py")[0]
    def exhausted(*args, **kwargs):
        raise RecursionError()
    monkeypatch.setattr(lang.ast, "parse", exhausted)
    losses = []
    assert verify._python_fallibility(handler, "source", parse_losses=losses) is None
    assert losses == ["parser-resource-limit"]
