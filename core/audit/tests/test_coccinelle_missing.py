"""An audit says once that Coccinelle is missing, and so does its report."""

import logging
from types import SimpleNamespace

import pytest

from core.audit.capabilities import AuditCapabilities
from core.audit.orchestrator import _say_when_coccinelle_is_missing
from core.audit.report import generate_report, write_markdown_report
from packages.coccinelle.not_found import RUN_NOTE

_C = {"files": [{"path": "main.py"}, {"path": "src/a.c"}]}
_PYTHON = {"files": [{"path": "main.py"}, {"path": "src/a.go"}]}
_SAID = "semantic rules did not run"


def _say(out, checklist, caplog, *, found=False):
    caplog.clear()
    with caplog.at_level(logging.INFO):
        _say_when_coccinelle_is_missing(SimpleNamespace(out_dir=out), checklist, found=found)
    return caplog.text.count(_SAID)


@pytest.mark.parametrize("name", ["src/a.c", "a.h", "a.cpp", "a.cc", "a.cxx"])
def test_one_line_on_screen_and_in_the_report(tmp_path, caplog, name):
    assert _say(tmp_path, {"files": [{"path": "main.py"}, {"path": name}]}, caplog) == 1
    assert "coccinelle" in caplog.text
    report = generate_report(tmp_path)
    assert report["summary"].count(_SAID) == 1
    text = write_markdown_report(report, tmp_path).read_text(encoding="utf-8")
    assert text.count(_SAID) == 1


@pytest.mark.parametrize("checklist, found", [(_PYTHON, False), (_C, True), ({}, False)])
def test_other_audits_get_no_line(tmp_path, caplog, checklist, found):
    assert _say(tmp_path, checklist, caplog, found=found) == 0
    assert "coccinelle_not_found" not in generate_report(tmp_path)


def test_a_resumed_audit_that_finds_coccinelle_takes_the_line_back(tmp_path, caplog):
    _say(tmp_path, _C, caplog)
    assert (tmp_path / RUN_NOTE).is_file()
    assert _say(tmp_path, _C, caplog, found=True) == 0
    assert _SAID not in generate_report(tmp_path)["summary"]


def test_the_line_changes_nothing_else_in_the_report(tmp_path, caplog):
    before = generate_report(tmp_path)
    _say(tmp_path, _C, caplog)
    after = generate_report(tmp_path)
    after.pop("coccinelle_not_found")
    before.pop("summary")
    after.pop("summary")
    assert after == before


def test_the_list_of_missing_tools_does_not_repeat_it(tmp_path, monkeypatch, caplog, checklist_builds):
    from core.audit import orchestrator

    build = checklist_builds.build({"a.c": "int f(int a) {\n    return a;\n}\n"})
    out = build.make_run_dir(tmp_path / "run")
    monkeypatch.setattr("core.audit.capabilities.probe_capabilities",
                        lambda **_kwargs: AuditCapabilities(semgrep=True))
    monkeypatch.setattr(orchestrator, "_run_mechanical_detectors", lambda *_a, **_k: ({}, set()))
    monkeypatch.setattr(orchestrator, "_resolve_joern_evidence_raw", lambda *_a, **_k: ({}, None))
    config = orchestrator.OrchestratorConfig(
        target_path=build.target, out_dir=out, resume=False, force=True, include_stale=False,
        enable_session_context=False, propagate_constraints=False)
    with caplog.at_level(logging.INFO):
        assert orchestrator._compute_audit_prep(config) is not None
    assert caplog.text.count(_SAID) == 1
    [degraded] = [r.getMessage() for r in caplog.records if "degraded to fallback" in r.getMessage()]
    assert "frida" in degraded and "coccinelle" not in degraded
    assert (out / RUN_NOTE).is_file()
