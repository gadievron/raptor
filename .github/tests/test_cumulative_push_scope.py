"""Check push workflow policy and checkpoint timing with a private transport."""

import io
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree
from core.testing.module_views import module_function_view

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = {"tests.yml": "changes", "codeql.yml": "changes",
             "lint.yml": "command-metadata", "sandbox-wrappers.yml": "scope"}


@pytest.fixture
def resolver_with_transport():
    """Give each test a fresh resolver whose API can only use its recorder."""
    path = ROOT / ".github/scripts/ci_push_base.py"
    with fresh_module_tree("ci_push_base"), patch.object(sys, "path", [str(path.parent), *sys.path]):
        import ci_push_base

    if ci_push_base.__file__ is None or Path(ci_push_base.__file__).resolve() != path.resolve():
        raise ImportError("Push resolver belongs to a different checkout")
    if (ci_push_base.__spec__ is None or ci_push_base.__spec__.loader is None
            or ci_push_base.__spec__.origin is None
            or Path(ci_push_base.__spec__.origin).resolve() != path.resolve()):
        raise ImportError("Push resolver has a foreign import origin")

    def build(run):
        return module_function_view(ci_push_base, bindings={"subprocess": SimpleNamespace(run=run)})

    return build


@pytest.mark.parametrize("phase,endpoint", [
    ("checkpoint-run", "repos/private/sentinel/actions/workflows/tests.yml/runs?branch=secret"),
    ("jobs", "repos/private/sentinel/actions/runs/123/jobs?filter=all"),
    ("compare", "repos/private/sentinel/compare/secret-base...secret-head"),
], ids=["runs", "jobs", "compare"])
def test_api_timing_discloses_only_phase(resolver_with_transport, monkeypatch, phase, endpoint):
    calls = []
    ticks = iter([10.0, 10.375])
    output = io.StringIO()

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(stdout='{"ok": true}')

    resolver = resolver_with_transport(run)
    monkeypatch.setattr(resolver, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(resolver, "sys", SimpleNamespace(stderr=output))
    assert resolver._api(endpoint) == {"ok": True}
    assert calls == [(["gh", "api", endpoint], {
        "capture_output": True, "text": True, "timeout": 20, "check": True,
    })]
    assert output.getvalue() == f"Push checkpoint {phase}: 0.375s\n"


@pytest.mark.parametrize("stage", ["clock-start", "clock-end", "format", "stderr"])
@pytest.mark.parametrize("observer_error", [RuntimeError, KeyboardInterrupt, SystemExit],
                         ids=["error", "interrupt", "exit"])
@pytest.mark.parametrize("primary", ["success", "json-error", "api-error"])
def test_api_failure_priority_and_observer_stop_contract(
        resolver_with_transport, monkeypatch, stage, observer_error, primary):
    endpoint = "repos/private/sentinel/compare/base...head"
    calls = []
    primary_error = subprocess.CalledProcessError(7, ["gh", "api", endpoint])
    clock_calls = 0
    observer_failure = observer_error("owned observer stop")

    class BadFormat(float):
        def __format__(self, spec):
            raise observer_failure

    class EndTick:
        def __sub__(self, other):
            return BadFormat(0.375)

    class Sink(io.StringIO):
        def write(self, text):
            if stage == "stderr":
                raise observer_failure
            return super().write(text)

    def clock():
        nonlocal clock_calls
        clock_calls += 1
        if stage == ("clock-start" if clock_calls == 1 else "clock-end"):
            raise observer_failure
        return 10.0 if clock_calls == 1 else EndTick() if stage == "format" else 10.375

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        if primary == "api-error":
            raise primary_error
        return SimpleNamespace(stdout="invalid JSON" if primary == "json-error" else '{"ok": true}')

    resolver = resolver_with_transport(run)
    monkeypatch.setattr(resolver, "time", SimpleNamespace(monotonic=clock))
    monkeypatch.setattr(resolver, "sys", SimpleNamespace(stderr=Sink()))
    protected = observer_error in (KeyboardInterrupt, SystemExit)
    stopped_before_api = protected and stage == "clock-start"
    if stopped_before_api or (protected and primary == "success"):
        with pytest.raises(observer_error) as error:
            resolver._api(endpoint)
        assert error.value is observer_failure
    elif primary == "success":
        assert resolver._api(endpoint) == {"ok": True}
    elif primary == "json-error":
        with pytest.raises(json.JSONDecodeError) as error:
            resolver._api(endpoint)
        assert error.value.doc == "invalid JSON"
    else:
        with pytest.raises(subprocess.CalledProcessError) as error:
            resolver._api(endpoint)
        assert error.value is primary_error
    assert calls == ([] if stopped_before_api else [(["gh", "api", endpoint], {
        "capture_output": True, "text": True, "timeout": 20, "check": True,
    })])


@pytest.mark.parametrize("primary_error", [KeyboardInterrupt("primary"), SystemExit(9)],
                         ids=["keyboard-interrupt", "system-exit"])
@pytest.mark.parametrize("observer_error", [RuntimeError, KeyboardInterrupt, SystemExit])
def test_primary_interrupt_survives_diagnostic_failure(
        resolver_with_transport, monkeypatch, primary_error, observer_error):
    ticks = iter([10.0, 10.375])

    def run(*args, **kwargs):
        raise primary_error

    class Sink:
        def write(self, text):
            raise observer_error("diagnostic failed")

    resolver = resolver_with_transport(run)
    monkeypatch.setattr(resolver, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(resolver, "sys", SimpleNamespace(stderr=Sink()))
    with pytest.raises(type(primary_error)) as error:
        resolver._api("repos/private/sentinel/compare/base...head")
    assert error.value is primary_error


def _job_block(source, name):
    match = re.search(r"^  " + re.escape(name) + r":\n(.*?)(?=^  [A-Za-z][A-Za-z0-9_-]*:|\Z)",
                      source.split("\njobs:\n", 1)[1], re.M | re.S)
    assert match is not None
    return match[1]


@pytest.mark.parametrize("workflow,job", WORKFLOWS.items())
def test_push_policy_is_wired_without_event_before_fallback(workflow, job):
    source = (ROOT / ".github/workflows" / workflow).read_text()
    concurrency = source.split("\nconcurrency:\n", 1)[1].split("\n", 3)[:3]
    expected = "== 'pull_request'" if workflow == "codeql.yml" else "!= 'push'"
    assert "cancel-in-progress: ${{ github.event_name " + expected + " }}" in "\n".join(concurrency)
    block = _job_block(source, job)
    assert "id: push_base" in block
    assert "if: github.event_name == 'push'" in block
    assert f"ci_push_base.py --workflow {workflow}" in block
    assert "name: Record verified push scope v1" in block
    assert "github.event.before" not in block
    assert "actions: read" in block or "actions: read" in source.split("\njobs:\n")[0]
    if workflow in {"tests.yml", "codeql.yml"}:
        assert "BEFORE: ${{ steps.push_base.outputs.base }}" in block
        assert "VERIFIED_COMPARE: ${{ steps.push_base.outputs.compare }}" in block
    else:
        assert "github.event_name != 'push'" in block
        assert "steps.push_base.outputs.base" in block


def test_lint_invariant_rider_also_uses_verified_base():
    source = (ROOT / ".github/workflows/lint.yml").read_text()
    block = _job_block(source, "repo-invariants")
    assert "ci_push_base.py --workflow lint.yml" in block
    assert "steps.push_base.outputs.base" in block and "github.event.before" not in block
    assert "actions: read" in block


@pytest.mark.parametrize("workflow", ["tests.yml", "codeql.yml"])
def test_scope_job_declares_required_metadata_read_permissions(workflow):
    source = (ROOT / ".github/workflows" / workflow).read_text()
    block = _job_block(source, "changes")
    # A job-level permissions map replaces the inherited workflow map.
    permissions = block if "    permissions:\n" in block else source.split("\njobs:\n", 1)[0]
    lines = {line.strip() for line in permissions.splitlines()}
    for role in ("contents", "actions", "pull-requests"):
        assert role + ": read" in lines, f"{workflow}: metadata reader lacks {role}: read"


@pytest.mark.parametrize("primary_kind", ["api", "json"])
@pytest.mark.parametrize("observer_error", [KeyboardInterrupt, SystemExit])
def test_pending_api_or_json_error_keeps_identity(
        resolver_with_transport, monkeypatch, primary_kind, observer_error):
    endpoint = "repos/owned/fixture/compare/base...head"
    primary_error = (subprocess.CalledProcessError(7, ["gh", "api", endpoint])
                     if primary_kind == "api" else json.JSONDecodeError("owned invalid", "invalid", 0))
    observer_failure = observer_error("owned diagnostic stop")
    calls = []
    ticks = iter([10.0, 10.375])

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        if primary_kind == "api":
            raise primary_error
        return SimpleNamespace(stdout="invalid")

    def decode(text):
        assert text == "invalid"
        raise primary_error

    class Sink:
        def write(self, text):
            raise observer_failure

    resolver = resolver_with_transport(run)
    monkeypatch.setattr(resolver, "json", SimpleNamespace(loads=decode))
    monkeypatch.setattr(resolver, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(resolver, "sys", SimpleNamespace(stderr=Sink()))
    with pytest.raises(type(primary_error)) as error:
        resolver._api(endpoint)
    assert error.value is primary_error
    assert calls == [(["gh", "api", endpoint], {
        "capture_output": True, "text": True, "timeout": 20, "check": True,
    })]


@pytest.mark.parametrize("stage", ["clock-start", "clock-end"])
@pytest.mark.parametrize("observer_error", [KeyboardInterrupt, SystemExit])
def test_outer_handled_exception_does_not_hide_new_observer_stop(
        resolver_with_transport, monkeypatch, stage, observer_error):
    endpoint = "repos/owned/fixture/actions/runs/123/jobs?filter=all"
    observer_failure = observer_error("owned observer stop")
    calls = []
    clock_calls = 0

    def clock():
        nonlocal clock_calls
        clock_calls += 1
        if (stage == "clock-start" and clock_calls == 1
                or stage == "clock-end" and clock_calls == 2):
            raise observer_failure
        return 10.0 if clock_calls == 1 else 10.375

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(stdout='{"ok": true}')

    resolver = resolver_with_transport(run)
    monkeypatch.setattr(resolver, "time", SimpleNamespace(monotonic=clock))
    monkeypatch.setattr(resolver, "sys", SimpleNamespace(stderr=io.StringIO()))
    try:
        raise RuntimeError("outer already-handled exception")
    except RuntimeError:
        with pytest.raises(observer_error) as error:
            resolver._api(endpoint)
    assert error.value is observer_failure
    assert calls == ([] if stage == "clock-start" else [(["gh", "api", endpoint], {
        "capture_output": True, "text": True, "timeout": 20, "check": True,
    })])
