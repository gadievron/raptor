"""GitHub job summaries for the pytest wall-clock guard."""

from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def timing(pytestconfig, monkeypatch, tmp_path):
    root = Path(__file__).resolve().parents[3]
    plugin = pytestconfig.pluginmanager.getplugin(str(root / "conftest.py"))
    assert plugin is not None
    target = tmp_path / "summary"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(target))
    monkeypatch.setattr(plugin, "_slow_test_threshold", 10.0)
    monkeypatch.setattr(plugin, "_slow_test_warnings", [])
    monkeypatch.setattr(plugin, "_slow_test_overruns", [])
    monkeypatch.setattr(plugin, "_summary_phases", [])

    def record(name, duration, phase="call", budget=None):
        properties = [] if budget is None else [(plugin._WALL_BUDGET_PROP, budget)]
        plugin.pytest_runtest_logreport(SimpleNamespace(
            nodeid=name, duration=duration, when=phase, user_properties=properties,
        ))

    return plugin, record, target, SimpleNamespace(config=SimpleNamespace(stash=pytest.Stash()))


def test_each_phase_uses_its_own_limit(timing):
    plugin, record, target, session = timing
    target.write_text("Existing text\n", encoding="utf-8")
    record("boundary", 6)
    record("raised boundary", 12, budget=20)
    record("ignored", 30, "teardown")
    record("test_a", 6.01, "setup")
    record("test_b", 13, budget=20)
    record("test_c", 11)
    plugin._write_phase_time_summary(session)
    assert target.read_text(encoding="utf-8").splitlines() == [
        "Existing text", "", "### Test phases over 60% of their time limit", "",
        "<pre>", "13.000s / 20s  call  test_b", "11.000s / 10s  call  test_c",
        "6.010s / 10s  setup  test_a", "</pre>",
    ]
    assert plugin._slow_test_overruns == [("test_c", "call", 11)]
    assert ("boundary", "call", 6) in plugin._slow_test_warnings


def test_controller_lists_only_twenty_slowest_phases(timing):
    plugin, record, target, session = timing
    for seconds in range(7, 30):
        record("test[<x>\n]", seconds)
    plugin._write_phase_time_summary(SimpleNamespace(config=SimpleNamespace(workerinput={})))
    assert not target.exists()
    plugin._write_phase_time_summary(session)
    assert target.read_text(encoding="utf-8").splitlines()[4:-1] == [
        f"{seconds}.000s / 10s  call  test[&lt;x&gt; ]" for seconds in range(29, 9, -1)
    ]


def test_empty_or_unavailable_summary_is_harmless(timing, monkeypatch):
    plugin, record, target, session = timing
    record("boundary", 6)
    plugin._write_phase_time_summary(session)
    assert not target.exists()
    record("overrun", 11)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(target.parent))
    plugin._write_phase_time_summary(session)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")
    plugin._write_phase_time_summary(session)
    assert plugin._slow_test_overruns == [("overrun", "call", 11)]


def test_child_of_a_fresh_process_test_leaves_the_list_to_its_parent(timing):
    plugin, record, target, session = timing
    record("slow", 9)
    session.config.stash[plugin._fresh_process._REPORTS_KEY] = "reports"
    plugin._write_phase_time_summary(session)
    assert not target.exists()
