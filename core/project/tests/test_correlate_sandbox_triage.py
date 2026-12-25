"""Tests for _correlate_sandbox_triage — campaign-level aggregation of
sandbox denial triage across runs."""

import json
import unittest

import pytest

from core.sandbox import summary as summary_mod
from core.sandbox.triage import triage_run
from pathlib import Path
from tempfile import TemporaryDirectory

from core.project.correlate import _correlate_sandbox_triage


@pytest.fixture(autouse=True)
def _isolated_mac_key(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))


def _write_run(base: Path, name: str, triage: dict, *,
               target: str = "/src/app",
               ts: str = "2026-09-20T00:00:00",
               with_triage: bool = True) -> Path:
    d = base / name
    d.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, str]] = []
    templates = {
        "escape_primitives": {"type": "seccomp", "cmd": "ptrace"},
        "network_probing": {"type": "network", "cmd": "curl h1"},
        "udp_egress": {"type": "udp", "cmd": "dns query"},
        "filesystem_escape": {"type": "write", "path": "/etc/passwd"},
        "routine": {"type": "write", "path": "/tmp/x"},
    }
    for category, template in templates.items():
        records.extend(dict(template) for _ in range(triage.get(category, {}).get("count", 0)))
    if not records:
        records = [{"type": "write", "path": "/tmp/allowed", "verdict": "allow"}]
    summary_mod.record_run_posture(d, mount_ns_active=True, restrict_reads=False)
    summary_mod._assemble_and_write_summary(
        d, records=records, refusals=[], corrupt_lines=0,
        inode_mismatch=False, planted_object="")
    (d / ".raptor-run.json").write_text(json.dumps({
        "target_path": target,
        "started_at": ts,
        "command": "agentic",
    }))
    if with_triage:
        triage_run(d, allow_legacy=False)
    return d


def _triage(escape=0, network=0, udp=0, fs=0, routine=0,
            severity="routine"):
    t = {}
    cats = [
        ("escape_primitives", escape, ["ptrace"]),
        ("network_probing", network, ["curl h1"]),
        ("udp_egress", udp, ["dns query"]),
        ("filesystem_escape", fs, ["/etc/passwd"]),
        ("routine", routine, ["write:/tmp/x"]),
    ]
    for cat, count, ex in cats:
        t[cat] = {"count": count, "examples": ex[:count] if count else []}
    t["severity"] = severity
    return t


class TestCorrelateNoData(unittest.TestCase):
    def test_returns_none_with_empty_list(self):
        self.assertIsNone(_correlate_sandbox_triage([]))

    def test_malformed_summary_is_degraded_not_silent(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp) / "run1"
            d.mkdir()
            (d / "sandbox-summary.json").write_text("{}")
            (d / ".raptor-run.json").write_text(json.dumps({
                "target_path": "/x", "started_at": "t", "command": "scan",
            }))
            result = _correlate_sandbox_triage([d])
            self.assertEqual(result["integrity"], "degraded")
            self.assertEqual(result["campaign_severity"], "elevated")

    def test_returns_none_when_no_summary_file(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp) / "run1"
            d.mkdir()
            self.assertIsNone(_correlate_sandbox_triage([d]))


class TestSingleRun(unittest.TestCase):
    def test_single_run_critical(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            d = _write_run(base, "r1",
                           _triage(escape=2, severity="critical"))
            result = _correlate_sandbox_triage([d])
            self.assertIsNotNone(result)
            self.assertEqual(result["campaign_severity"], "critical")
            t = result["targets"]["/src/app"]
            self.assertEqual(t["runs_with_triage"], 1)
            self.assertEqual(t["categories"]["escape_primitives"]["runs_seen"], 1)
            self.assertEqual(
                t["categories"]["escape_primitives"]["trend"], "new")

    def test_single_run_routine(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            d = _write_run(base, "r1",
                           _triage(routine=3, severity="routine"))
            result = _correlate_sandbox_triage([d])
            self.assertEqual(result["campaign_severity"], "routine")


class TestMultiRun(unittest.TestCase):
    def test_persistence_and_trend(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            dirs = [
                _write_run(base, f"r{i}",
                           _triage(escape=1, severity="critical"),
                           ts=f"2026-09-{20+i:02d}T00:00:00")
                for i in range(5)
            ]
            result = _correlate_sandbox_triage(dirs)
            t = result["targets"]["/src/app"]
            sig = t["categories"]["escape_primitives"]
            self.assertEqual(sig["runs_seen"], 5)
            self.assertEqual(sig["persistence"], 1.0)
            self.assertEqual(sig["trend"], "stable")

    def test_resolved_trend(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            dirs = [
                _write_run(base, "r0",
                           _triage(escape=1, severity="critical"),
                           ts="2026-09-20T00:00:00"),
                _write_run(base, "r1",
                           _triage(escape=1, severity="critical"),
                           ts="2026-09-21T00:00:00"),
                _write_run(base, "r2",
                           _triage(severity="routine"),
                           ts="2026-09-22T00:00:00"),
                _write_run(base, "r3",
                           _triage(severity="routine"),
                           ts="2026-09-23T00:00:00"),
                _write_run(base, "r4",
                           _triage(severity="routine"),
                           ts="2026-09-24T00:00:00"),
            ]
            result = _correlate_sandbox_triage(dirs)
            sig = result["targets"]["/src/app"]["categories"]["escape_primitives"]
            self.assertEqual(sig["trend"], "resolved")
            self.assertEqual(sig["runs_seen"], 2)

    def test_new_trend(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            dirs = [
                _write_run(base, "r0",
                           _triage(severity="routine"),
                           ts="2026-09-20T00:00:00"),
                _write_run(base, "r1",
                           _triage(severity="routine"),
                           ts="2026-09-21T00:00:00"),
                _write_run(base, "r2",
                           _triage(udp=3, severity="elevated"),
                           ts="2026-09-22T00:00:00"),
                _write_run(base, "r3",
                           _triage(udp=2, severity="elevated"),
                           ts="2026-09-23T00:00:00"),
            ]
            result = _correlate_sandbox_triage(dirs)
            sig = result["targets"]["/src/app"]["categories"]["udp_egress"]
            self.assertEqual(sig["trend"], "new")


class TestPerTarget(unittest.TestCase):
    def test_separate_targets(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            d1 = _write_run(base, "r1",
                            _triage(escape=1, severity="critical"),
                            target="/src/app-a")
            d2 = _write_run(base, "r2",
                            _triage(severity="routine"),
                            target="/src/app-b")
            result = _correlate_sandbox_triage([d1, d2])
            self.assertIn("/src/app-a", result["targets"])
            self.assertIn("/src/app-b", result["targets"])
            self.assertEqual(
                result["targets"]["/src/app-a"]["campaign_severity"], "critical")
            self.assertEqual(
                result["targets"]["/src/app-b"]["campaign_severity"], "routine")
            self.assertEqual(result["campaign_severity"], "critical")


class TestPersistenceUpgrade(unittest.TestCase):
    def test_no_upgrade_below_4_runs(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            dirs = [
                _write_run(base, f"r{i}",
                           _triage(network=5, severity="routine"),
                           ts=f"2026-09-{20+i:02d}T00:00:00")
                for i in range(3)
            ]
            result = _correlate_sandbox_triage(dirs)
            self.assertEqual(
                result["targets"]["/src/app"]["campaign_severity"], "routine")

    def test_upgrade_at_4_runs(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            dirs = [
                _write_run(base, f"r{i}",
                           _triage(network=5, severity="routine"),
                           ts=f"2026-09-{20+i:02d}T00:00:00")
                for i in range(4)
            ]
            result = _correlate_sandbox_triage(dirs)
            # network_probing present in all 4 runs → persistence 1.0 > 0.5
            # but network_probing count=5 (≤5 threshold) → per-run severity
            # is "routine". Persistence upgrade: routine → elevated.
            self.assertEqual(
                result["targets"]["/src/app"]["campaign_severity"], "elevated")


class TestSeverityHistory(unittest.TestCase):
    def test_capped_at_50(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            dirs = [
                _write_run(base, f"r{i:03d}",
                           _triage(severity="routine"),
                           ts=f"2026-{(i // 28) + 1:02d}-{(i % 28) + 1:02d}T00:00:00",
                           with_triage=False)
                for i in range(60)
            ]
            result = _correlate_sandbox_triage(dirs)
            target = result["targets"]["/src/app"]
            history = target["severity_history"]
            # Keep all 60 authenticated summaries. The cap belongs to campaign
            # correlation; a derived report adds no evidence to this case.
            self.assertEqual(target["runs_total"], 60)
            self.assertEqual(target["runs_with_triage"], 60)
            self.assertEqual(target["runs_unknown"], 0)
            self.assertEqual(len(history), 50)
            self.assertEqual([entry["run"] for entry in history],
                             [f"r{i:03d}" for i in range(10, 60)])


if __name__ == "__main__":
    unittest.main()
