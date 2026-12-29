"""Detector-correctness tests for the reporting-flag closure gate."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
_SCRIPT = _SCRIPTS_DIR / "check_reporting_commands.py"


@pytest.fixture(scope="module")
def gate():
    with patch.object(sys, "path", [str(_SCRIPTS_DIR), *sys.path]):
        with module_registry_scope("check_reporting_commands", "reporting_command_census"):
            import check_reporting_commands as mod
    if mod.__file__ is None or Path(mod.__file__).resolve() != _SCRIPT.resolve():
        raise ImportError("check_reporting_commands belongs to a different checkout")
    return mod


_HELPER = (
    "def register(parser):\n"
    '    parser.add_argument("--report-format")\n'
    '    parser.add_argument("--report-output")\n'
    '    parser.add_argument("--no-report", action="store_true")\n'
)


def _plant(repo: Path, cli_body: str) -> None:
    (repo / "core").mkdir(parents=True, exist_ok=True)
    (repo / "core" / "report_args.py").write_text(_HELPER)
    (repo / "packages" / "owned").mkdir(parents=True, exist_ok=True)
    (repo / "packages" / "owned" / "cli.py").write_text(cli_body)


_MIXED = """
import argparse
from core.report_args import register
def build():
    root = argparse.ArgumentParser(prog="owned")
    commands = root.add_subparsers()
    good = commands.add_parser("good")
    register(good)
    bad = commands.add_parser("bad")
    return root
"""


class TestRetainedCounts:
    def test_unregistered_leaf_is_counted_and_registered_is_not(
            self, gate, tmp_path):
        _plant(tmp_path, _MIXED)
        retained = gate.retained_counts(tmp_path)
        assert "packages/owned/cli.py::build::bad" in retained
        assert not any(key.endswith("::good") for key in retained)

    def test_empty_census_refuses(self, gate, tmp_path):
        (tmp_path / "core").mkdir()
        (tmp_path / "packages").mkdir()
        (tmp_path / "libexec").mkdir()
        with pytest.raises(ValueError, match="no rows"):
            gate.retained_counts(tmp_path)


class TestBaselineSemantics:
    def test_growth_is_reported(self, gate, tmp_path):
        _plant(tmp_path, _MIXED)
        retained = gate.retained_counts(tmp_path)
        recorded = Counter()  # pre-adoption: everything is new
        grew = sorted(k for k in retained
                      if retained[k] > recorded.get(k, 0))
        assert any(k.endswith("::bad") for k in grew)

    @pytest.mark.parametrize("body", [
        "{not json",
        '{"retained": []}',
        '{"retained": {"k": "3"}}',
        '{"retained": {"k": 0}}',
    ])
    def test_corrupt_baseline_fails_closed(self, gate, tmp_path, body):
        p = tmp_path / "b.json"
        p.write_text(body)
        with pytest.raises(ValueError):
            gate.load_baseline(p)

    def test_absent_baseline_is_pre_adoption_empty(self, gate, tmp_path):
        recorded, doc = gate.load_baseline(tmp_path / "nope.json")
        assert recorded == Counter() and doc == {}

    def test_write_baseline_round_trips_the_note(self, gate, tmp_path):
        p = tmp_path / "b.json"
        p.write_text(json.dumps({"note": "keep me", "retained": {}}))
        gate.write_baseline(p, Counter({"core/x.py::build::cmd": 1}))
        doc = json.loads(p.read_text())
        assert doc["note"] == "keep me"
        assert doc["retained"] == {"core/x.py::build::cmd": 1}

    def test_write_baseline_refuses_on_corrupt_existing(self, gate, tmp_path):
        p = tmp_path / "b.json"
        p.write_text("{not json")
        with pytest.raises(SystemExit) as exc:
            gate.write_baseline(p, Counter())
        assert exc.value.code == 2


class TestCommittedBaseline:
    def test_baseline_shape_and_provenance(self, gate):
        recorded, doc = gate.load_baseline(gate.DEFAULT_BASELINE)
        assert recorded, (
            "committed baseline went empty — if the whole adoption "
            "debt was really paid down, keep this pin honest by "
            "asserting the new state"
        )
        assert doc.get("note", "").strip(), "baseline lost its provenance note"
        assert all(key.count("::") == 2 for key in recorded), (
            "baseline keys must be source::scope::leaf declaration"
        )

    def test_baseline_sources_exist(self, gate):
        repo = Path(__file__).resolve().parents[3]
        recorded, _ = gate.load_baseline(gate.DEFAULT_BASELINE)
        missing = sorted({
            key.split("::", 1)[0] for key in recorded
            if not (repo / key.split("::", 1)[0]).is_file()
        })
        assert not missing, (
            f"baseline rows point at missing source files {missing} — "
            "refresh with --write-baseline"
        )
