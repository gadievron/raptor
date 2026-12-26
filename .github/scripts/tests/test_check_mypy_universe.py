"""Detector-correctness tests for the runtime-universe mypy gate."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
_SCRIPT = _SCRIPTS_DIR / "check_mypy_universe.py"


@pytest.fixture(scope="module")
def gate():
    with module_registry_scope("check_mypy_universe") as modules:
        modules.pop("check_mypy_universe", None)
        original_sys_path = sys.path
        try:
            sys.path = [str(_SCRIPTS_DIR), *original_sys_path]
            import check_mypy_universe as mod

            if mod.__file__ is None or Path(mod.__file__).resolve() != _SCRIPT:
                raise ImportError("check_mypy_universe resolved outside the repository")
            if (mod.__spec__ is None or mod.__spec__.origin is None
                    or Path(mod.__spec__.origin).resolve() != _SCRIPT):
                raise ImportError("check_mypy_universe has a foreign import origin")
            return mod
        finally:
            sys.path = original_sys_path


def _plant(repo: Path) -> None:
    """A minimal synthetic repo exercising every target class."""
    (repo / "core" / "sub").mkdir(parents=True)
    (repo / "core" / "sub" / "mod.py").write_text("x = 1\n")
    (repo / "libexec").mkdir()
    (repo / "libexec" / "raptor-tool").write_text(
        "#!/usr/bin/env python3\nx = 1\n")
    (repo / "libexec" / "raptor-wrapper").write_text(
        "#!/usr/bin/env bash\necho hi\n")
    (repo / "raptor.py").write_text("x = 1\n")


class TestTargetDerivation:
    def test_py_bearing_root_becomes_a_directory_target(self, gate, tmp_path):
        _plant(tmp_path)
        targets = gate.mypy_targets(tmp_path)
        assert "core" in targets
        # The .py file rides the directory — passing it explicitly
        # would bypass the pyproject exclude adjudication.
        assert "core/sub/mod.py" not in targets

    def test_launcher_and_entry_module_are_explicit(self, gate, tmp_path):
        _plant(tmp_path)
        targets = gate.mypy_targets(tmp_path)
        assert "libexec/raptor-tool" in targets
        assert "raptor.py" in targets

    def test_non_python_launcher_stays_out(self, gate, tmp_path):
        _plant(tmp_path)
        targets = gate.mypy_targets(tmp_path)
        assert "libexec/raptor-wrapper" not in targets
        assert "libexec" not in targets  # no .py members, never a dir target

    def test_empty_universe_refuses(self, gate, tmp_path):
        with pytest.raises(ValueError, match="empty"):
            gate.mypy_targets(tmp_path)

    def test_real_repo_covers_every_runtime_root(self, gate):
        """The commission pin: the nightly's target set is DERIVED from
        runtime_universe.RUNTIME_ROOTS — root-set drift must fail here."""
        ru = sys.modules["runtime_universe"]  # loaded by the gate fixture
        targets = gate.mypy_targets(ru.repo_root())
        for root in ru.RUNTIME_ROOTS:
            assert root in targets or any(
                t.startswith(root + "/") for t in targets
            ), f"runtime root {root!r} is absent from the mypy target set"
        assert "raptor.py" in targets  # repo-root entry modules ride along


class TestReportParsing:
    def test_counts_key_on_path_and_code(self, gate):
        out = (
            "pkg/a.py:10: error: Bad thing  [assignment]\n"
            "pkg/a.py:20:5: error: Other bad thing  [assignment]\n"
            "pkg/a.py:30: error: Different class  [arg-type]\n"
            "pkg/a.py:30: note: a note line is not an error\n"
            "Found 3 errors in 1 file (checked 42 source files)\n"
        )
        errors, checked = gate.parse_report(out)
        assert errors == Counter(
            {"pkg/a.py::assignment": 2, "pkg/a.py::arg-type": 1})
        assert checked == 42

    def test_clean_summary_parses(self, gate):
        errors, checked = gate.parse_report(
            "Success: no issues found in 7 source files\n")
        assert errors == Counter() and checked == 7

    def test_missing_summary_raises(self, gate):
        with pytest.raises(ValueError, match="summary"):
            gate.parse_report("pkg/a.py:1: error: Boom  [misc]\n")


class TestBaselineSemantics:
    def test_growth_over_recorded_fails(self, gate, capsys):
        rc = gate.compare(Counter({"a.py::misc": 2}),
                          Counter({"a.py::misc": 1}), "b.json")
        assert rc == 1
        assert "a.py::misc" in capsys.readouterr().out

    def test_unrecorded_observed_key_fails(self, gate):
        rc = gate.compare(Counter({"new.py::misc": 1}), Counter(), "b.json")
        assert rc == 1

    def test_paid_debt_warns_but_passes(self, gate, capsys):
        rc = gate.compare(Counter(), Counter({"a.py::misc": 3}), "b.json")
        assert rc == 0
        assert "WARN" in capsys.readouterr().out

    def test_exact_match_is_quietly_green(self, gate, capsys):
        rc = gate.compare(Counter({"a.py::misc": 1}),
                          Counter({"a.py::misc": 1}), "b.json")
        assert rc == 0
        assert "WARN" not in capsys.readouterr().out

    def test_absent_baseline_is_pre_adoption_empty(self, gate, tmp_path):
        recorded, doc = gate.load_baseline(tmp_path / "nope.json")
        assert recorded == Counter() and doc == {}

    @pytest.mark.parametrize("body", [
        "{not json",
        '{"errors": []}',
        '{"errors": {"k": "3"}}',
        '{"errors": {"k": -1}}',
        '["errors"]',
    ])
    def test_corrupt_baseline_fails_closed(self, gate, tmp_path, body):
        p = tmp_path / "b.json"
        p.write_text(body)
        with pytest.raises(ValueError):
            gate.load_baseline(p)

    def test_zero_count_rows_do_not_grant_headroom(self, gate, tmp_path):
        p = tmp_path / "b.json"
        p.write_text(json.dumps({"errors": {"a.py::misc": 0}}))
        recorded, _ = gate.load_baseline(p)
        assert "a.py::misc" not in recorded

    def test_write_baseline_round_trips_the_note(self, gate, tmp_path):
        p = tmp_path / "b.json"
        p.write_text(json.dumps({"note": "keep me", "errors": {}}))
        gate.write_baseline(p, Counter({"a.py::misc": 1}))
        doc = json.loads(p.read_text())
        assert doc["note"] == "keep me"
        assert doc["errors"] == {"a.py::misc": 1}

    def test_write_baseline_refuses_corrupt_existing(self, gate, tmp_path):
        p = tmp_path / "b.json"
        p.write_text("{not json")
        with pytest.raises(SystemExit) as exc:
            gate.write_baseline(p, Counter())
        assert exc.value.code == 2
