"""Pure changed-test-file planning checks for the preflight scoper."""
from __future__ import annotations

import importlib
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_SCRIPT = Path(__file__).resolve().parents[1] / "preflight_scope.py"


@pytest.fixture(scope="module")
def ps():
    with fresh_module_tree('preflight_scope'):
        with patch.object(sys, 'path', [str(_SCRIPT.parent), *sys.path]):
            mod = importlib.import_module('preflight_scope')
        if not isinstance(mod.__file__, str) or Path(mod.__file__).resolve() != _SCRIPT:
            raise ImportError('Preflight helper resolved outside script directory')
        if (mod.__spec__ is None or not isinstance(mod.__spec__.origin, str)
                or Path(mod.__spec__.origin).resolve() != _SCRIPT):
            raise ImportError('Preflight helper has an unexpected source origin')
        return mod


def _tree(root: Path, files: list[str]) -> Path:
    for rel in files:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("", encoding="utf-8")
    return root



class TestChangedTestFiles:
    def test_keeps_only_existing_test_files(self, ps, tmp_path):
        repo = _tree(tmp_path, [
            "core/audit/tests/test_b.py",
            "core/audit/tests/test_a.py",
            "core/audit/validate.py",
            "docs/audit.md",
        ])
        changed = [
            "core/audit/tests/test_b.py",
            "core/audit/tests/test_a.py",
            "core/audit/validate.py",       # not a test
            "docs/audit.md",                # not Python
            "core/audit/tests/test_gone.py",  # deleted in this PR
        ]
        assert ps.changed_test_files(changed, repo) == [
            "core/audit/tests/test_a.py",
            "core/audit/tests/test_b.py",
        ]

    def test_excludes_conftest_and_fixtures(self, ps, tmp_path):
        repo = _tree(tmp_path, [
            "conftest.py",
            "core/audit/tests/conftest.py",
            "core/audit/tests/fixtures/test_app.py",
            "core/audit/tests/test_real.py",
        ])
        changed = [
            "conftest.py",
            "core/audit/tests/conftest.py",
            "core/audit/tests/fixtures/test_app.py",
            "core/audit/tests/test_real.py",
        ]
        assert ps.changed_test_files(changed, repo) == [
            "core/audit/tests/test_real.py",
        ]

    def test_deduplicates(self, ps, tmp_path):
        repo = _tree(tmp_path, ["packages/sca/tests/test_x.py"])
        changed = ["packages/sca/tests/test_x.py"] * 3
        assert ps.changed_test_files(changed, repo) == [
            "packages/sca/tests/test_x.py",
        ]


    def test_private_cases_select_the_driver_once(self, ps, tmp_path):
        worker = "packages/ghidra/tests/worker_server_cases.py"
        driver = "packages/ghidra/tests/test_server.py"
        fixture_repo = _tree(tmp_path, [worker, driver])
        assert ps.changed_test_files([worker, driver, worker], fixture_repo) == [driver]

    def test_private_cases_without_driver_refuse(self, ps, tmp_path):
        worker = "packages/ghidra/tests/worker_server_cases.py"
        fixture_repo = _tree(tmp_path, [worker])
        with pytest.raises(ValueError, match="private.*driver"):
            ps.changed_test_files([worker], fixture_repo)

