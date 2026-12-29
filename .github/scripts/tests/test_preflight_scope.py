"""Check file selection, pytest results and cleanup in the preflight runner."""
from __future__ import annotations

import importlib
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree, mock_module_registry

_SCRIPT = Path(__file__).resolve().parents[1] / "preflight_scope.py"


@pytest.fixture(scope="module")
def ps():
    with fresh_module_tree('preflight_scope'):
        with patch.object(sys, 'path', [str(_SCRIPT.parent), *sys.path]):
            mod = importlib.import_module('preflight_scope')
        if not isinstance(mod.__file__, str) or Path(mod.__file__).resolve() != _SCRIPT:
            raise ImportError('Preflight helper resolved outside script directory')
        if mod.__spec__ is None or mod.__spec__.loader is None:
            raise ImportError("Preflight helper has no source loader")
        if (not isinstance(mod.__spec__.origin, str)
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


@pytest.mark.parametrize('failure', [False, True])
def test_pytest_api_restores_borrowed_path_and_cwd(ps, tmp_path, failure):
    from types import ModuleType

    borrowed_path = sys.path
    contents = list(sys.path)
    cwd = Path.cwd()
    fake_pytest = ModuleType('pytest')
    seen = []

    def main(files):
        assert sys.path[0] == str(tmp_path)
        assert Path.cwd() == tmp_path
        seen.append(files)
        if failure:
            raise RuntimeError('owned pytest failure')
        # Empty selection on the run, collectable on the vacuity probe.
        return 0 if files[0] == '--collect-only' else 5

    fake_pytest.main = main
    with mock_module_registry({'pytest': fake_pytest}):
        if failure:
            with pytest.raises(RuntimeError, match='owned pytest failure'):
                ps.run_tests(['test with\nnewline.py'], tmp_path)
        else:
            assert ps.run_tests(['test with\nnewline.py'], tmp_path) == 5
    probe = ['--collect-only', '-q', '-m', '', 'test with\nnewline.py']
    assert seen == ([['test with\nnewline.py']] if failure
                    else [['test with\nnewline.py'], probe])
    assert sys.path is borrowed_path
    assert sys.path == contents
    assert Path.cwd() == cwd


@pytest.mark.parametrize('collectable', [True, False])
def test_empty_selection_is_green_only_while_files_still_collect(
        ps, tmp_path, collectable, capsys):
    """rc=5 (all cases deselected by the default markers) may skip
    green ONLY while the changed files still collect under no marker
    filter; zero cases under no filter is a collection regression or
    dead files and must fail, not skip."""
    from types import ModuleType
    fake_pytest = ModuleType('pytest')
    fake_pytest.main = (
        lambda files: (0 if collectable else 5)
        if files[0] == '--collect-only' else 5)
    with mock_module_registry({'pytest': fake_pytest}):
        status = ps.run_tests(['tests/test_slow_only.py'], tmp_path)
    if collectable:
        assert status == 5
    else:
        assert status == 1
        assert 'zero cases' in capsys.readouterr().err
