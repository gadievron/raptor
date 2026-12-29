"""Presentation and import lifetime of the launch-contract checker."""

from __future__ import annotations

import inspect
import sys
from pathlib import Path
from unittest.mock import patch

from core.testing.module_registry import fresh_module_tree, module_registry_scope

# Use the same fixture as the closure tests without collecting their test cases.
_OWNER = Path(__file__).resolve().with_name("test_check_launch_contracts.py")
with fresh_module_tree("test_check_launch_contracts"), patch.object(
    sys, "path", [str(_OWNER.parent), *sys.path]
):
    import test_check_launch_contracts as _closure

    if (_closure.__file__ is None or Path(_closure.__file__).resolve() != _OWNER
            or _closure.__spec__ is None or _closure.__spec__.loader is None
            or _closure.__spec__.origin is None
            or Path(_closure.__spec__.origin).resolve() != _OWNER):
        raise ImportError("Launch checker fixture belongs to a different source tree")
    gate = _closure.gate


def test_checker_fixture_restores_missing_import():
    name = "check_launch_contracts"
    before = sys.path
    with module_registry_scope(name) as modules:
        modules.pop(name, None)
        checker = inspect.unwrap(_closure.gate)()
        assert name not in modules
        assert sys.path is before
        assert Path(checker.__file__).resolve() == _closure._SCRIPT.resolve()


def test_report_is_bounded(gate) -> None:
    items = [f"item-{i}" for i in range(gate._REPORT_LIMIT + 7)]
    line = gate._bounded(items, "label")
    assert "(+7 more)" in line
    assert "item-0" in line and f"item-{gate._REPORT_LIMIT}" not in line


def test_path_diagnostics_escape_control_characters(gate):
    path = "line\n::warning::\r\tname.py"
    report = gate._bounded([path], "paths")
    assert repr(path) in report
    assert "\n" not in report and "\r" not in report and "\t" not in report
