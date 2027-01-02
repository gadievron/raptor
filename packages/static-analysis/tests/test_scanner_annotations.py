"""Regression test: bare annotations must not reference TYPE_CHECKING-only names.

On Python <= 3.13 annotations are evaluated eagerly at function definition
time.  A bare ``SemgrepOutputSummary`` (imported only under TYPE_CHECKING)
crashes the import with NameError.  Python 3.14 defers evaluation (PEP 649),
masking the bug.  This test catches it on every version by introspecting
``__annotations__`` directly.
"""

from __future__ import annotations

import importlib
import types
from pathlib import Path


def _load_scanner() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(
        "scanner",
        Path(__file__).resolve().parents[1] / "scanner.py",
        submodule_search_locations=[],
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_scanner_imports_without_nameerror():
    """The module must load without NameError on any Python version."""
    _load_scanner()


def test_not_scanned_annotation_is_string():
    """The SemgrepOutputSummary annotation must be a string forward ref."""
    mod = _load_scanner()
    ann = mod._not_scanned.__annotations__["semgrep"]
    assert isinstance(ann, str), (
        f"Expected a string forward reference, got {type(ann).__name__}: {ann!r}. "
        "Bare annotations referencing TYPE_CHECKING-only names crash Python <= 3.13."
    )
