"""Integration tests: condition extraction against real PythonCFG."""

from __future__ import annotations

import textwrap

import pytest

from core.analysis.cfg_conditions import extract_conditions_from_cfg
from core.analysis.cfg_builder import build_python_cfg

# build_python_cfg(source, function_name) is stdlib-ast based; the
# probe builds a trivial function BY NAME. (A previous probe passed a
# filename as the function name, so it always returned None and this
# whole module skipped forever under a wrong reason.)
_cfg_available = build_python_cfg("def f(): pass", "f") is not None
pytestmark = pytest.mark.skipif(
    not _cfg_available, reason="Python CFG builder unavailable",
)


def _build(source: str, func_name: str = "f"):
    """Build a PythonCFG for one function from inline source."""
    source = textwrap.dedent(source).strip()
    cfg = build_python_cfg(source, func_name)
    if cfg is None:
        raise ValueError(f"function {func_name!r} not found in source")
    return cfg


class TestExtractConditionsFromRealCFG:
    def test_simple_if(self):
        cfg = _build("""
            def f(x):
                if x > 0:
                    return x
                return -x
        """)
        edges = extract_conditions_from_cfg(cfg)
        cond_edges = [e for e in edges if e.condition is not None]
        assert len(cond_edges) >= 2
        texts = {e.condition.text for e in cond_edges}
        assert "x > 0" in texts

    def test_nested_if(self):
        cfg = _build("""
            def f(x, y):
                if x > 0:
                    if y > 0:
                        return x + y
                    return x
                return 0
        """)
        edges = extract_conditions_from_cfg(cfg)
        cond_edges = [e for e in edges if e.condition is not None]
        texts = {e.condition.text for e in cond_edges}
        assert "x > 0" in texts
        assert "y > 0" in texts
