"""Compile the reviewed SQLite migrations for graph reader ownership tests."""

import ast
import hashlib
from pathlib import Path
from types import CodeType

_SCHEMA_SHA256 = "10786d74a487c3f08c96707d06b51a20151cf7c29ddfe1b98291e8caaf7aab8f"


def reviewed_graph_schema(root: Path) -> CodeType:
    """Check the four definitions in file order before compiling a fresh schema."""
    store = root / "core/understand_graph/store.py"
    store_text = store.read_text()
    schema_names = {"_execute_statements", "_migrate_1", "_migrate_3", "_migrate_4"}
    schema_nodes: list[ast.stmt] = [
        n
        for n in ast.parse(store_text).body
        if isinstance(n, ast.FunctionDef) and n.name in schema_names
    ]
    assert len(schema_nodes) == 4
    segments = []
    for node in schema_nodes:
        text = ast.get_source_segment(store_text, node)
        assert text is not None
        segments.append(text)
    assert hashlib.sha256("\n".join(segments).encode()).hexdigest() == _SCHEMA_SHA256
    return compile(ast.Module(body=schema_nodes, type_ignores=[]), str(store), "exec")
