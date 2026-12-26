"""Pure original-function controls for the map-grade legacy-record refusal."""

import ast
from contextlib import nullcontext
import json
from pathlib import Path
import sys
from types import ModuleType

import pytest


@pytest.mark.parametrize("operation", ["_cmd_mark", "_cmd_unmark"])
def test_legacy_record_edit_refuses_without_mutation(tmp_path, monkeypatch, capsys, operation):
    source = Path(__file__).resolve().parents[3] / "libexec" / "raptor-coverage-summary"
    raw = source.read_bytes()
    parsed = ast.parse(raw, filename=str(source))
    function = next(node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name == operation)
    code = ast.Module(body=[function], type_ignores=[])
    namespace = {"Path": Path, "sys": sys}
    exec(compile(code, str(source), "exec"), namespace)

    artifact_dir = tmp_path / "legacy-artifacts"
    artifact_dir.mkdir()
    legacy = artifact_dir / "coverage-record.json"
    original = b'[{"tool":"understand","functions_analysed":[]}]'
    legacy.write_bytes(original)
    record = ModuleType("core.coverage.record")
    store = ModuleType("core.coverage.store")
    record.load_records = lambda run: [json.loads(legacy.read_bytes())]

    def no_write(*args, **kwargs):
        pytest.fail("refused legacy data must not be written")

    record.write_record = no_write
    store.coverage_store_lock = lambda path: nullcontext()
    with monkeypatch.context() as scoped:
        scoped.setitem(sys.modules, "core.coverage.record", record)
        scoped.setitem(sys.modules, "core.coverage.store", store)
        with pytest.raises(SystemExit) as stopped:
            namespace[operation](["a.c:f1"], artifact_dir, map_grade=True)
    assert stopped.value.code == 1
    assert "cannot edit legacy list-shaped coverage records" in capsys.readouterr().err
    assert legacy.read_bytes() == original
    assert sorted(path.name for path in artifact_dir.iterdir()) == ["coverage-record.json"]
