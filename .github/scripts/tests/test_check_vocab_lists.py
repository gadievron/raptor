"""Review-candidate detection and advisory CLI behaviour."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPT = Path(__file__).resolve().parents[1] / "check_vocab_lists.py"


@pytest.fixture(scope="module")
def det():
    with patch.object(sys, "path", [str(_SCRIPT.parent), *sys.path]):
        with module_registry_scope("check_vocab_lists", "ast_census", "runtime_universe"):
            import check_vocab_lists as mod
    if mod.__file__ is None or Path(mod.__file__).resolve() != _SCRIPT.resolve():
        raise ImportError("check_vocab_lists belongs to a different checkout")
    return mod


def _tree(tmp_path: Path, rel: str, body: str) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    return tmp_path


BIG_LIST = (
    "_SINKS = frozenset({\n"
    + "".join(f'    "api_fn_{i}",\n' for i in range(12))
    + "})\n"
)

SEED_LIST = (
    "_SEEDS = frozenset({\n"
    + "".join(f'    "api_fn_{i}",\n' for i in range(9))
    + "})\n"
)


class TestDetection:
    def test_big_literal_list_flagged(self, det, tmp_path):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        findings = det.scan_tree(root)
        assert [f.key for f in findings] == ["core/foo.py::_SINKS"]
        assert findings[0].kind == "literal"
        assert findings[0].count == 12

    def test_seed_sized_list_ignored(self, det, tmp_path):
        root = _tree(tmp_path, "core/foo.py", SEED_LIST)
        assert det.scan_tree(root) == []

    def test_alternation_string_flagged(self, det, tmp_path):
        alts = "|".join(f"kapi_{i}" for i in range(11))
        body = f'_RE = re.compile(r"\\b({alts})\\s*\\(")\n'
        root = _tree(tmp_path, "core/foo.py", "import re\n" + body)
        findings = det.scan_tree(root)
        assert [f.kind for f in findings] == ["alternation"]

    def test_prose_with_pipes_not_flagged(self, det, tmp_path):
        segs = " | ".join(f"choice number {i}" for i in range(12))
        root = _tree(tmp_path, "core/foo.py", f'MSG = "{segs}"\n')
        assert det.scan_tree(root) == []

    def test_non_name_lists_ignored(self, det, tmp_path):
        body = (
            "PATHS = [\n"
            + "".join(f'    "/etc/thing-{i}.conf",\n' for i in range(12))
            + "]\n"
        )
        root = _tree(tmp_path, "core/foo.py", body)
        assert det.scan_tree(root) == []

    def test_dunder_all_ignored(self, det, tmp_path):
        body = (
            "__all__ = [\n"
            + "".join(f'    "sym_{i}",\n' for i in range(15))
            + "]\n"
        )
        root = _tree(tmp_path, "core/foo.py", body)
        assert det.scan_tree(root) == []

    def test_qualified_names_count(self, det, tmp_path):
        body = (
            "_SINKS = {\n"
            + "".join(f'    "os.mod_{i}.fn": 1,\n' for i in range(12))
            + "}\n"
        )
        root = _tree(tmp_path, "core/foo.py", body)
        findings = det.scan_tree(root)
        assert len(findings) == 1


class TestAllowedPaths:
    def test_taxonomy_exempt(self, det, tmp_path):
        root = _tree(
            tmp_path, "core/function_taxonomy/__init__.py", BIG_LIST,
        )
        assert det.scan_tree(root) == []

    def test_data_dirs_exempt(self, det, tmp_path):
        root = _tree(tmp_path, "core/audit/data/gen.py", BIG_LIST)
        assert det.scan_tree(root) == []

    def test_tests_and_fixtures_exempt(self, det, tmp_path):
        _tree(tmp_path, "core/audit/tests/test_x.py", BIG_LIST)
        root = _tree(tmp_path, "packages/x/fixtures/f.py", BIG_LIST)
        assert det.scan_tree(root) == []

    def test_outside_py_roots_not_scanned(self, det, tmp_path):
        root = _tree(tmp_path, "docs/example.py", BIG_LIST)
        assert det.scan_tree(root) == []


class TestAdvisory:
    def test_api_candidates_are_reported_without_blocking(self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        assert det.main(["--root", str(root)]) == 0
        output = capsys.readouterr().out
        assert "advisory: 1" in output
        assert "core/foo.py::_SINKS" in output
        assert not list(root.rglob("*baseline*"))

    def test_closed_schema_needs_no_exception_registry(self, det, tmp_path, capsys):
        fields = ["file", "line", "column", "message", "severity", "rule_id",
                  "tool", "version", "code", "language", "fingerprint", "confidence"]
        root = _tree(tmp_path, "core/report.py", "FIELDS = " + repr(fields) + "\n")
        assert det.scan_tree(root)[0].count == 12
        assert det.main(["--root", str(root)]) == 0
        assert "core/report.py::FIELDS" in capsys.readouterr().out

    def test_json_retains_candidate_information(self, det, tmp_path):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        output = tmp_path / "candidates.json"
        assert det.main(["--root", str(root), "--json", str(output)]) == 0
        rows = json.loads(output.read_text())
        assert len(rows) == 1
        assert rows[0]["key"] == "core/foo.py::_SINKS"
        assert rows[0]["kind"] == "literal"
        assert rows[0]["count"] == 12
        assert rows[0]["sample"] == ["api_fn_0", "api_fn_1", "api_fn_10", "api_fn_11", "api_fn_2", "api_fn_3"]

    def test_no_candidates_is_not_an_error(self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/foo.py", SEED_LIST)
        assert det.main(["--root", str(root)]) == 0
        assert "advisory: 0" in capsys.readouterr().out

    def test_bad_root_remains_an_error(self, det, tmp_path, capsys):
        assert det.main(["--root", str(tmp_path / "missing")]) == 2
        assert "bad --root" in capsys.readouterr().err

    def test_unwritable_json_is_not_a_completed_scan(self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        assert det.main(["--root", str(root), "--json", str(tmp_path)]) == 2
        assert "cannot complete advisory scan" in capsys.readouterr().err

    @pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit])
    def test_protected_stops_propagate(self, det, tmp_path, monkeypatch, error):
        def stop(root):
            raise error
        monkeypatch.setattr(det, "scan_tree", stop)
        with pytest.raises(error):
            det.main(["--root", str(tmp_path)])

    def test_retired_refresh_flag_cannot_overwrite_notes(self, det, tmp_path):
        baseline = tmp_path / "vocab_baseline.json"
        original = '{"owned": {"note": "existing work"}}\n'
        baseline.write_text(original)
        with pytest.raises(SystemExit) as exc:
            det.main(["--root", str(tmp_path), "--write-baseline"])
        assert exc.value.code == 2
        assert baseline.read_text() == original


@pytest.mark.parametrize("container", ["list", "tuple", "set", "dict"])
def test_reported_container_suppresses_descendants(det, tmp_path, container):
    names = [f"api_{i!s}" for i in range(12)]
    nested = repr("|".join(f"nested_{i}" for i in range(12)))
    if container == "dict":
        expression = "{" + ",".join(f"{name!r}: {nested}" for name in names) + "}"
    else:
        left, right = {"list": ("[", "]"), "tuple": ("(", ")"), "set": ("{", "}")}[container]
        expression = left + ",".join([*(repr(name) for name in names), nested]) + right
    findings = det.scan_tree(_tree(tmp_path, "core/foo.py", f"OUTER = {expression}\n"))
    assert [(f.key, f.kind, f.count) for f in findings] == [("core/foo.py::OUTER", "literal", 12)]


@pytest.mark.parametrize("expression", [
    "[NAMES]", "(NAMES,)", "{NAMES}", "{'description with spaces': NAMES}",
    "[NAMES for item in items]", "(lambda: NAMES)()",
    "[NAMES, *other]", "dict(key=NAMES)",
])
def test_unreported_expression_retains_nested_findings(det, tmp_path, expression):
    names = repr([f"api_{i}" for i in range(12)])
    expression = expression.replace("NAMES", names)
    findings = det.scan_tree(_tree(tmp_path, "core/foo.py", f"OUTER = {expression}\n"))
    assert [(f.key, f.kind, f.count) for f in findings] == [("core/foo.py::OUTER", "literal", 12)]


def test_pruning_preserves_following_scope_order_and_borrowed_ast(det):
    names = repr([f"api_{i}" for i in range(12)])
    alts = repr("|".join(f"call_{i}" for i in range(11)))
    tree = ast.parse(f"class Owner:\n    FIRST = {names}\n    def second(self):\n        return {alts}\nLAST = {names}\n")
    original = ast.dump(tree, include_attributes=True)
    scanner = det._Scanner("core/foo.py")
    scanner.visit(tree)
    assert [(f.key, f.kind, f.count) for f in scanner.findings] == [
        ("core/foo.py::FIRST", "literal", 12),
        ("core/foo.py::second", "alternation", 11),
        ("core/foo.py::LAST", "literal", 12),
    ]
    assert ast.dump(tree, include_attributes=True) == original
