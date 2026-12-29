"""Detector-correctness tests for the optional-dep import lint."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPT = (
    Path(__file__).resolve().parents[1] / "check_optional_dep_imports.py"
)

_PYPROJECT_TOML = """\
[project]
name = "test-project"
version = "0.1.0"
dependencies = [
    "requests==2.34.2",
]

[project.optional-dependencies]
llm = [
    "anthropic==0.103.1",
    "botocore==1.43.16",
    "openai==2.30.0",
]
grammars = [
    "tree-sitter==0.25.2",
    "tree-sitter-go==0.25.0",
]

[dependency-groups]
test = [
    "pytest==9.1.1",
    "beautifulsoup4==4.15.0",
    "z3-solver==4.15.4.0",
]
dev = [
    {include-group = "test"},
]
"""


@pytest.fixture(scope="module")
def det():
    with patch.object(sys, "path", [str(_SCRIPT.parent), *sys.path]):
        with module_registry_scope("check_optional_dep_imports"):
            import check_optional_dep_imports as mod
    if mod.__file__ is None or Path(mod.__file__).resolve() != _SCRIPT.resolve():
        raise ImportError("check_optional_dep_imports belongs to a different checkout")
    return mod


def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    (tmp_path / "pyproject.toml").write_text(_PYPROJECT_TOML)
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return tmp_path


def test_module_list_derivation(det, tmp_path):
    root = _tree(tmp_path, {})
    mods = det.optional_modules(root)
    # Commented pins, dash mapped to underscore.
    assert "anthropic" in mods
    assert "botocore" in mods
    assert "tree_sitter" in mods
    assert "tree_sitter_go" in mods
    # Actively installed by the dev dependency group: not optional.
    assert "z3" not in mods
    assert "bs4" not in mods
    # Transitively guaranteed on bare CI (instructor -> openai).
    assert "openai" not in mods
    # Actively pinned in pyproject.toml.
    assert "requests" not in mods


def test_unguarded_module_import_flagged(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": "import botocore.session\n",
    })
    findings, _ = det.scan(root)
    assert "core/llm/tests/test_x.py::botocore" in findings


def test_unguarded_function_level_import_flagged(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "def test_y(monkeypatch):\n"
            "    import botocore.session\n"
            "    assert botocore.session\n"
        ),
    })
    findings, _ = det.scan(root)
    assert "core/llm/tests/test_x.py::botocore" in findings


def test_try_except_import_error_is_guard(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "try:\n"
            "    import botocore  # noqa: F401\n"
            "    _HAS = True\n"
            "except ImportError:\n"
            "    _HAS = False\n"
            "\n"
            "def test_y():\n"
            "    import botocore.session\n"
            "    assert botocore.session\n"
        ),
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_importorskip_is_guard(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import pytest\n"
            'pytest.importorskip("anthropic")\n'
            "import anthropic\n"
        ),
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_sys_modules_stub_is_guard(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import sys\n"
            "import types\n"
            "\n"
            "def test_y(monkeypatch):\n"
            '    stub = types.ModuleType("botocore")\n'
            '    monkeypatch.setitem(sys.modules, "botocore", stub)\n'
            "    import botocore  # the stub\n"
            "    assert botocore is stub\n"
        ),
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_skipif_naming_module_is_guard(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import importlib.util\n"
            "import pytest\n"
            "\n"
            "@pytest.mark.skipif(\n"
            '    importlib.util.find_spec("tree_sitter") is None,\n'
            '    reason="tree_sitter not installed",\n'
            ")\n"
            "def test_y():\n"
            "    import tree_sitter\n"
            "    assert tree_sitter\n"
        ),
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_skipif_reason_mention_is_not_a_guard(det, tmp_path):
    # The module name appears only in the reason STRING; the condition
    # is constant False, so the function-scope import still executes on
    # bare CI. A whole-file text window used to credit this as a guard.
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import pytest\n"
            "\n"
            "@pytest.mark.skipif(\n"
            "    False,\n"
            '    reason="tree_sitter not installed",\n'
            ")\n"
            "def test_y():\n"
            "    import tree_sitter\n"
            "    assert tree_sitter\n"
        ),
    })
    findings, _ = det.scan(root)
    assert "core/llm/tests/test_x.py::tree_sitter" in findings


def test_skipif_cannot_guard_module_level_import(det, tmp_path):
    # Even a genuine availability-probe condition cannot guard a
    # MODULE-level import: collection imports the file (and fails)
    # before any skipif mark is evaluated.
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import importlib.util\n"
            "import pytest\n"
            "import tree_sitter\n"
            "\n"
            "@pytest.mark.skipif(\n"
            '    importlib.util.find_spec("tree_sitter") is None,\n'
            '    reason="tree_sitter not installed",\n'
            ")\n"
            "def test_y():\n"
            "    assert tree_sitter\n"
        ),
    })
    findings, _ = det.scan(root)
    assert "core/llm/tests/test_x.py::tree_sitter" in findings


def test_skipif_for_sibling_module_is_not_a_guard(det, tmp_path):
    # A condition probing tree_sitter_go says nothing about
    # tree_sitter: the token match is whole-word.
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import importlib.util\n"
            "import pytest\n"
            "\n"
            "@pytest.mark.skipif(\n"
            '    importlib.util.find_spec("tree_sitter_go") is None,\n'
            '    reason="grammar not installed",\n'
            ")\n"
            "def test_y():\n"
            "    import tree_sitter\n"
            "    assert tree_sitter\n"
        ),
    })
    findings, _ = det.scan(root)
    assert "core/llm/tests/test_x.py::tree_sitter" in findings


def test_skipif_condition_keyword_form_is_guard(det, tmp_path):
    # pytest accepts skipif(condition=...) — the condition keyword is
    # evidence exactly like a positional condition.
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import importlib.util\n"
            "import pytest\n"
            "\n"
            "@pytest.mark.skipif(\n"
            '    condition=importlib.util.find_spec("tree_sitter") is None,\n'
            '    reason="tree_sitter not installed",\n'
            ")\n"
            "def test_y():\n"
            "    import tree_sitter\n"
            "    assert tree_sitter\n"
        ),
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_submodule_import_maps_to_top_level(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "from tree_sitter_go import language\n"
            "assert language\n"
        ),
    })
    findings, _ = det.scan(root)
    assert "core/llm/tests/test_x.py::tree_sitter_go" in findings


@pytest.mark.parametrize("statement", [
    'importlib.import_module("botocore")',
    'importlib.import_module("botocore.session")',
    '__import__("botocore")',
    "from importlib import import_module\nimport_module('botocore')",
])
def test_dynamic_import_with_literal_name_flagged(det, tmp_path, statement):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": "import importlib\n" + statement + "\n",
    })
    findings, _ = det.scan(root)
    assert "core/llm/tests/test_x.py::botocore" in findings


def test_dynamic_import_in_try_except_is_guarded(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import importlib\n"
            "try:\n"
            '    importlib.import_module("botocore")\n'
            "except ImportError:\n"
            "    pass\n"
        ),
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_dynamic_import_with_computed_name_out_of_scope(det, tmp_path):
    # A computed module name is undecidable statically; mentioning the
    # token elsewhere must not conjure a finding by itself.
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": (
            "import importlib\n"
            'name = "boto" + "core"\n'
            "importlib.import_module(name)\n"
        ),
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_github_tests_tree_is_scanned(det, tmp_path):
    root = _tree(tmp_path, {
        ".github/tests/test_controls.py": "import anthropic\n",
        ".github/scripts/tests/test_gate.py": "import botocore\n",
    })
    findings, _ = det.scan(root)
    assert ".github/tests/test_controls.py::anthropic" in findings
    assert ".github/scripts/tests/test_gate.py::botocore" in findings


def test_non_test_files_ignored(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/providers.py": "import anthropic\n",
    })
    findings, _ = det.scan(root)
    assert findings == {}


def test_non_optional_import_ignored(det, tmp_path):
    root = _tree(tmp_path, {
        "core/llm/tests/test_x.py": "import requests\nimport z3\n",
    })
    findings, _ = det.scan(root)
    assert findings == {}


@pytest.mark.parametrize("statement", [
    "import ａｎｔｈｒｏｐｉｃ",
    "from ａｎｔｈｒｏｐｉｃ import Client",
    "def test_nested():\n    import anthropic",
    "class Suite:\n    import anthropic",
    "try:\n    pass\nfinally:\n    import anthropic",
    "try:\n    pass\nexcept ImportError:\n    import anthropic",
    "try:\n    pass\nexcept ImportError:\n    pass\nelse:\n    import anthropic",
])
def test_import_prescreen_retains_nested_and_unicode_imports(det, tmp_path, statement):
    root = _tree(tmp_path, {"core/tests/test_reader.py": statement + "\n"})
    findings, _ = det.scan(root)
    assert set(findings) == {"core/tests/test_reader.py::anthropic"}


def test_dotted_optional_module_with_continued_import(det, tmp_path):
    root = _tree(tmp_path, {
        "core/tests/test_reader.py": 'from google \\\n    . genai import Client\n',
    })
    project = root / "pyproject.toml"
    project.write_text(project.read_text().replace('"anthropic==0.103.1",', '"google-genai==1.0.0",'))
    findings, mods = det.scan(root)
    assert "google.genai" in mods
    assert findings == {"core/tests/test_reader.py::google.genai": 1}


def test_prescreen_reloads_optional_groups_between_scans(det, tmp_path):
    root = _tree(tmp_path, {"core/tests/test_reader.py": "import new_capability\n"})
    assert det.scan(root)[0] == {}
    project = root / "pyproject.toml"
    project.write_text(project.read_text().replace('"anthropic==0.103.1",', '"new-capability==1.0.0",'))
    findings, mods = det.scan(root)
    assert "new_capability" in mods
    assert findings == {"core/tests/test_reader.py::new_capability": 1}


def test_empty_optional_set_retains_empty_result(det, tmp_path):
    root = _tree(tmp_path, {"core/tests/test_reader.py": "import anthropic\n"})
    (root / "pyproject.toml").write_text('[project]\nname = "empty"\nversion = "0.1.0"\n')
    assert det.scan(root) == ({}, set())


@pytest.mark.parametrize("ancestor", [".out", "build", "data", "fixtures", "tests"])
def test_checkout_ancestors_do_not_change_scan_scope(det, tmp_path, ancestor):
    checkout = tmp_path / ancestor / "checkout"
    checkout.mkdir(parents=True)
    root = _tree(checkout, {
        "core/tests/test_reader.py": "import anthropic\n",
        "core/runtime_reader.py": "import botocore\n",
        "core/tests/fixtures/test_example.py": "import botocore\n",
    })
    findings, _ = det.scan(root)
    assert findings == {"core/tests/test_reader.py::anthropic": 1}


def test_discovery_keeps_root_and_lexical_order(det, tmp_path):
    files = {
        "core/z/tests/test_z.py": "import anthropic\n",
        "core/a/tests/test_a.py": "import anthropic\n",
        "packages/tests/test_pkg.py": "import anthropic\n",
        "engine/tests/test_rule.py": "import anthropic\n",
        "core/tests/build/test_generated.py": "import anthropic\n",
        "core/tests/data/test_sample.py": "import anthropic\n",
    }
    root = _tree(tmp_path, files)
    assert [p.relative_to(root).as_posix() for p in det.iter_test_files(root)] == [
        "core/a/tests/test_a.py", "core/z/tests/test_z.py",
        "packages/tests/test_pkg.py", "engine/tests/test_rule.py",
    ]


def test_discovery_preserves_file_links_without_following_directory_links(det, tmp_path):
    root = _tree(tmp_path, {
        "core/runtime_reader.py": "import anthropic\n",
        "outside/test_hidden.py": "import botocore\n",
    })
    (root / "core/test_link.py").symlink_to(root / "core/runtime_reader.py")
    (root / "core/linked_tests").symlink_to(root / "outside", target_is_directory=True)
    findings, _ = det.scan(root)
    assert findings == {"core/test_link.py::anthropic": 1}


@pytest.mark.parametrize("catalogued", [False, True])
def test_main_refuses_unguarded_import_even_if_catalogued(det, tmp_path, monkeypatch, capsys, catalogued):
    import json
    import sys

    root = _tree(tmp_path, {"core/tests/test_owned.py": "import botocore.session\n"})
    catalogue = tmp_path / "exceptions.json"
    catalogue.write_text(json.dumps({"findings": ["core/tests/test_owned.py::botocore"] if catalogued else []}))
    monkeypatch.setattr(det, "BASELINE_PATH", catalogue, raising=False)
    monkeypatch.setattr(sys, "argv", [str(_SCRIPT), "--root", str(root)])
    assert det.main() == 1
    assert "core/tests/test_owned.py:1:" in capsys.readouterr().err


def test_removed_import_baseline_writer_refuses_without_writing(det, tmp_path, monkeypatch):
    import sys

    root = _tree(tmp_path, {})
    catalogue = tmp_path / "exceptions.json"
    catalogue.write_text("owned unchanged sentinel")
    monkeypatch.setattr(det, "BASELINE_PATH", catalogue, raising=False)
    monkeypatch.setattr(sys, "argv", [str(_SCRIPT), "--root", str(root), "--write-baseline"])
    with pytest.raises(SystemExit) as caught:
        det.main()
    assert caught.value.code == 2
    assert catalogue.read_text() == "owned unchanged sentinel"


def test_main_keeps_guarded_imports_clean_without_catalogue(det, tmp_path, monkeypatch):
    import sys

    root = _tree(tmp_path, {"core/tests/test_owned.py": "try:\n    import botocore.session\nexcept ImportError:\n    pass\n"})
    monkeypatch.setattr(det, "BASELINE_PATH", tmp_path / "absent.json", raising=False)
    monkeypatch.setattr(sys, "argv", [str(_SCRIPT), "--root", str(root)])
    assert det.main() == 0


def test_unparseable_test_file_fails_closed(det, tmp_path):
    # The file spells an optional root, so the text prescreen admits it;
    # the parse failure must then surface, not drop the file from the
    # census.
    root = _tree(tmp_path, {
        "core/llm/tests/test_broken.py":
            "import botocore.session\ndef broken(:\n",
    })
    with pytest.raises(ValueError, match="cannot parse test file"):
        det.scan(root)
