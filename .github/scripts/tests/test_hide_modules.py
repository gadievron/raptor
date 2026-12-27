"""Unit tests for the preflight stub-module writer (hide_modules.py)."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

from core.testing.module_registry import fresh_module_tree

_SCRIPT = Path(__file__).resolve().parents[1] / "hide_modules.py"
_REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def hm():
    with fresh_module_tree("hide_modules"):
        _original_sys_path = sys.path
        try:
            sys.path = [str(_SCRIPT.parent), *_original_sys_path]
            mod = importlib.import_module("hide_modules")
            if not isinstance(mod.__file__, str) or Path(mod.__file__).resolve() != _SCRIPT:
                raise ImportError("hidden-dependency helper resolved outside script directory")
            if (mod.__spec__ is None or not isinstance(mod.__spec__.origin, str)
                    or Path(mod.__spec__.origin).resolve() != _SCRIPT):
                raise ImportError("hidden-dependency helper has an unexpected source origin")
        finally:
            sys.path = _original_sys_path
    return mod




class TestWriteStubs:
    def test_writes_one_stub_per_unique_name(self, hm, tmp_path):
        dest = hm.write_stubs(tmp_path / "stubs", ["bbb", "aaa", "bbb"])
        assert dest == tmp_path / "stubs"
        assert sorted(p.name for p in dest.iterdir()) == ["aaa.py", "bbb.py"]

    def test_stub_body_raises_module_not_found(self, hm, tmp_path):
        dest = hm.write_stubs(tmp_path / "stubs", ["aaa"])
        body = (dest / "aaa.py").read_text(encoding="utf-8")
        with pytest.raises(ModuleNotFoundError) as exc_info:
            exec(compile(body, "aaa.py", "exec"))
        assert "No module named 'aaa'" in str(exc_info.value)
        assert exc_info.value.name == "aaa"

    @pytest.mark.parametrize(
        "bad", ["google.genai", "tree-sitter", "", "1abc", "a b"]
    )
    def test_rejects_non_importable_names(self, hm, tmp_path, bad):
        with pytest.raises(ValueError, match="not importable"):
            hm.write_stubs(tmp_path / "stubs", [bad])
        assert not (tmp_path / "stubs").exists()




class TestNamedSets:
    def test_optional_deps_set(self, hm):
        assert hm.OPTIONAL_DEP_MODULES == (
            "anthropic", "botocore", "instructor", "h2", "sage_sdk",
        )

    def test_tree_sitter_set_derived_from_grammar_pins(self, hm):
        names = hm.tree_sitter_modules(_REPO_ROOT)
        assert "tree_sitter" in names
        assert "tree_sitter_python" in names
        assert all(n.startswith("tree_sitter") for n in names)
        # Core + one wheel per pinned grammar; every name is a valid
        # stub target (write_stubs would reject anything else).
        import tomllib
        manifest = tomllib.loads(
            (_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        )
        grammars = manifest.get("dependency-groups", {}).get("grammars",
            manifest.get("project", {}).get("optional-dependencies", {}).get("grammars", []))
        assert len(names) == len(grammars)
        assert all(hm._NAME_RE.match(n) for n in names)

    def test_tree_sitter_set_requires_pins(self, hm, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            "[dependency-groups]\ngrammars = []\n", encoding="utf-8"
        )
        with pytest.raises(ValueError, match="no distributions"):
            hm.tree_sitter_modules(tmp_path)


class TestCli:
    def test_set_plus_extra_names(self, hm, tmp_path, capsys):
        dest = tmp_path / "stubs"
        rc = hm.main(["--dest", str(dest), "--set", "optional-deps", "extra"])
        assert rc == 0
        written = {p.stem for p in dest.iterdir()}
        assert written == set(hm.OPTIONAL_DEP_MODULES) | {"extra"}
        assert capsys.readouterr().out.strip() == str(dest.resolve())

    def test_nothing_to_hide_is_a_usage_error(self, hm, tmp_path):
        with pytest.raises(SystemExit) as exc_info:
            hm.main(["--dest", str(tmp_path / "stubs")])
        assert exc_info.value.code == 2

    def test_invalid_name_is_a_usage_error(self, hm, tmp_path):
        with pytest.raises(SystemExit) as exc_info:
            hm.main(["--dest", str(tmp_path / "stubs"), "not-a-module"])
        assert exc_info.value.code == 2
