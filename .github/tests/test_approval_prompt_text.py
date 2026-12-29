"""Exercise the approval prompt text filters with isolated strings."""

from __future__ import annotations

from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_tests = Path(__file__).resolve().parent
_expected = _tests / 'test_approval_surface_registry.py'
with (
    fresh_module_tree("ast_census"),
    fresh_module_tree("test_approval_surface_registry"),
    patch.object(sys, "path", [str(_tests), *sys.path]),
):
    import test_approval_surface_registry as _registry

    if _registry.__file__ is None or Path(_registry.__file__).resolve() != _expected:
        raise ImportError("Approval registry belongs to a different checkout")
    _spec = _registry.__spec__
    if _spec is None or _spec.loader is None or _spec.origin is None or Path(_spec.origin).resolve() != _expected:
        raise ImportError("Approval registry has a foreign import origin")
    if Path(_registry.iter_calls.__code__.co_filename).resolve() != _tests.parent / "scripts/ast_census.py":
        raise ImportError("Approval registry imported a foreign AST reader")


@pytest.mark.parametrize("prefix", ["", "word_", "é", "9", "\u0301", "\u2003", "#", ".", "K", "😃"])
def test_python_name_filter_preserves_original_boundary_and_spacing_rules(prefix):
    for name in ("input", "confirm", "user_input", "confirmation"):
        for spacing in ("", " ", "\t", "\n", "\\\n", " # comment\n"):
            source = prefix + name + spacing + '("Approve?")\n'
            assert _registry._may_carry_python_prompt(source) == bool(_registry._PY_PROMPT_MENTION.search(source)), source
    # A rejected occurrence must not hide a later genuine call.
    source = prefix + 'input_name()\nuser_confirm()\ninput ("Approve?")\n'
    assert _registry._may_carry_python_prompt(source)


@pytest.mark.parametrize("source", [
    "print('no shell builtin')\n",
    "payload = read_text(path)\n",
    "payload = reader(path)\n",
])
def test_bash_text_filter_skips_unrelated_line_scans(monkeypatch, source):
    def unexpected_line_scan(line):
        pytest.fail("source without a complete read token reached the line detector")

    monkeypatch.setitem(vars(_registry), "_bash_read_has_prompt", unexpected_line_scan)
    assert not _registry._bash_has_prompt(source)


def test_registry_keeps_ordered_tuples_and_optional_defaults(tmp_path):
    path = tmp_path / "surfaces.toml"
    path.write_text(
        'member_ids = ["two", "one"]\n[surfaces."file.py"]\n'
        'lane = "code"\nstatus = "clean"\nnote = "owned"\nmembers = ["two", "one"]\n',
        encoding="utf-8",
    )
    members, entries = _registry._load_registry(path)
    assert members == ("two", "one")
    assert entries == {"file.py": _registry.Entry("code", "clean", "owned", members)}


@pytest.mark.parametrize("extra, error", [
    ('prompts = true', TypeError),
    ('wire_tokens = "single"', TypeError),
    ('members = [7]', TypeError),
    ('misspelled = "token"', TypeError),
    ('[surfaces."file.py"]', ValueError),
])
def test_registry_rejects_invalid_fields_and_duplicate_surfaces(tmp_path, extra, error):
    path = tmp_path / "surfaces.toml"
    path.write_text(
        'member_ids = []\n[surfaces."file.py"]\n'
        'lane = "code"\nstatus = "clean"\nnote = "owned"\n' + extra + "\n",
        encoding="utf-8",
    )
    with pytest.raises(error):
        _registry._load_registry(path)
