"""Original source/API setup manifest hints; no setup program is executed."""
from pathlib import Path

import pytest

from core.inventory.library_detection import (
    detect_library_target, detect_target_kind, resolve_library_mode,
)


def _observe(tmp_path: Path, text: str, monkeypatch):
    monkeypatch.delenv("RAPTOR_TARGET_KIND", raising=False)
    (tmp_path / "setup.py").write_text(text)
    kind, reason = detect_target_kind(str(tmp_path))
    enabled, _ = detect_library_target(str(tmp_path))
    resolved = resolve_library_mode("auto", str(tmp_path))
    assert resolved["kind"] == kind
    assert enabled == resolved["enabled"]
    return kind, reason, enabled


def test_setup_comment_is_not_a_package_declaration(tmp_path, monkeypatch):
    kind, reason, enabled = _observe(tmp_path, "# packages=['demo']\nvalue = 1\n", monkeypatch)
    assert isinstance(reason, str) and reason
    assert (kind, enabled) == ("unknown", False)


@pytest.mark.parametrize("text", [
    '# py_modules=["demo"]\n',
    '"""packages=["demo"]"""\n',
    'note = "py_modules = [demo]"\n',
    'note = """usage:\npackages=[demo]\n"""\n',
    'note = r"packages=[demo]"\n',
    'note = f"packages=[demo]"\n',
], ids=["comment", "docstring", "string", "multiline", "raw", "fstring"])
def test_setup_noncode_package_words_do_not_enable_library(tmp_path, monkeypatch, text):
    assert _observe(tmp_path, text, monkeypatch)[0::2] == ("unknown", False)


@pytest.mark.parametrize("text", [
    "setup(packages=['demo'])\n",
    "setup(py_modules=['demo'])\n",
    "packages = find_packages()\n",
    "# packages=['noise']\nsetup(packages=['demo'])\n",
    "note='py_modules=[]'\nsetup(packages=['demo'])\n",
], ids=["packages", "py-modules", "assignment", "comment-plus-code", "string-plus-code"])
def test_real_setup_keyword_hints_remain(tmp_path, monkeypatch, text):
    assert _observe(tmp_path, text, monkeypatch)[0::2] == ("library", True)


def test_setup_console_scripts_policy_remains(tmp_path, monkeypatch):
    text = "setup(packages=['demo'], entry_points={'console_scripts':['demo=demo:main']})\n"
    assert _observe(tmp_path, text, monkeypatch)[0::2] == ("hybrid", True)


def test_setup_cfg_legacy_hint_policy_unchanged(tmp_path, monkeypatch):
    monkeypatch.delenv("RAPTOR_TARGET_KIND", raising=False)
    (tmp_path / "setup.cfg").write_text("[options]\npackages = find:\n")
    assert detect_target_kind(str(tmp_path))[0] == "library"


def test_incomplete_python_preserves_legacy_hint(tmp_path, monkeypatch):
    assert _observe(tmp_path, "setup(packages=['demo']\n", monkeypatch)[0::2] == ("library", True)


@pytest.mark.parametrize("separator", ["\u2028", "\x85"], ids=["unicode-line-separator", "unicode-next-line"])
def test_token_rows_are_physical_lf_rows(tmp_path, monkeypatch, separator):
    text = 'note = "left' + separator + 'right"\nother = "packages=[demo]"\n'
    assert _observe(tmp_path, text, monkeypatch)[0::2] == ("unknown", False)
