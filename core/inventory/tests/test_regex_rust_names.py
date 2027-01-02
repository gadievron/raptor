"""The Rust driver translates all function names with one tool call."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from core.inventory.binary_oracle_corpora import regex_rust


def test_names_go_to_one_call_and_keep_their_own_translation(monkeypatch):
    calls = []

    def tool(cmd, *, input_text, **_kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout=input_text.replace("_Z", "plain "))

    monkeypatch.setattr(regex_rust, "run_tool", tool)
    assert regex_rust._filt_names({"_Zb", "_Za", "main"}) == {
        "_Za": "plain a", "_Zb": "plain b", "main": "main"}
    assert calls == [["c++filt"]]
    assert regex_rust._filt_names(set()) == {}
    assert len(calls) == 1


@pytest.mark.parametrize("result", [
    SimpleNamespace(returncode=1, stdout="a\nb\n"),
    SimpleNamespace(returncode=0, stdout="only one\n"),
    subprocess.TimeoutExpired("c++filt", 60),
])
def test_a_failed_call_never_assigns_wrong_names(monkeypatch, result):
    def tool(*_args, **_kwargs):
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(regex_rust, "run_tool", tool)
    assert regex_rust._filt_names({"_Za", "_Zb"}) == {}


def test_a_toolchain_in_the_home_folder_is_used_directly(tmp_path, monkeypatch):
    toolchain = tmp_path / "toolchains/stable"
    (toolchain / "bin").mkdir(parents=True)

    def sysroot(path, returncode=0):
        monkeypatch.setattr(regex_rust, "subprocess", SimpleNamespace(
            TimeoutExpired=subprocess.TimeoutExpired,
            run=lambda *_args, **_kwargs: SimpleNamespace(returncode=returncode, stdout=f"{path}\n")))
        return regex_rust._home_toolchain()

    assert sysroot(toolchain) is None  # No cargo in it.
    (toolchain / "bin/cargo").write_text("")
    assert sysroot(toolchain) == toolchain
    assert sysroot(toolchain, returncode=1) is None
    assert sysroot("/usr") is None
    assert sysroot("") is None
