"""``raptor-ghidra decompile`` finds an import and tells its failures apart."""

from __future__ import annotations

import json
from argparse import Namespace

import pytest

from packages.ghidra.model import REDatabase, REFunction
from packages.ghidra.tests.test_cli_exception_relays import _load_cli


@pytest.fixture
def ask(tmp_path, monkeypatch, capsys):
    """Ask for one function, without pyghidra and without a known import."""
    import packages.ghidra.context_inject as context_inject
    import packages.ghidra.detect as detect

    cli = _load_cli(monkeypatch)
    project = tmp_path / "ghidra-project" / "prog" / "raptor.gpr"
    project.parent.mkdir(parents=True)
    project.write_text("")
    database = REDatabase(
        source_tool="ghidra", binary_path=str(tmp_path / "prog"), architecture="x86:64",
        functions=[REFunction(name="copy_name", address=0x1139, size=16,
                              decompilation="int copy_name(void) { return 1; }"),
                   REFunction(name="total", address=0x1159, size=16)])
    (tmp_path / "re-database.json").write_text(json.dumps(database.to_dict()))
    monkeypatch.setattr(context_inject, "_load_cached_redb", lambda _gpr: None)
    monkeypatch.setattr(detect, "pyghidra_available", lambda: False)
    monkeypatch.setattr(detect, "prefer_in_process", lambda: False)

    def answer(function, import_dir=None):
        code = cli._cmd_decompile(Namespace(
            gpr=project, function=function, program=None, timeout=5, import_dir=import_dir))
        shown = capsys.readouterr()
        return code, shown.out, shown.err

    return answer


@pytest.mark.parametrize("function", ["copy_name", "0x1139"])
def test_the_code_of_a_named_import_is_shown(ask, tmp_path, function):
    code, out, _err = ask(function, tmp_path)
    assert code == 0
    assert "int copy_name(void)" in out


@pytest.mark.parametrize(("function", "imported", "said", "advice"), [
    ("nothing", True, "no function nothing in the saved import", False),
    ("total", True, "total is in the saved import, but without decompiled code", True),
    ("copy_name", False, "no saved import of this project was found", True),
])
def test_each_failure_has_its_own_message(ask, tmp_path, function, imported, said, advice):
    code, out, err = ask(function, tmp_path if imported else None)
    assert (code, out) == (1, "")
    assert said in err
    assert ("--import-dir" in err) is advice
    assert ("--extra pyghidra" in err) is advice


def test_a_folder_without_an_import_is_named(ask, tmp_path):
    code, _out, err = ask("copy_name", tmp_path / "other")
    assert code == 1
    assert "no readable import" in err


def test_a_program_elsewhere_does_not_hide_the_message(ask, tmp_path):
    (tmp_path / "prog").write_bytes(b"\x7fELF")
    code, _out, err = ask("total", tmp_path)
    assert code == 1
    assert "refusing to disassemble it" in err
    assert "total is in the saved import, but without decompiled code" in err


@pytest.mark.parametrize(("known", "said"), [
    ("failed", "main is in the project, but Ghidra could not decompile it"),
    ("missing", "no function main in the project"),
    ("reference", "main is only a reference to code elsewhere"),
])
def test_ghidra_itself_tells_the_cases_apart(ask, monkeypatch, known, said):
    import packages.ghidra.session as session

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *_error):
            return None

        def open(self, *_args, **_options):
            return None

        def decompile_function(self, *_args, **_options):
            return None

        def why_no_code(self, _function):
            return known

    monkeypatch.setattr(session, "GhidraSession", Session)
    assert said in ask("main")[2]


@pytest.mark.parametrize(("function", "error", "reason", "said"), [
    ("main", "GhidraServerError", "RuntimeError: decompilation failed: function not found: at 0x4",
     "main is in the project, but Ghidra could not decompile it"),
    ("main", "GhidraServerError", "RuntimeError: function not found: main", "no function main in the project"),
    ("total", "GhidraServerError", "RuntimeError: function not found: total", "try its address: 0x1159"),
    ("main", "GhidraServerDied", "function not found: main", "no function main in the saved import"),
])
def test_the_reason_of_the_sandboxed_server_is_kept(
        ask, tmp_path, monkeypatch, function, error, reason, said):
    import packages.ghidra.detect as detect
    import packages.ghidra.server as server

    class Server:
        def __init__(self, *_args, **_options):
            raise getattr(server, error)(reason)

    monkeypatch.setattr(detect, "pyghidra_available", lambda: True)
    monkeypatch.setattr(server, "GhidraServer", Server)
    assert said in ask(function, tmp_path)[2]
