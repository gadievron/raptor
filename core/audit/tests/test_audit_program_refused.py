"""An audit of a compiled program is refused before it starts."""
import logging
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace

import pytest

from core.audit.program_target import refuse_program
from core.audit.tests.test_audit_target_message import _load_cli
from core.audit.tests.test_resume_binary_target import _make_run_dir
from core.inventory import save_checklist


def _refused(capsys):
    said = capsys.readouterr().err
    assert "No model was asked." in said
    assert "libexec/raptor-audit run FOLDER" in said
    assert "Resume with" not in said and "then resume" not in said
    return said


@pytest.mark.parametrize("name", ["app", "project.gpr"])
@pytest.mark.parametrize("forecast", [False, True])
def test_a_new_audit(tmp_path, capsys, name, forecast):
    program = tmp_path / name
    program.write_bytes(b"\x7fELF" + b"\0" * 60)
    before = sorted(tmp_path.rglob("*"))
    out = tmp_path / "out"
    assert _load_cli().cmd_run(SimpleNamespace(target=str(program), out=str(out), forecast=forecast)) == 1
    said = _refused(capsys)
    assert ("raptor-ghidra import" in said) is (name == "app")
    assert sorted(tmp_path.rglob("*")) == before


def test_a_resume(tmp_path, capsys):
    program = tmp_path / "app"
    program.write_bytes(b"\x7fELF" + b"\0" * 60)
    out = _make_run_dir(tmp_path, program)
    save_checklist(out, {"target_path": str(program), "target_kind": "binary", "files": []})
    assert _load_cli().cmd_resume(SimpleNamespace(out_dir=str(out))) == 1
    assert "cannot continue the audit" in _refused(capsys)


@pytest.fixture
def log_threshold():
    """The script turns off INFO messages for its whole process."""
    before = logging.root.manager.disable
    yield
    logging.disable(before)


@pytest.mark.parametrize("extra", [[], ["--local"], ["--model", "any"]])
def test_the_mode_check_refuses_before_any_run(tmp_path, capsys, monkeypatch, log_threshold, extra):
    program, folder = tmp_path / "app", tmp_path / "src"
    program.write_bytes(b"\x7fELF" + b"\0" * 60)
    folder.mkdir()
    script = Path(__file__).resolve().parents[3] / "libexec" / "raptor-resolve-mode"
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    monkeypatch.setattr(sys, "path", sys.path.copy())
    main = runpy.run_path(str(script))["main"]
    monkeypatch.setattr(sys, "argv", [str(script), "--audit-target", str(program), *extra])
    assert main() == 1
    said = capsys.readouterr()
    assert said.out == "" and "cannot audit a compiled program" in said.err
    monkeypatch.setattr(sys, "argv", [str(script), "--audit-target", str(folder), "--local"])
    assert main() == 0 and capsys.readouterr().out == "in-session\n"


def test_other_targets_are_not_programs(tmp_path):
    (tmp_path / "notes.txt").write_text("text")
    assert not refuse_program(tmp_path) and not refuse_program(tmp_path / "notes.txt")
