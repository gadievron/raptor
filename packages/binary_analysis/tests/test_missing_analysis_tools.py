"""A program that nothing looked at is never shown as an empty success."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from core.startup import extras
from packages.binary_analysis import cli, radare2_understand

BOTH_MISSING = {"r2_bin": None, "has_r2pipe": False, "has_r2ghidra": False,
                "available": False, "decompiler": None}
NO_MODULE = {**BOTH_MISSING, "r2_bin": "/usr/bin/r2"}
NO_PROGRAM = {**BOTH_MISSING, "has_r2pipe": True}


@pytest.fixture
def program(tmp_path: Path) -> Path:
    path = tmp_path / "sample"
    path.write_bytes(b"\x7fELF" + b"\x00" * 128)
    path.chmod(0o755)
    return path


@pytest.mark.parametrize(("found", "named", "not_named"), [
    (NO_MODULE, ["module r2pipe is missing", "radare2 itself is installed", "--extra r2pipe"],
     ["radare2 is missing"]),
    (NO_PROGRAM, ["program radare2 is missing", "install"], ["r2pipe"]),
    (BOTH_MISSING, ["program radare2 and the Python module r2pipe are missing",
                    "--extra r2pipe"], []),
])
def test_the_message_names_only_what_is_missing(found, named, not_named) -> None:
    text = radare2_understand.missing_parts_message(found)
    assert all(part in text for part in named), text
    assert not any(part in text for part in not_named), text


@pytest.mark.fresh_process  # Really runs readelf.
@pytest.mark.parametrize("command", ["map", "investigate"])
def test_a_run_without_r2pipe_fails_with_the_reason(
    command, program, tmp_path, monkeypatch, capfd,
) -> None:
    monkeypatch.setattr(radare2_understand, "probe_capability", lambda: dict(NO_MODULE))
    out = tmp_path / "out"

    assert cli.main([command, str(program), "--out", str(out)]) == 1

    shown = capfd.readouterr()
    assert "was not examined: the Python module r2pipe is missing" in shown.err
    assert "--extra r2pipe" in shown.err
    assert "Traceback" not in shown.err + shown.out
    assert "Summary:" not in shown.out
    record = json.loads((out / ".raptor-run.json").read_text())
    assert record["status"] == "failed"
    assert not (out / "map-result.json").exists()


@pytest.mark.fresh_process  # Really runs readelf.
def test_a_failure_of_radare2_itself_is_not_a_success(
    program, tmp_path, monkeypatch, capfd,
) -> None:
    def stopped(*_args, **_kwargs):
        msg = "r2 command 'aaa' exceeded 600s"
        raise TimeoutError(msg)

    monkeypatch.setattr("packages.binary_analysis.pipeline.analyse_binary_context", stopped)

    assert cli.main(["map", str(program), "--out", str(tmp_path / "out")]) == 1

    shown = capfd.readouterr()
    assert "was not examined: radare2 failed: TimeoutError: r2 command 'aaa' exceeded" in shown.err
    assert "Traceback" not in shown.err


@pytest.mark.fresh_process  # Really runs readelf.
def test_a_finished_trace_counts_and_the_missing_part_is_named(
    program, tmp_path, monkeypatch, capfd,
) -> None:
    monkeypatch.setattr(radare2_understand, "probe_capability", lambda: dict(NO_MODULE))

    def traced(*, kind, output_dir, **_kwargs):
        output_dir.mkdir(parents=True, exist_ok=True)
        return {"kind": kind, "status": "completed", "output_dir": str(output_dir)}

    monkeypatch.setattr(cli, "_run_active_phase", traced)
    out = tmp_path / "out"

    assert cli.main(["investigate", str(program), "--runtime", "--out", str(out)]) == 0

    shown = capfd.readouterr().out
    assert "Not examined statically" in shown
    assert "r2pipe is missing" in shown
    payload = json.loads((out / "map-result.json").read_text())
    assert "r2pipe is missing" in payload["static_analysis_missing"]


def test_the_install_command_fits_the_environment(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(extras, "_ROOT", tmp_path)
    monkeypatch.setattr(sys, "base_prefix", "/usr")

    monkeypatch.setattr(sys, "prefix", str(tmp_path / ".venv"))
    assert extras.extra_install_command("r2pipe") == (
        f"cd {tmp_path} && uv sync --locked --inexact --extra r2pipe")

    monkeypatch.setattr(sys, "prefix", "/home/someone/venv")
    monkeypatch.setattr(sys, "executable", "/home/someone/venv/bin/python")
    assert extras.extra_install_command("r2pipe") == (
        f"cd {tmp_path} && uv pip install --python /home/someone/venv/bin/python "
        "-r pyproject.toml --extra r2pipe")

    monkeypatch.setattr(sys, "prefix", "/usr")
    assert extras.extra_install_command("r2pipe").endswith(
        "--extra r2pipe && source .venv/bin/activate")
