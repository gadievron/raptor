"""Image native prerequisites are isolated, selected per tier, and fail closed."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _tooling_step(name, tier):
    text = (ROOT / ".github/workflows/_tier.yml").read_text()
    image, runner = text.split("  image:\n", 1)[1].split("  runner:\n", 1)
    heading = f"      - name: {name}\n"
    assert heading not in runner
    assert image.index("      - name: Reconcile deps\n") < image.index(heading)
    assert image.index(heading) < image.index("      - name: Run tests\n")
    block = image.split(heading, 1)[1].split("      - name:", 1)[0]
    assert f"if: inputs.tier == '{tier}'" in block
    script = re.search(r"        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)", block)
    assert script is not None
    return textwrap.dedent(script.group(1))


def _run_tooling(tmp_path, name, tier, *, compilers=(), failure=""):
    script = _tooling_step(name, tier)
    toolbin = tmp_path / "bin"
    toolbin.mkdir()
    calls = tmp_path / "calls.jsonl"
    runner_temp = tmp_path / "runner temp"
    runner_temp.mkdir()
    github_path = tmp_path / "github path"
    stub = (
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "tool = Path(sys.argv[0]).name\n"
        "with open(os.environ['CALL_LOG'], 'a') as stream:\n"
        "    stream.write(json.dumps({'tool': tool, 'args': sys.argv[1:], "
        "'tool_dir': os.environ.get('UV_TOOL_DIR'), "
        "'bin_dir': os.environ.get('UV_TOOL_BIN_DIR')}) + '\\n')\n"
        "phase = 'uv' if tool == 'uv' else sys.argv[1]\n"
        "sys.exit(19 if os.environ.get('FAIL_PHASE') == phase else 0)\n"
    )
    for tool in ("uv", "apt-get"):
        target = toolbin / tool
        target.write_text(stub)
        target.chmod(0o700)
    for compiler in compilers:
        target = toolbin / compiler
        target.write_text("#!/bin/sh\nexit 0\n")
        target.chmod(0o700)
    (toolbin / "python3").symlink_to(sys.executable)
    (toolbin / "cat").symlink_to(shutil.which("cat"))
    pin = tmp_path / ".github/scripts/semgrep-cli.txt"
    pin.parent.mkdir(parents=True)
    pin.write_text((ROOT / ".github/scripts/semgrep-cli.txt").read_text())
    env = {
        "PATH": str(toolbin), "HOME": str(tmp_path), "RUNNER_TEMP": str(runner_temp),
        "GITHUB_PATH": str(github_path), "CALL_LOG": str(calls), "FAIL_PHASE": failure,
    }
    result = subprocess.run(
        ["/bin/bash", "-euo", "pipefail", "-c", script], cwd=tmp_path, env=env,
        capture_output=True, text=True, timeout=10,
    )
    recorded = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return result, recorded, github_path


def test_engine_installs_pinned_semgrep_outside_project_environment(tmp_path):
    result, calls, github_path = _run_tooling(tmp_path, "Install engine native tooling", "engine")
    assert result.returncode == 0, result.stderr
    assert len(calls) == 1 and calls[0]["tool"] == "uv"
    assert calls[0]["args"] == [
        "tool", "install", "--python", str(tmp_path / "bin/python3"),
        (ROOT / ".github/scripts/semgrep-cli.txt").read_text().strip(),
    ]
    assert calls[0]["tool_dir"] == str(tmp_path / "runner temp/semgrep-tools")
    assert calls[0]["bin_dir"] == str(tmp_path / "runner temp/semgrep-bin")
    assert github_path.read_text().splitlines() == [calls[0]["bin_dir"]]


@pytest.mark.parametrize("compilers", [(), ("gcc",), ("g++",), ("gcc", "g++")])
def test_llm_toolchain_install_is_needed_only_when_a_compiler_is_missing(tmp_path, compilers):
    result, calls, github_path = _run_tooling(
        tmp_path, "Install LLM-analysis native tooling", "llm_analysis", compilers=compilers,
    )
    assert result.returncode == 0, result.stderr
    if len(compilers) == 2:
        assert calls == []
    else:
        assert [(call["tool"], call["args"]) for call in calls] == [
            ("apt-get", ["update"]),
            ("apt-get", ["install", "-y", "--no-install-recommends", "build-essential"]),
        ]
    assert not github_path.exists()


@pytest.mark.parametrize("tier,failure", [("engine", "uv"), ("llm_analysis", "update"),
                                         ("llm_analysis", "install")])
def test_native_tool_install_failure_stops_before_tests(tmp_path, tier, failure):
    name = "Install engine native tooling" if tier == "engine" else "Install LLM-analysis native tooling"
    result, calls, github_path = _run_tooling(tmp_path, name, tier, failure=failure)
    assert result.returncode == 19
    assert len(calls) == (2 if failure == "install" else 1)
    assert not github_path.exists()
