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


def _tooling_step(name, tier, job="image"):
    text = (ROOT / ".github/workflows/_tier.yml").read_text()
    image, runner = text.split("  image:\n", 1)[1].split("  runner:\n", 1)
    heading = f"      - name: {name}\n"
    if name == "Install engine native tooling":
        assert heading in image and heading in runner
    else:
        assert heading not in runner
    owner = {"image": image, "runner": runner}[job]
    dependency = "Reconcile deps" if job == "image" else "Install deps"
    assert owner.index(f"      - name: {dependency}\n") < owner.index(heading)
    assert owner.index(heading) < owner.index("      - name: Run tests\n")
    block = owner.split(heading, 1)[1].split("      - name:", 1)[0]
    assert f"if: inputs.tier == '{tier}'" in block
    script = re.search(r"        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)", block)
    assert script is not None
    return textwrap.dedent(script.group(1))


def _run_tooling(tmp_path, name, tier, *, compilers=(), failure="", job="image"):
    script = _tooling_step(name, tier, job)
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


@pytest.mark.parametrize("job", ["image", "runner"])
def test_engine_installs_pinned_semgrep_outside_project_environment(tmp_path, job):
    result, calls, github_path = _run_tooling(tmp_path, "Install engine native tooling", "engine", job=job)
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


@pytest.mark.parametrize("failure,expected", [
    ("", 0), ("packages", 19), ("clone", 19), ("commit", 1),
    ("autogen", 19), ("configure", 19), ("build", 19), ("install", 19),
    ("silent-canary", 1), ("failed-canary", 19), ("ambiguous-pin", 1),
])
def test_host_spatch_recipe_and_failure_boundaries(tmp_path, failure, expected):
    text = (ROOT / ".github/workflows/_tier.yml").read_text()
    runner = text.split("  runner:\n", 1)[1]
    heading = "      - name: Build pinned Coccinelle for the native host\n"
    block = runner.split(heading, 1)[1].split("      - name:", 1)[0]
    assert "if: inputs.tier == 'engine' || inputs.tier == 'source_intel'" in block
    assert "        shell: bash\n" in block
    match = re.search(r"        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)", block)
    assert match is not None
    script = textwrap.dedent(match.group(1))
    recipe = (ROOT / ".github/docker/ci-deps.Dockerfile").read_text()
    owned_recipe = tmp_path / ".github/docker/ci-deps.Dockerfile"
    owned_recipe.parent.mkdir(parents=True)
    owned_recipe.write_text(recipe + (recipe if failure == "ambiguous-pin" else ""))
    tools = tmp_path / "tools"
    tools.mkdir()
    trace = tmp_path / "trace.jsonl"
    runner_temp = tmp_path / "runner temp"
    runner_temp.mkdir()
    output_path = tmp_path / "github-path"
    stub = tools / "standin"
    stub.write_text(f"#!{sys.executable}\n" + textwrap.dedent(r'''
        import json, os, sys
        from pathlib import Path
        tool = Path(sys.argv[0]).name
        args = sys.argv[1:]
        phase = tool
        if tool == "sudo":
            assert args == ["bash", ".github/scripts/with-ubuntu-apt.sh", "packages",
                            "git", "ca-certificates", "ocaml", "ocaml-findlib", "make", "gcc",
                            "autoconf", "automake", "pkg-config", "patch", "python3",
                            "python3-dev", "jq", "build-essential"]
            phase = "packages"
        elif tool == "git":
            if args[0] == "clone":
                phase = "clone"
                assert args[:4] == ["clone", "--depth", "1", "--branch"]
                assert args[5] == "https://github.com/coccinelle/coccinelle"
                source = Path(args[6])
                assert source.parent.parent == Path(os.environ["RUNNER_TEMP"])
                version, commit = (source.parent / "pin").read_text().split()
                assert args[4] == version
                source.mkdir()
                for name in ("autogen", "configure"):
                    (source / name).symlink_to(os.environ["STANDIN"])
            else:
                phase = "commit"
                assert args[0] == "-C" and args[2:] == ["rev-parse", "HEAD"]
                version, commit = (Path(args[1]).parent / "pin").read_text().split()
                print("0" * 40 if os.environ["FAIL_PHASE"] == "commit" else commit)
        elif tool == "configure":
            assert args[:2] == ["--enable-python", "--with-python=/usr/bin/python3"]
            prefix = Path(args[2].removeprefix("--prefix="))
            assert prefix == Path.cwd().parent / "install"
            (Path.cwd() / "prefix").write_text(str(prefix))
        elif tool == "make":
            phase = "install" if args == ["install"] else "build"
            if phase == "build":
                assert len(args) == 1 and args[0].startswith("-j")
            else:
                prefix = Path((Path.cwd() / "prefix").read_text())
                (prefix / "bin").mkdir(parents=True)
                (prefix / "bin/spatch").symlink_to(os.environ["STANDIN"])
                support = prefix / "lib/coccinelle"
                support.mkdir(parents=True)
                (support / "standard.h").write_text("owned")
                (support / "standard.iso").write_text("owned")
        elif tool == "spatch":
            if args == ["--version"]:
                print("owned stand-in, not native execution")
                phase = "version"
            else:
                phase = "canary"
                assert Path.cwd() == Path(args[1]).parent
                assert args[0] == "--sp-file" and args[-1] == "--no-show-diff"
                assert 'print("COCCIRESULT:canary")' in Path(args[1]).read_text()
                assert Path(args[2]).read_text() == 'int main(void)\n{\n    chroot("/jail");\n    return 0;\n}\n'
                if os.environ["FAIL_PHASE"] != "silent-canary":
                    print("COCCIRESULT:canary")
        with open(os.environ["CALL_LOG"], "a") as stream:
            stream.write(json.dumps({"phase": phase, "tool": tool, "args": args}) + "\n")
        failed = os.environ["FAIL_PHASE"]
        raise SystemExit(19 if failed == phase and phase != "commit"
                         or failed == "failed-canary" and phase == "canary" else 0)
    '''))
    stub.chmod(0o700)
    for name in ("git", "sudo", "make"):
        (tools / name).symlink_to(stub)
    (tools / "python").symlink_to(sys.executable)
    for name in ("mktemp", "nproc", "grep"):
        resolved = shutil.which(name)
        assert resolved is not None
        (tools / name).symlink_to(resolved)
    env = {"PATH": str(tools), "RUNNER_TEMP": str(runner_temp),
           "GITHUB_PATH": str(output_path), "CALL_LOG": str(trace),
           "FAIL_PHASE": failure, "STANDIN": str(stub)}
    result = subprocess.run(
        ["/bin/bash", "-euo", "pipefail", "-c", script],
        cwd=tmp_path, env=env, text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    records = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
    if expected:
        assert not output_path.exists()
    else:
        prefix, = output_path.read_text().splitlines()
        assert Path(prefix).parent.parent.parent == runner_temp
        assert [row["phase"] for row in records] == [
            "packages", "clone", "commit", "autogen", "configure",
            "build", "install", "version", "canary",
        ]
    if failure == "ambiguous-pin":
        assert records == []
