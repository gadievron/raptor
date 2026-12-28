"""Every engine's build and campaign gets its settings beside a models config.

The tools are small scripts that record their environment; the runners, the
sandbox and the config are real. The real cargo-fuzz, Gradle and Jazzer are
not needed, and their own behaviour is not checked here.
"""

import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")

_WORKER = r'''
import contextlib, json, shlex, sys, tempfile
from pathlib import Path
from unittest.mock import patch

from packages.fuzzing import atheris_runner, cargofuzz_runner, jazzer_runner, libfuzzer_runner

engine, base = sys.argv[1], Path(tempfile.mkdtemp(dir=sys.argv[2]))
out = base / "out"
out.mkdir()


def tool(name):
    """A program that records its environment under its own name."""
    path = base / name / name
    path.parent.mkdir()
    path.write_text("#!/bin/sh\nenv > " + shlex.quote(str(out / (name + ".env"))) + "\n")
    path.chmod(0o755)
    return path


def seen(name, *settings):
    lines = dict(line.split("=", 1) for line in
                 (out / (name + ".env")).read_text().splitlines() if "=" in line)
    return {key: lines.get(key, "MISSING").replace(str(base), "BASE") for key in settings}


def patched(module, **values):
    stack = contextlib.ExitStack()
    for name, value in values.items():
        stack.enter_context(patch.object(module, name, return_value=value))
    return stack


if engine == "libfuzzer":
    libfuzzer_runner.LibFuzzerRunner(tool("harness"), output_dir=out, max_total_time=1).run()
    report = seen("harness", "ASAN_OPTIONS", "UBSAN_OPTIONS")
elif engine == "atheris":
    package = base / "package"
    package.mkdir()
    (package / "owned_target.py").write_text("NAME = 'imported'\n")
    harness = base / "harness"
    harness.mkdir()
    (harness / "fuzz.py").write_text(
        "import owned_target, os, pathlib\n"
        f"pathlib.Path({str(out / 'result')!r}).write_text(\n"
        "    owned_target.NAME + os.environ.get('PYTHONDONTWRITEBYTECODE', 'MISSING'))\n")
    with patched(atheris_runner, atheris_available=True):
        atheris_runner.AtherisRunner(harness / "fuzz.py", target_dir=package,
                                     output_dir=out, max_total_time=1).run()
    result = out / "result"
    report = result.read_text() if result.exists() else (out / "stderr.log").read_text()[-300:]
elif engine == "cargo":
    crate = base / "crate"
    (crate / "fuzz" / "fuzz_targets").mkdir(parents=True)
    (crate / "Cargo.toml").write_text("[package]\nname='owned'\n")
    (crate / "fuzz" / "Cargo.toml").write_text(
        "[package]\nname='owned-fuzz'\n[package.metadata]\ncargo-fuzz = true\n")
    (crate / "fuzz" / "fuzz_targets" / "boom.rs").write_text("// owned\n")
    rustup = base / "rustup"
    rustup.mkdir()
    with patched(cargofuzz_runner, cargo_executable=str(tool("cargo")),
                 cargo_fuzz_available=True, nightly_toolchain_arg=None,
                 _resolve_cargo_home=None, _resolve_rustup_home=rustup):
        runner = cargofuzz_runner.CargoFuzzRunner(crate, "boom", output_dir=out, max_total_time=1)
        try:
            runner._build_fuzz_target()
        except RuntimeError as error:  # The recording tool builds nothing.
            assert "no 'boom' binary was found" in str(error), error
        runner.harness = tool("harness")
        libfuzzer_runner.LibFuzzerRunner.run(runner)
    report = {**seen("cargo", "CARGO_NET_OFFLINE", "CARGO_TARGET_DIR", "CARGO_HOME", "RUSTUP_HOME"),
              **seen("harness", "RUST_BACKTRACE")}
else:
    project = base / "project"
    (project / "src").mkdir(parents=True)
    (project / "src" / "ParserFuzz.java").write_text(
        "package com.example;\npublic class ParserFuzz {\n"
        "    public static void fuzzerTestOneInput(byte[] data) { }\n}\n")
    (project / "build.gradle").write_text("// owned\n")
    java = base / "jdk"
    (java / "bin").mkdir(parents=True)
    with patched(jazzer_runner, jazzer_executable=str(tool("jazzer")), _resolve_java_home=java,
                 build_tool_executable=str(tool("gradle")), _resolve_host_m2_repo=None,
                 _resolve_host_gradle_home=None):
        runner = jazzer_runner.JazzerRunner(project, "com.example.ParserFuzz",
                                            output_dir=out, max_total_time=1)
        try:
            runner._build_gradle()
        except RuntimeError as error:
            assert "no usable classpath" in str(error), error
        runner._classpath = [str(project)]
        libfuzzer_runner.LibFuzzerRunner.run(runner)
    report = {"build": seen("gradle", "GRADLE_USER_HOME", "JAVA_HOME"),
              "campaign": seen("jazzer", "JAVA_HOME", "ASAN_OPTIONS")}
print(json.dumps(report))
'''


@pytest.fixture(autouse=True)
def _backend():
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")


_SANITIZER = "abort_on_error=1:symbolize=1:detect_leaks=1:detect_stack_use_after_return=1"


@pytest.mark.parametrize("engine, expected", [
    ("libfuzzer", {"ASAN_OPTIONS": _SANITIZER,
                   "UBSAN_OPTIONS": "abort_on_error=1:symbolize=1:print_stacktrace=1"}),
    ("atheris", "imported1"),
    ("cargo", {"CARGO_NET_OFFLINE": "true", "CARGO_TARGET_DIR": "BASE/out/cargo-target",
               "CARGO_HOME": "BASE/out/cargo-home", "RUSTUP_HOME": "BASE/rustup",
               "RUST_BACKTRACE": "1"}),
    ("jazzer", {"build": {"GRADLE_USER_HOME": "BASE/out/gradle-home", "JAVA_HOME": "BASE/jdk"},
                "campaign": {"JAVA_HOME": "BASE/jdk", "ASAN_OPTIONS": _SANITIZER}}),
])
def test_settings_reach_the_child(tmp_path, engine, expected):
    assert reports_with_and_without_config(
        _WORKER, tmp_path, engine, str(tmp_path)) == (expected, expected)
