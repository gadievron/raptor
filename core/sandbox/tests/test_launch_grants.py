"""No launch opens a folder that holds the files of many programs."""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.sandbox.errors import SandboxSetupError
from core.sandbox.tool_folders import holds_other_files, is_protected


class _Launched(BaseException):
    """Ends a launch once its grants are known; no launch handles it."""


def _record(_command, **options):
    names = ("target", "output", "readable_paths", "tool_paths")
    values = [options.get(name) or [] for name in names]
    raise _Launched([path for value in values for path in (
        [value] if isinstance(value, (str, os.PathLike)) else value)])


def _new(kind, **values):
    item = kind.__new__(kind)
    vars(item).update(values)
    return item


# Launches that start a tool.

def _scanner(tool, _work, _patch):
    return importlib.import_module(
        "packages.static-analysis.scanner")._compute_python_tool_paths([str(tool)])


def _semgrep(tool, work, patch):
    from packages.semgrep.runner import _default_sandbox_runner
    patch.setattr("core.sandbox.context.run", _record)
    _default_sandbox_runner(work, "")([str(tool)])


def _validation(tool, work, _patch):
    from packages.hypothesis_validation.adapters.base import make_sandbox_runner
    make_sandbox_runner(target=work)([str(tool)])


def _coccinelle(tool, _work, _patch):
    from packages.coccinelle.runner import _spatch_tool_paths
    return _spatch_tool_paths(str(tool))


def _coccinelle_hunt(tool, work, _patch):
    from packages.code_understanding.dispatch.hunt_cocci_dispatch import (
        _make_locked_sandbox_runner)
    _make_locked_sandbox_runner(work, work)([str(tool)])


def _codeql(tool, _work, _patch):
    from packages.codeql.tool_paths import codeql_tool_paths
    return codeql_tool_paths(str(tool))


def _history_build(tool, _work, _patch):
    from core.dataflow.cvefix_walk import _toolchain_readable_paths
    return _toolchain_readable_paths(str(tool))


def _ghidra(tool, _work, _patch):
    from packages.ghidra.headless import _install_read_paths
    return _install_read_paths(str(tool))


def _ghidra_install(tool, _work, patch):
    from packages.ghidra.headless import _install_read_paths
    (tool.parent / "support").mkdir(exist_ok=True)
    (tool.parent / "support/analyzeHeadless").write_text("")
    patch.setenv("GHIDRA_INSTALL_DIR", str(tool.parent))
    return _install_read_paths(str(tool.parent / "support/analyzeHeadless"))


def _ghidra_server(tool, work, patch):
    from packages.ghidra import server as module
    launched = []

    def run(command, **options):
        try:
            _record(command, **options)
        except _Launched as end:
            launched.append(end)
        raise OSError("not started")

    patch.setenv("GHIDRA_INSTALL_DIR", str(tool.parent))
    patch.setattr("shutil.which", lambda *_, **__: None)
    patch.setattr("core.sandbox.run", run)
    patch.setattr(module, "pyghidra_available", lambda: True)
    patch.setattr(module, "prepare_working_copy", lambda *_: work / "project.gpr")
    with pytest.raises((module.GhidraServerError, OSError)) as refused:
        module.GhidraServer(work / "project.gpr").start()
    assert launched, refused.value
    raise launched[0]


def _java_build(tool, work, patch):
    from core.build import build_detector as module
    from core.build import toolchain
    patch.setitem(toolchain.DETECTORS, "JAVA_HOME", lambda: str(tool.parent))
    patch.setattr(module, "_sandbox_run", _record)
    kind = next(item for item in vars(module).values()
                if isinstance(item, type) and "_dry_run" in vars(item))
    _new(kind, repo_path=work)._dry_run(work / "build.py", language="java")


def _jazzer(tool, _work, _patch):
    from packages.fuzzing.jazzer_runner import JazzerRunner
    return _new(JazzerRunner, jazzer=str(tool), _java_home=tool.parent)._sandbox_tool_paths()


def _jazzer_build(tool, _work, _patch):
    from packages.fuzzing import jazzer_runner
    kind = next(item for item in vars(jazzer_runner).values()
                if isinstance(item, type) and "_jvm_tool_paths" in vars(item))
    return _new(kind, _build_tool_path=str(tool), _java_home=tool.parent)._jvm_tool_paths()


def _cargo_fuzz(tool, _work, _patch):
    from packages.fuzzing import cargofuzz_runner
    kind = next(item for item in vars(cargofuzz_runner).values()
                if isinstance(item, type) and "_rust_tool_paths" in vars(item))
    return _new(kind, cargo=str(tool), _host_cargo_home=None,
                _rustup_home=tool.parent)._rust_tool_paths()


def _afl_tool(tool, work, patch):
    from packages.fuzzing import afl_runner
    patch.setattr(afl_runner, "_sandbox_run", _record)
    instance = afl_runner._SandboxedAFLInstance(
        name="one", cmd=[str(tool)], env={}, stdout_path=work / "out", stderr_path=work / "err",
        output_dir=work, readable_paths=[], timeout_s=1)
    instance._run()
    raise instance.error


def _ffuf(tool, work, patch):
    from packages.web import ffuf
    patch.setattr(ffuf, "run_untrusted_networked", _record)
    (work / "words").write_text("a")
    ffuf.FfufRunner("https://example.test", work).run(ffuf.FfufConfig(
        wordlist=work / "words", binary=str(tool)))


def _nuclei(tool, work, patch):
    from packages.web import external_validators as module
    patch.setattr(module, "run_untrusted_networked", _record)
    patch.setattr("shutil.which", lambda *_, **__: str(tool))
    (work / "templates").mkdir()
    from packages.web.tests.test_external_validators import _finding, _runner
    _runner(work, work / "templates").run([_finding("https://example.test/a")], ["nuclei"])


def _browser(tool, _work, patch):
    from packages.web._browser_sandbox import browser_runtime_paths
    patch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    return browser_runtime_paths(str(tool))


def _browser_driver(tool, work, patch):
    from packages.web._browser_driver import run_driver
    patch.setattr("core.sandbox.landlock.check_landlock_available", lambda: True)
    patch.setattr("core.sandbox.landlock._get_landlock_abi", lambda: 4)
    patch.setattr("os.getuid", lambda: 1000)
    run_driver(dict(node=str(tool), cli=str(tool), work=str(work), reads=[], ports=[]),
               [str(tool), "run-driver"])


def _rr(tool, _work, patch):
    from packages.binary_analysis.rr_replay import _runtime
    patch.setattr("shutil.which", lambda *_, **__: str(tool))
    return _runtime({}, need_debugger=False)[2]


def _claude(tool, _work, _patch):
    from core.llm.cc_proxy_hosts import _binary_readable_paths
    return _binary_readable_paths(str(tool))


def _witness(tool, _work, _patch):
    from core.audit.dark_verify._execute import _toolchain_read_paths
    return [*_toolchain_read_paths(str(tool)), "/usr"]


TOOLS = [_scanner, _semgrep, _validation, _coccinelle, _coccinelle_hunt, _codeql,
         _history_build, _ghidra, _ghidra_install, _ghidra_server, _jazzer, _jazzer_build,
         _cargo_fuzz, _afl_tool, _ffuf, _nuclei, _browser, _browser_driver, _rr, _claude,
         _witness, _java_build]


# Launches that read a file the user names.

def _objdump(file, _work, _patch):
    from core.audit.disasm_xcheck import _run_objdump
    _run_objdump(file, 0, 16)


def _readelf(file, _work, _patch):
    from core.audit.capabilities import _has_dwarf
    _has_dwarf(file)


def _addr2line(file, _work, _patch):
    from core.orchestration.frida_validation_bridge import _addr2line_batch
    _addr2line_batch(file, [1])


def _llvm_cov(file, _work, _patch):
    from core.coverage.collect import collect_llvm
    collect_llvm(file, file)


def _coverage_replay(file, work, _patch):
    from packages.fuzzing.coverage_bridge import _default_runner
    _default_runner([str(file), str(file)], cwd=work)


def _gcov(file, work, _patch):
    from packages.fuzzing.coverage_bridge import _default_runner
    _default_runner(["gcov", str(file)], cwd=work)


def _afl_campaign(file, work, patch):
    from packages.fuzzing import afl_runner
    patch.setattr(afl_runner, "_SandboxedAFLInstance", lambda **options: _record([], **options))
    kind = afl_runner.AFLRunner
    patch.setattr(kind, "_check_afl_compatibility", lambda _self: None)
    patch.setattr(kind, "check_binary_instrumentation", lambda _self: True)
    patch.setattr(kind, "_build_afl_command", lambda _self, **_options: [])
    _new(kind, binary=file, cmplog_binary=file, dict_path=file, custom_mutator=file,
         output_dir=work, corpus_dir=work, check_sanitizers=False, recompile_guide=False,
         mem_limit_mb=0, sandbox_rootfs=None, _binary_only_support_dir=None,
         env_overrides={}).run_fuzzing(duration=1)


def _afl_showmap(file, work, patch):
    from packages.fuzzing import afl_runner
    patch.setattr(afl_runner, "_sandbox_run", _record)
    (work / "seeds").mkdir()
    (work / "seeds/a").write_text("a")
    _new(afl_runner.AFLRunner, binary=file, output_dir=work, corpus_dir=work / "seeds",
         input_mode="stdin", sandbox_rootfs=None, _resolved_binary_mode=None).run_showmap()


def _libfuzzer(file, work, patch):
    from packages.fuzzing import libfuzzer_runner as module
    patch.setattr(module, "_sandbox_run", _record)
    patch.setattr(module.LibFuzzerRunner, "_build_command", lambda _self: [])
    module.LibFuzzerRunner(harness_path=file, dict_path=file, output_dir=work / "out",
                           corpus_dir=work, max_total_time=1).run()


def _codeql_query(file, work, _patch):
    from packages.codeql.query_runner import QueryRunner
    _record([], **_new(QueryRunner, codeql_cli="/usr/bin/true")._filesystem_scope(
        work, readonly=[file]))


def _agentic_replay(file, work, patch):
    module = importlib.import_module("raptor_agentic")
    patch.setattr(module, "_candidate_replay_binaries", lambda _path: [str(file)])
    module._replay_fuzz_crashes(binary_path=file, crash_files=[file], out_dir=work / "logs")


def _crash_policy(file, _work, _patch):
    from packages.binary_analysis._execution_policy import crash_execution_policy
    # The callers make this very folder readable once it is accepted.
    _record([], target=file.parent, **crash_execution_policy(file.parent))


def _inspection(file, work, _patch):
    from core.binary._inspection_policy import inspection_options
    return inspection_options(file, "/usr/bin/nm", str(work))["readable_paths"]


def _joern_binary(file, work, patch):
    from packages.joern import binary_cpg
    patch.setattr(binary_cpg, "ghidra2cpg_path", lambda: "/usr/bin/true")
    if binary_cpg.build_ghidra_cpg(file, work / "graph", subprocess_runner=_record) is None:
        raise SandboxSetupError("refused")


def _joern_slice(file, work, patch):
    from packages.joern import slicing
    patch.setattr(slicing, "joern_slice_path", lambda: "/usr/bin/true")
    slicing.run_data_flow_slice(file, work / "slice", subprocess_runner=_record)


def _ghidra_import(file, work, patch):
    from packages.ghidra import headless
    patch.setattr(headless, "_selected_headless", lambda *_: "/usr/bin/true")
    headless.create_project_from_binary(file, work / "project")


def _frida(flag):
    def launch(file, work, patch):
        from packages.frida import sandboxed
        patch.setenv("RAPTOR_DIR", str(Path(__file__).resolve().parents[3]))
        patch.setattr(sandboxed, "_find_frida_site", lambda: None)
        patch.setattr("sys.argv", ["sandboxed", "--out", str(work), "--", "frida", flag, str(file)])
        sandboxed.main()
    launch.__name__ = f"frida{flag.replace('-', '_')}"
    return launch


def _radare(calls_before):
    def launch(file, _work, patch):
        from core.analysis import binary_oracle_edges
        done = iter(range(calls_before))

        def run(command, **options):
            if next(done, None) is None:
                _record(command, **options)
            return SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(
                [{"name": "sym.f", "offset": 4096, "addr": 4096, "size": 8}]))

        patch.setattr("core.sandbox.run", run)
        binary_oracle_edges._extract_direct_call_edges_impl(file, timeout=1, use_cache=False)
    launch.__name__ = f"radare_{calls_before}"
    return launch


#: Its module needs the real platform, not an emulated one.
JOERN = [pytest.param(launch, marks=(pytest.mark.darwin_native, pytest.mark.linux_native))
         for launch in (_joern_binary, _joern_slice)]
FILES = [_objdump, _readelf, _addr2line, _llvm_cov, _coverage_replay, _gcov, _afl_campaign,
         _afl_showmap, _libfuzzer, _codeql_query, _agentic_replay, _crash_policy, _inspection, *JOERN,
         _ghidra_import, _frida("--script"), _frida("--target"),
         _radare(0), _radare(1)]


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    for name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        monkeypatch.delenv(name, raising=False)
    return folder


def _granted(launch, home, folder, tmp_path, monkeypatch) -> list | None:
    """What the launch would read; None if it was refused."""
    file = home / folder / "tool"
    file.parent.mkdir(exist_ok=True)
    file.write_text("#!/bin/sh\n")
    file.chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setattr("core.sandbox.run", _record)
    which = __import__("shutil").which
    monkeypatch.setattr("shutil.which", lambda name, *args, **options: (
        which(name, *args, **options) or f"/usr/bin/{os.path.basename(name)}"))
    try:
        granted = launch(file, work, monkeypatch)
    except _Launched as launched:
        granted, = launched.args
    except (ValueError, SandboxSetupError):
        return None
    assert granted, "the launch was not reached"
    return granted


#: These are given an installation folder by name, wherever it is.
BY_FOLDER = {_ghidra_install, _ghidra_server, _witness, _rr, _jazzer, _jazzer_build,
             _cargo_fuzz, _claude, _java_build}


@pytest.mark.parametrize(("launch", "folder"), [
    (launch, folder) for launch in TOOLS for folder in ("", ".local", "Downloads")
    if folder != "Downloads" or launch not in BY_FOLDER],
    ids=lambda item: getattr(item, "__name__", item).strip("_") or "home")
def test_a_tool_does_not_open_the_folder_of_others(home, tmp_path, monkeypatch, launch, folder):
    for path in _granted(launch, home, folder, tmp_path, monkeypatch) or []:
        assert not holds_other_files(path), os.fspath(path)


@pytest.mark.parametrize("folder", ["", ".local", ".config"])
@pytest.mark.parametrize("launch", FILES, ids=lambda item: item.__name__.strip("_"))
def test_a_file_does_not_open_the_folder_of_others(home, tmp_path, monkeypatch, launch, folder):
    for path in _granted(launch, home, folder, tmp_path, monkeypatch) or []:
        assert not is_protected(path) or os.path.isfile(path)
        assert os.path.isfile(path) or not holds_other_files(path), os.fspath(path)
