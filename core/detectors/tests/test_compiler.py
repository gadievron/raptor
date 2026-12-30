"""Resource, error-authority and concurrency contracts for compiler stages."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from core.detectors.compiler import (
    DIAGNOSTICS_CUT, CompilerDiagnosticError, CompilerInvocationError,
    CompilerRequest, run_compiler_analysis,
)
from core.sandbox._capture import record_truncation


def request(tmp_path, **kwargs):
    return CompilerRequest(
        command=("/trusted/compiler", "-c", "input.c"), target=tmp_path,
        timeout=17, caller_label="compiler-test", scratch_prefix="compiler_test_",
        scratch_root=str(tmp_path), parse=lambda workdir, stderr: [], **kwargs,
    )


def test_parser_and_analysis_share_live_scratch_then_cleanup(tmp_path):
    calls = []

    def run(cmd, **kw):
        calls.append(kw)
        assert cmd == ["/trusted/compiler", "-c", "input.c"]
        assert kw["block_network"] is True
        assert kw["restrict_reads"] is True
        assert kw["target"] == str(tmp_path)
        assert kw["cwd"] == kw["output"]
        assert kw["timeout"] == 17
        assert kw["caller_label"] == "compiler-test"
        assert kw["capture_output"] and kw["text"]
        Path(kw["output"], "diagnostic").write_text("warning")
        return SimpleNamespace(returncode=0, stderr="abcdef", stdout="unused")

    def parse(workdir, stderr):
        assert workdir.is_dir() and stderr == "abcdef"
        return [{"message": (workdir / "diagnostic").read_text()}]

    def analyze(record, workdir):
        assert workdir.is_dir()
        assert record == {"returncode": 0, "diags": [{"message": "warning"}], "raw": "abc"}
        return "candidate"

    execution = run_compiler_analysis(
        replace(request(tmp_path, raw_limit=3, analyze=analyze), parse=parse), run,
    )
    assert execution.status == "complete"
    assert execution.value.result == "candidate"
    assert execution.value._stderr == ""
    assert len(calls) == 1
    assert not Path(calls[0]["output"]).exists()


@pytest.mark.parametrize("returncode", [1, -9, 139])
def test_failed_compile_is_parsed_but_never_analyzed(tmp_path, returncode):
    analyses = []
    parsed = []

    def parse(workdir, stderr):
        parsed.append(workdir)
        assert workdir.is_dir()
        return [{"kind": "error", "message": "bad compile"}]

    execution = run_compiler_analysis(
        replace(request(tmp_path, analyze=lambda *args: analyses.append(args)), parse=parse),
        lambda *a, **kw: SimpleNamespace(returncode=returncode, stderr="bad compile"),
    )
    assert execution.status == "error"
    assert execution.value.record["returncode"] == returncode
    assert execution.value.record["diags"] == [{"kind": "error", "message": "bad compile"}]
    assert not analyses
    assert len(parsed) == 1 and not parsed[0].exists()
    assert [s.name for s in execution.stages] == ["prepare", "invoke", "parse"]


@pytest.mark.parametrize("error", [subprocess.TimeoutExpired("cc", 17), OSError("spawn"), TypeError("args")])
def test_invocation_failure_has_distinct_type_and_closes_scratch(tmp_path, error):
    directories = []

    def run(*a, **kw):
        directories.append(Path(kw["output"]))
        raise error

    with pytest.raises(CompilerInvocationError) as raised:
        run_compiler_analysis(request(tmp_path), run)
    assert raised.value.error is error
    assert not directories[0].exists()


@pytest.mark.parametrize("phase", ["parse", "analyze"])
def test_python_failure_propagates_without_becoming_an_invocation_error(tmp_path, phase):
    directories = []

    def fail(*args):
        raise TypeError("Python analysis bug")

    def run(*a, **kw):
        directories.append(Path(kw["output"]))
        return SimpleNamespace(returncode=0, stderr="")

    req = request(tmp_path)
    req = replace(req, **{phase: fail})
    with pytest.raises(TypeError, match="Python analysis bug"):
        run_compiler_analysis(req, run)
    assert not directories[0].exists()


def test_parallel_runs_do_not_share_records_or_scratch(tmp_path):
    def one(number):
        directories = []

        def run(*a, **kw):
            directories.append(kw["output"])
            return SimpleNamespace(returncode=0, stderr=str(number))

        result = run_compiler_analysis(
            replace(request(tmp_path), parse=lambda workdir, stderr: [{"number": stderr}]), run,
        )
        return result.value.record, directories[0]

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(one, range(8)))
    assert [r[0]["diags"] for r in results] == [[{"number": str(i)}] for i in range(8)]
    assert len({r[1] for r in results}) == 8
    assert all(not Path(r[1]).exists() for r in results)


@pytest.mark.parametrize("returncode", [-9, 0, 1])
def test_malformed_diagnostics_preserve_signal_death(tmp_path, returncode):
    from core.detectors.compiler import CompilerDiagnosticError

    def malformed(workdir, stderr):
        raise CompilerDiagnosticError("truncated diagnostics")

    req = replace(request(tmp_path), parse=malformed)
    run = lambda *a, **kw: SimpleNamespace(returncode=returncode, stderr="[")
    if returncode < 0:
        execution = run_compiler_analysis(req, run)
        assert execution.status == "error"
        assert execution.value.record["returncode"] == returncode
        assert execution.value.record["diags"] == []
    else:
        with pytest.raises(CompilerDiagnosticError, match="truncated diagnostics"):
            run_compiler_analysis(req, run)


@pytest.mark.parametrize("returncode", [-9, 0, 1, 2])
def test_unsuccessful_execution_preserves_owned_nonzero_exit(tmp_path, returncode):
    from core.detectors.compiler import CompilerExecutionError

    def unsuccessful(workdir, stderr):
        raise CompilerExecutionError("compiler reported unsuccessful execution")

    req = replace(request(tmp_path), parse=unsuccessful,
                  analyze=lambda *args: pytest.fail("failed execution reached analysis"))
    directories = []

    def run(*args, **kwargs):
        directories.append(kwargs["output"])
        return SimpleNamespace(returncode=returncode, stderr="compile failure")

    if returncode == 0:
        with pytest.raises(CompilerExecutionError):
            run_compiler_analysis(req, run)
    else:
        execution = run_compiler_analysis(req, run)
        assert execution.status == "error"
        assert execution.value.record == {"returncode": returncode, "diags": [], "raw": ""}
    assert directories and all(not Path(path).exists() for path in directories)


@pytest.mark.parametrize('phase', ['complete', 'failed-compile', 'invoke', 'parse', 'analyze'])
def test_finished_compiler_state_releases_callbacks_but_keeps_results(tmp_path, monkeypatch, phase):
    import gc
    import weakref
    from core.detectors import compiler

    states = []
    references = []
    original = compiler.run_detector

    def capture(definition, state):
        states.append(state)
        return original(definition, state)
    monkeypatch.setattr(compiler, 'run_detector', capture)

    class Payload:
        pass

    def run_owned():
        payload = Payload()
        references.append(weakref.ref(payload))

        def run(*args, **kwargs):
            assert payload is not None
            if phase == 'invoke':
                raise TypeError('owned invocation failure')
            return SimpleNamespace(returncode=1 if phase == 'failed-compile' else 0, stderr='raw')

        def parse(workdir, stderr):
            assert payload is not None and workdir.is_dir()
            if phase == 'parse':
                raise TypeError('owned parser failure')
            return [{'message': 'retained'}]

        def analyze(record, workdir):
            assert payload is not None and workdir.is_dir()
            if phase == 'analyze':
                raise TypeError('owned analysis failure')
            return {'derived': True}

        owned = replace(request(tmp_path, analyze=analyze), parse=parse)
        try:
            result = run_compiler_analysis(owned, run)
        except (TypeError, CompilerInvocationError):
            assert phase in ('invoke', 'parse', 'analyze')
            result = None
        assert owned.parse is parse and owned.analyze is analyze
        return result

    result = run_owned()
    state = states[0]
    assert state.request is None and state.sandbox_run is None and state._stderr == ''
    assert not state._workdir.exists()
    if phase in ('complete', 'failed-compile'):
        assert state.record == {'returncode': 1 if phase == 'failed-compile' else 0,
                                'diags': [{'message': 'retained'}], 'raw': ''}
        assert result.status == ('error' if phase == 'failed-compile' else 'complete')
        assert state.result == ({'derived': True} if phase == 'complete' else None)
    gc.collect(0)
    assert references[0]() is None


def test_compiler_temporaries_use_owned_scratch_not_parent_env(tmp_path, monkeypatch):
    import os
    parent = tmp_path / 'parent-temp'
    parent.mkdir()
    monkeypatch.setenv('TMPDIR', str(parent))
    monkeypatch.setenv('LD_PRELOAD', '/untrusted/ambient.so')
    observed = []
    def invoke(cmd, **kwargs):
        child = kwargs['env']
        assert child['TMPDIR'] == child['TEMP'] == child['TMP'] == kwargs['output']
        assert child.get('LD_PRELOAD', '') == ''
        assert kwargs['env_caller_filtered'] is True
        Path(child['TMPDIR'], 'compiler-temp').write_text('owned')
        observed.append(child['TMPDIR'])
        return SimpleNamespace(returncode=0, stderr='', stdout='')
    result = run_compiler_analysis(request(tmp_path), invoke)
    assert result.status == 'complete'
    assert os.environ['TMPDIR'] == str(parent)
    assert list(parent.iterdir()) == []
    assert observed and not Path(observed[0]).exists()


def test_actual_gcc_can_create_temporaries_with_private_parent_tmp(tmp_path):
    import os
    import shutil
    import sys
    import json
    import core.detectors.compiler as selected
    gcc = shutil.which('gcc')
    if gcc is None:
        pytest.skip('GCC unavailable')
    target = tmp_path / 'target'
    target.mkdir()
    source = target / 'owned.c'
    source.write_text('int increment(int value) { return value + 1; }\n')
    parent = tmp_path / 'parent-temp'
    parent.mkdir(mode=0o700)
    # The production safe-env producer captures startup TMPDIR. A fresh
    # original interpreter reproduces that real boundary; monkeypatching a
    # running test worker's environment cannot change its captured choice.
    code = f"""from pathlib import Path
import json
from core.security.env_sanitisation import initialize_standalone_tmpdir
from core.detectors.compiler import CompilerRequest, run_compiler_analysis
from core.sandbox.context import run
initialize_standalone_tmpdir()
spec=CompilerRequest(command=({gcc!r},'-c',{str(source)!r},'-o',{os.devnull!r}),
 target=Path({str(target)!r}),timeout=30,caller_label='compiler-private-temp-regression',
 scratch_prefix='compiler_temp_',scratch_root={str(tmp_path)!r},raw_limit=10000,
 parse=lambda workdir,stderr:[])
def observed(cmd,**kwargs):
 assert kwargs['env']['TMPDIR']==kwargs['output']
 return run(cmd,**kwargs)
r=run_compiler_analysis(spec,observed)
print(json.dumps(r.value.record))
assert r.value.record['returncode']==0,r.value.record
"""
    child_env = dict(os.environ, TMPDIR=str(parent),
                     PYTHONPATH=str(Path(selected.__file__).resolve().parents[2]))
    completed = subprocess.run([sys.executable, '-B', '-c', code], env=child_env,
        cwd=tmp_path, text=True, capture_output=True, timeout=60)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert json.loads(completed.stdout.splitlines()[-1])['returncode'] == 0
    assert list(parent.iterdir()) == []
    assert source.read_text() == 'int increment(int value) { return value + 1; }\n'


def _cut(cmd, **_options):
    done = subprocess.CompletedProcess(cmd, 0, "", "warning")
    record_truncation(done, stderr=True)
    return done


@pytest.mark.parametrize("on_stderr", [True, False])
def test_a_record_says_when_diagnostics_were_cut(tmp_path, on_stderr):
    record = run_compiler_analysis(
        request(tmp_path, diagnostics_on_stderr=on_stderr), _cut).value.record
    assert record == {"returncode": 0, "diags": [], "raw": "",
                      **({"output_cut": True} if on_stderr else {})}


def test_unreadable_diagnostics_name_the_cut_as_the_reason(tmp_path):
    def parse(_workdir, _stderr):
        raise CompilerDiagnosticError("no JSON")

    with pytest.raises(CompilerDiagnosticError) as caught:
        run_compiler_analysis(replace(request(tmp_path), parse=parse), _cut)
    assert str(caught.value) == DIAGNOSTICS_CUT
