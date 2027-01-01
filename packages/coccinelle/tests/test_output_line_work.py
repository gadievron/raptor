"""Output processing keeps evidence and diagnostics with bounded line work."""

import json
import subprocess

import pytest

from packages.coccinelle import runner
from packages.coccinelle.tests.test_batch_id_collisions import rule_file


def _record(prefix='COCCIRESULT-fresh:', **fields):
    return prefix + json.dumps({'file': 'source.c', 'line': 12, 'col': 3, 'rule': 'sample', **fields})


def test_absent_native_markers_skip_line_processing(monkeypatch):
    def unexpected(*args):
        raise AssertionError('marker-free output was split into lines')

    monkeypatch.setattr(runner, '_output_lines', unexpected)
    output = 'ordinary output\n' * 3000
    diagnostics = []
    assert runner._parse_results(output, 'sample', nonce='fresh', diagnostics=diagnostics) == []
    assert list(runner._forged_marker_lines(output, 'fresh')) == []
    assert diagnostics == []


def test_wrong_nonce_still_reaches_forgery_diagnostics():
    output = _record('COCCIRESULT-other:')
    diagnostics = []
    assert runner._parse_results(output, 'sample', nonce='fresh', diagnostics=diagnostics) == []
    assert list(runner._forged_marker_lines(output, 'fresh')) == [output[:200]]
    assert diagnostics == []


def test_dense_native_output_uses_shared_display_iteration(monkeypatch):
    actual = runner.iter_splitlines
    calls = []

    def observed(output):
        calls.append(output)
        return actual(output)

    monkeypatch.setattr(runner, 'iter_splitlines', observed)
    output = 'ordinary output\r\n' * 2000
    assert list(runner._output_lines(output)) == output.splitlines()
    assert len(calls) == 1 and calls[0] is output


@pytest.mark.parametrize('output', ['short\noutput', 'x' * 100000], ids=['short', 'large-single-line'])
def test_small_and_sparse_streams_keep_direct_splitting(monkeypatch, output):
    def unexpected(*args):
        raise AssertionError('sparse output used chunked display splitting')

    monkeypatch.setattr(runner, 'iter_splitlines', unexpected)
    assert list(runner._output_lines(output)) == output.splitlines()


@pytest.mark.parametrize('separator', ['\n', '\r\n', '\r', '\v', '\f', '\x85', '\u2028', '\u2029'],
                         ids=['lf', 'crlf', 'cr', 'vt', 'ff', 'nel', 'ls', 'ps'])
def test_parsers_keep_display_line_boundaries_and_error_counts(separator):
    output = separator.join([
        'ordinary output', _record(), _record('COCCIRESULT-other:'),
        'COCCIRESULT-fresh:not-json', 'COCCIRESULT-fresh:[]',
        _record(file=''), '  syntax error: broken input  ', 'HANDLING: parse error',
    ])
    # Force dense LF-prefix admission, including when payload separators differ.
    output = 'padding\n' * 2200 + output
    diagnostics = []
    matches = runner._parse_results(output, 'sample', nonce='fresh', diagnostics=diagnostics)
    assert len(matches) == 1
    assert matches[0].file == 'source.c' and matches[0].line == 12
    assert diagnostics == ['Coccinelle emitted 3 malformed structured result row(s)']
    assert list(runner._forged_marker_lines(output, 'fresh')) == [_record('COCCIRESULT-other:')[:200]]
    assert runner._parse_errors(output) == ['syntax error: broken input']


def test_output_adapter_retains_its_splitlines_override():
    calls = []

    class Output(str):
        def splitlines(self):
            calls.append(self)
            return [_record(), _record('COCCIRESULT-other:'), 'fatal error: owned']

    output = Output('raw content contains no markers')
    matches = runner._parse_results(output, 'sample', nonce='fresh')
    assert len(matches) == 1 and matches[0].file == 'source.c'
    assert list(runner._forged_marker_lines(output, 'fresh')) == [_record('COCCIRESULT-other:')[:200]]
    assert runner._parse_errors(output) == ['fatal error: owned']
    assert len(calls) == 3 and all(value is output for value in calls)


@pytest.mark.parametrize("output, errors", [
    ("parse error \n = error in src/a.c; set verbose_parsing for more info\nbadcount: 6\n",
     ["parse error in src/a.c"]),
    ("parse error \n = error in a.c\nparse error \n = error in b.c\n",
     ["parse error in a.c", "parse error in b.c"]),
    ("parse error \nHANDLING: a.c\n = error in a.c\n", ["parse error"]),
    ("minus: parse error: \n = error in a.c\n", ["minus: parse error:"]),
    ("parse error \n = error in a\x1b[2J.c\n", ["parse error in a\\x1b[2J.c"]),
    ("parse error \n = error in parse error\x1b[2J.c\nfatal error: no\n",
     ["parse error in parse error\\x1b[2J.c", "fatal error: no"]),
    (" = error in a.c\n", []),
])
def test_a_parse_error_names_its_file(output, errors):
    assert runner._parse_errors(output) == errors


@pytest.mark.parametrize("returncode, output, error", [
    (0, "Skipping: src/parse error \x1b[2J.c\n", "Skipping: src/parse error \\x1b[2J.c"),
    (0, "Skipping: src/x\nparse error \x9b31m.c\n", "parse error \\x9b31m.c"),
    (2, "cannot go on\nwith a\x1b[2J.c\n",
     "spatch exited with code 2: cannot go on\nwith a\\x1b[2J.c"),
])
def test_control_characters_in_errors_are_shown_as_text(
        tmp_path, monkeypatch, returncode, output, error):
    source, rule = tmp_path / "a.c", tmp_path / "r.cocci"
    source.write_text("void f(void) { }\n")
    rule.write_text("@r@\nexpression E;\nposition p;\n@@\n* free@p(E);\n")
    monkeypatch.setattr(runner, "is_available", lambda: True)
    monkeypatch.setattr(runner, "_spatch_path", lambda: "/usr/bin/spatch")

    def spatch(command, **_options):
        return subprocess.CompletedProcess(command, returncode, "", output)

    result = runner.run_rule(source, rule, subprocess_runner=spatch, allow_scripting=True)
    assert result.errors == [error]


@pytest.mark.parametrize("returncode, output, error", [
    (0, "Skipping: src/parse error \x1b[2J.c\n", "Skipping: src/parse error \\x1b[2J.c"),
    (2, "cannot go on\nwith a\x1b[2J.c\n",
     "spatch exited with code 2: cannot go on\nwith a\\x1b[2J.c"),
])
def test_the_same_for_several_rules_in_one_run(
        tmp_path, monkeypatch, caplog, returncode, output, error):
    source, runs = tmp_path / "a.c", []
    source.write_text("void f(void) { }\n")
    rules = [rule_file(tmp_path, name, name) for name in ("one", "two")]
    monkeypatch.setattr(runner, "is_available", lambda: True)
    monkeypatch.setattr(runner, "_spatch_path", lambda: "/usr/bin/spatch")

    def spatch(command, **_options):
        runs.append(command)
        return subprocess.CompletedProcess(command, returncode, "", output)

    results = runner.run_rules_batched(
        source, rules, subprocess_runner=spatch, allow_scripting=True)
    assert len(runs) == 3  # Both rules in one run, then each on its own.
    assert "Coccinelle batch failed" in caplog.text
    assert "\x1b" not in caplog.text
    assert {name: result.errors for name, result in results.items()} == {
        "one": [error], "two": [error]}
