"""Output of spatch that was cut short does not count as a complete scan."""

import subprocess

import pytest

from core.sandbox._capture import record_truncation
from packages.coccinelle import runner
from packages.coccinelle.models import SpatchMatch

_RULE = "@df@\nexpression E;\nposition p;\n@@\n* free@p(E);\n"


@pytest.mark.parametrize("stream", ["stdout", "stderr", None])
@pytest.mark.parametrize("batched", [False, True])
def test_a_scan_with_lost_output_is_incomplete(tmp_path, monkeypatch, stream, batched):
    source, rule = tmp_path / "source", tmp_path / "df.cocci"
    source.mkdir()
    (source / "a.c").write_text("void f(char *p) { free(p); }\n")
    rule.write_text(_RULE)

    def spatch(command, **_options):
        done = subprocess.CompletedProcess(command, 0, "", "")
        if stream:
            record_truncation(done, **{stream: True})
        return done

    monkeypatch.setattr(runner, "is_available", lambda: True)
    monkeypatch.setattr(runner, "_spatch_path", lambda: "/usr/bin/spatch")
    options = {"subprocess_runner": spatch, "allow_scripting": True, "no_includes": True}
    if batched:
        result = runner.run_rules_batched(source, [rule], **options)["df"]
    else:
        result = runner.run_rule(source, rule, **options)
    assert result.ok is (stream is None)
    assert any("matches may be missing" in error for error in result.errors) is bool(stream)
    assert bool(result.files_examined) is (stream is None)


@pytest.mark.parametrize("single_file", [False, True])
def test_matches_stay_but_their_file_is_not_examined(tmp_path, monkeypatch, single_file):
    source, rule = tmp_path / "a.c", tmp_path / "df.cocci"
    source.write_text("void f(char *p) { free(p); }\n")
    rule.write_text(_RULE)
    match = SpatchMatch(file=str(source), line=1, rule="df", message="m")

    def spatch(command, **_options):
        done = subprocess.CompletedProcess(command, 0, "", "")
        record_truncation(done, stdout=True)
        return done

    monkeypatch.setattr(runner, "is_available", lambda: True)
    monkeypatch.setattr(runner, "_spatch_path", lambda: "/usr/bin/spatch")
    monkeypatch.setattr(runner, "_dedup_matches", lambda _matches: [match])
    result = runner.run_rule(
        source if single_file else tmp_path, rule,
        subprocess_runner=spatch, allow_scripting=True, no_includes=True)
    assert result.matches == [match]
    assert result.files_examined == []
    assert result.usable_despite_cut
    advice = "review this file by hand" if single_file else "scan a smaller folder"
    assert result.errors[0].endswith(advice)
