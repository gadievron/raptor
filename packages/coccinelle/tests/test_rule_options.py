"""A rule that is not RAPTOR's own cannot bring options or further files."""

import pytest

from packages.checker_synthesis.synthesise import _reject_cocci_scripting
from packages.coccinelle.runner import (
    contains_script_block, is_available, rule_without_scripts, run_rule, run_rules_batched)
from packages.hypothesis_validation.adapters.coccinelle import CoccinelleAdapter

_BODY = "@r@\nposition p;\n@@\n* g@p(...)\n"


@pytest.mark.parametrize("text", [
    f"#spatch --max 2 --index 1\n{_BODY}",
    f" \t# spatch --c++\n{_BODY}",
    f"{_BODY}#spatch --max 2 --index 1\n",
    f"/*\n#spatch --max 2 --index 1\n*/\n{_BODY}",
    f'#include "other.cocci"\n{_BODY}',
    f'virtual v\n /* x */ #\tinclude"other.txt"\n{_BODY}',
])
def test_options_and_included_files_are_refused(tmp_path, monkeypatch, text):
    def execute(*_args, **_kwargs):
        pytest.fail("a refused rule was run")

    monkeypatch.setattr("packages.coccinelle.runner.is_available", lambda: True)
    (tmp_path / "a.c").write_text("int f(void) { return g(1); }\n")
    rule = tmp_path / "options.cocci"
    rule.write_text(text)
    for result in (
        run_rule(tmp_path / "a.c", rule, subprocess_runner=execute,
                 _installed_version=lambda: "1.3.0"),
        run_rules_batched(tmp_path, [rule], subprocess_runner=execute)["options"],
    ):
        assert not result.ok and result.files_examined == []
        assert "#include of a file in quotes" in result.errors[0]
    assert "#spatch line with options" in _reject_cocci_scripting(text)


@pytest.mark.parametrize("text", [
    _BODY, f"// for spatch 1.3\n{_BODY}", f"// #include \"a.h\"\n{_BODY}",
    "@r@\nposition p;\n@@\n  #include <linux/list.h>\n  ...\n* g@p(...)\n"])
def test_other_text_is_fine(text):
    assert not contains_script_block(text)


@pytest.mark.skipif(not is_available(), reason="spatch not installed")
@pytest.mark.fresh_process
def test_our_own_rules_may_have_both(tmp_path):
    (tmp_path / "a.c").write_text("int f(void) { return g(1); }\n")
    rule = tmp_path / "options.cocci"
    more = tmp_path / "more.cocci"
    more.write_text("@other@\n@@\n* h(...)\n")
    rule.write_text(f'#spatch --no-loops\n#include "{more}"\n{_BODY}')
    result = run_rule(tmp_path / "a.c", rule, allow_scripting=True, timeout=60)
    assert result.errors == [] and len(result.matches) == 1


_SCRIPT = '\n@script:python@\n@@\nimport sys\nsys.stderr.write("STARTED\\n")\n'

_HIDDEN = {
    "include": f"@q@\n@@\n#include <a/*b>\n{_SCRIPT}",
    "include with a mark": f"@q@\n@@\n*\t#\tinclude <a/*b>\n{_SCRIPT}",
    "include over two lines": f"@q@\n@@\n#include <a\n/*b>\n{_SCRIPT}",
    "second on the line": f"@q@\n@@\n#include <a.h> #include <a/*b>\n{_SCRIPT}",
    "pragma": f"@q@\n@@\n#pragma x /*\n{_SCRIPT}",
    "pragma after code": f"@q@\n@@\nfoo(); #pragma x /*\n{_SCRIPT}",
    "constraint": (
        "@q@\n@@\n#pragma x /*\n\n@s@\nidentifier x : script:python() "
        "{ __import__('sys').stderr.write('STARTED\\n') or True };\n@@\n* x(...)\n"),
}


@pytest.mark.parametrize("name", _HIDDEN)
def test_a_line_that_could_hide_a_script_is_refused(tmp_path, monkeypatch, name):
    def execute(*_args, **_kwargs):
        pytest.fail("a refused rule was run")

    monkeypatch.setattr("packages.coccinelle.runner.is_available", lambda: True)
    adapter = CoccinelleAdapter(sandbox=False)
    monkeypatch.setattr(adapter, "is_available", lambda: True)
    (tmp_path / "a.c").write_text("int f(void) { return g(1); }\n")
    rule = tmp_path / "hidden.cocci"
    rule.write_text(_HIDDEN[name])
    alone = run_rule(tmp_path / "a.c", rule, subprocess_runner=execute,
                     _installed_version=lambda: "1.3.0")
    together = run_rules_batched(tmp_path, [rule], subprocess_runner=execute)["hidden"]
    for message in (alone.errors[0], together.errors[0],
                    adapter.run(_HIDDEN[name], tmp_path).error,
                    _reject_cocci_scripting(_HIDDEN[name])):
        assert "Rule refused at line 3" in message and "#define NAME" in message


def test_the_text_that_runs_has_no_comments():
    text = (
        "/* a\n b */ // it's\n@r@ // c\nposition /* d */ p;\n@@\n"
        "#include <a.h> // e\n#define X 1 /* f */\n* g@p(\"/* text */\", '\\'')\n")
    bare, refusal = rule_without_scripts(text)
    assert refusal == ""
    assert [line.split() for line in bare.split("\n")] == [
        [], [], ["@r@"], ["position", "p;"], ["@@"], ["#include", "<a.h>"],
        ["#define", "X", "1"], ["*", 'g@p("/*', "text", '*/",', "'\\'')"], []]


@pytest.mark.parametrize("text", [
    "@q@\n@@\n#define X /* a\n b */ 1\n", "@q@\n@@\n#ifdef X\nf();\n#endif\n",
    "@q@\n@@\n#\n", "@q@\n@@\n#include <a'b>\n", "@q@\n@@\n#define X(a) #a\n"])
def test_other_lines_with_a_hash_are_refused(text):
    assert "Rule refused at line 3" in rule_without_scripts(text)[1]


@pytest.mark.parametrize("end", ["\r", "\f", "\r\r\n"])
def test_other_line_ends_are_refused(end):
    text, refusal = rule_without_scripts(_BODY.replace("\n", end, 1))
    assert text == "" and "ordinary line ends" in refusal


def test_windows_line_ends_are_fine():
    text = _BODY.replace("\n", "\r\n")
    assert rule_without_scripts(text) == (text, "")


@pytest.mark.skipif(not is_available(), reason="spatch not installed")
@pytest.mark.fresh_process
@pytest.mark.parametrize("name", ["include", "pragma", "constraint"])
def test_what_the_check_took_for_a_comment_does_not_run(tmp_path, monkeypatch, name):
    """Also without the check of the lines, no hidden script starts."""
    from packages.coccinelle import runner

    seen = []
    run = runner._sandboxed_run
    monkeypatch.setattr(runner, "_sandboxed_run", lambda *a, **k: (
        seen.append(run(*a, **k)) or seen[-1]))
    (tmp_path / "a.c").write_text("int f(void) { return g(1); }\n")
    rule = tmp_path / "hidden.cocci"
    rule.write_text(_HIDDEN[name])
    monkeypatch.setattr(runner, "rule_without_scripts", lambda text: (
        runner._scan_rule(text, runner._CHAR_LITERAL_CAP)[1], ""))
    run_rule(tmp_path / "a.c", rule, timeout=60)
    assert seen and not any("STARTED" in (x.stdout or "") + (x.stderr or "") for x in seen)


@pytest.mark.skipif(not is_available(), reason="spatch not installed")
@pytest.mark.fresh_process
def test_a_rule_with_comments_finds_the_same_place(tmp_path):
    (tmp_path / "a.c").write_text("int f(void) { return g(1); }\n")
    rule = tmp_path / "comments.cocci"
    rule.write_text(
        "/* a\n b */\n@r@ // it's\nposition /* c */ p;\n@@\n- g@p(1)\n+ h(1) // now\n")
    result = run_rule(tmp_path / "a.c", rule, timeout=60)
    assert result.errors == [] and [m.line for m in result.matches] == [1]
