"""A match must not be reported together with an error about spatch's own files.

Real spatch, real shipped rule. Its marked part, ``E->fld``, is only a piece of
a statement: what remains without it is no valid C.
"""

from pathlib import Path

import pytest

from core.config import RaptorConfig
from packages.coccinelle.runner import is_available, run_rule, run_rules, run_rules_batched

pytestmark = [pytest.mark.skipif(not is_available(), reason="spatch not installed"),
              pytest.mark.fresh_process]

_RULE = RaptorConfig.ENGINE_DIR / "coccinelle/rules/missing_null_check.cocci"
_MATCH = """struct foo { int x; };
int f(int n) {
    struct foo *p;
    p = kmalloc(sizeof(*p), GFP_KERNEL);
    p->x = 1;
    return 0;
}
"""
_BROKEN = "int g(int n) {\n    n = = 1;\n    return n;\n}\n"


def _single(target: Path):
    return run_rule(target, _RULE, allow_scripting=True, no_includes=True, timeout=60)


def _batched(target: Path):
    return run_rules_batched(
        target, [_RULE], allow_scripting=True, no_includes=True, timeout=60)[_RULE.stem]


def _folder(target: Path):
    # As /scan does it, with several workers.
    rules = target.parent / "rules"
    rules.mkdir()
    (rules / _RULE.name).write_bytes(_RULE.read_bytes())
    [result] = run_rules(target, rules, allow_scripting=True, no_includes=True,
                         timeout_per_rule=60, jobs=2)
    return result


@pytest.mark.parametrize("run", [_single, _batched, _folder])
def test_a_match_comes_without_an_error(tmp_path, run):
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.c").write_text(_MATCH)
    (source / "b.c").write_text("int quiet(void) { return 0; }\n")
    result = run(source)
    assert result.errors == []
    assert [match.line for match in result.matches] == [4]
    # The quiet file counts as examined too.
    assert {Path(name).name for name in result.files_examined} == {"a.c", "b.c"}


@pytest.mark.parametrize("name", ["b.c", "cocci-output-1-aaaaaa-b.c", "cocci_small_output-1-aaaaaa-b.c"])
@pytest.mark.parametrize("run", [_single, _batched])
def test_an_error_in_the_target_stays_an_error(tmp_path, run, name):
    (tmp_path / "a.c").write_text(_MATCH)
    (tmp_path / name).write_text(_MATCH + _BROKEN)
    result = run(tmp_path)
    assert any("parse error" in error for error in result.errors)
    assert result.matches


def test_an_error_in_the_rule_stays_an_error(tmp_path):
    (tmp_path / "a.c").write_text(_MATCH)
    rule = tmp_path / "broken.cocci"
    rule.write_text("@r@\nexpression E;\n@@\n* E = = kmalloc(...);\n")
    result = run_rule(tmp_path / "a.c", rule, timeout=60)
    assert result.errors and not result.matches
