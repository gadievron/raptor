"""Go declaration identities include Unicode letters and decimal digits."""

import pytest

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


def _rules(body, parameters="raw string"):
    summary = _extract_go_summaries(
        f"func run({parameters}) {{\n{body}\n}}", "unicode.go",
    ).get("run")
    if summary is None:
        return set()
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules}


@pytest.mark.parametrize("name", ["命令", "εντολή", "команда", "écho", "命令٢", "_命令"])
@pytest.mark.parametrize("typed", [False, True])
def test_unicode_local_declaration_preserves_copy_origin(name, typed):
    annotation = " string" if typed else ""
    assert _rules(f'var {name}{annotation} = raw; exec.Command({name})') == {
        ("raw", 0, "exec.Command", 0),
    }


@pytest.mark.parametrize("name", ["注記", "σημείωση"])
def test_unicode_constant_name_does_not_stop_later_copy(name):
    assert _rules(f'const {name} = "unused"; copy := raw; exec.Command(copy)') == {
        ("raw", 0, "exec.Command", 0),
    }


def test_unicode_simultaneous_declaration_preserves_parameter_and_argument_indices():
    assert _rules(
        'var 左, 右 string = raw, other; 左, 右 = 右, 左; exec.Command(左, 右)',
        "raw string, other string",
    ) == {("other", 1, "exec.Command", 0), ("raw", 0, "exec.Command", 1)}


def test_unicode_parameter_origin_keeps_its_original_position():
    assert _rules('var 命令 = 入力; exec.Command(命令)', "ignored string, 入力 string") == {
        ("入力", 1, "exec.Command", 0),
    }


@pytest.mark.parametrize("body", [
    'var 命令 = "safe"; exec.Command(命令)',
    'var 命令 = raw; 命令 = "safe"; exec.Command(命令)',
    'const 注記 = "unused"; var 命令 = "safe"; exec.Command(命令)',
    'var 命令 = rewrite(raw); exec.Command(命令)',
    'var 命令 = raw; mutate(&命令); exec.Command(命令)',
    'var 命令 custom = raw; exec.Command(命令)',
])
def test_unicode_names_do_not_change_clean_effect_or_type_refusals(body):
    assert _rules(body) == set()


@pytest.mark.parametrize("name", ["²name", "Ⅳ", "e\u0301"])
def test_non_go_identifier_categories_are_not_admitted(name):
    # Malformed source controls, not evidence about a valid program's safety.
    assert _rules(f'var {name} = raw; exec.Command({name})') == set()


def test_ascii_declaration_neighbor_still_preserves_copy():
    assert _rules('var command string = raw; exec.Command(command)') == {
        ("raw", 0, "exec.Command", 0),
    }
