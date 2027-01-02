"""An unchanged function is not paid for twice."""
import importlib.util
from pathlib import Path

import pytest

from core.audit.knowledge_context import reference_delivery, reference_sections
from core.audit.reference_foundation import (_INCOMPLETE, SELECTION_FIELD, delivered_selection,
                                             foundation_answers, review_has_current_foundation)
from core.audit.reference_inputs import reference_inputs_from_delivery
from core.audit.review_claims import merge_history, panel_context_history, read_history, record_intake
from core.testing.stand_in_model import StandInModel, audit_command
from core.testing.treesitter import requires_ts

_ASKED = {"subject": "subprocess", "resolution": "identifier", "context": "What it runs.", "priority": "normal"}
_PLAIN = "int f(int a) { return a + 1; }"
_BROKEN = "int f(int a) { if (a >) return a; }"


def _history(source, file="unit.c"):
    answers = foundation_answers("c", request_id="owned", source=source, file=file)
    references = reference_inputs_from_delivery(reference_delivery(answers, reference_sections(answers)), answers)
    history = {"version": 1, "role": "review-history-only", "review": None, "intakes": [],
               "complete": False, "omissions": [], "reference_inputs": references}
    selection = delivered_selection(answers, references)
    return history if selection is None else {**history, SELECTION_FIELD: selection}


@pytest.mark.parametrize("source, reason", [
    (_BROKEN, "parse_errors"),
    ("int f(int a) { return a; }" + " " * 256 * 1024, "source_limit"),
    ("int f(int a) { a + 1;" + "a;" * 3000 + "}", "traversal_limit"),
])
@requires_ts("c")
def test_a_partly_read_function_keeps_its_review_for_the_same_reason_only(source, reason):
    history = _history(source)
    assert history[SELECTION_FIELD] == {"version": 1, "reason": reason}
    assert review_has_current_foundation(history, source=source, file="unit.c")
    for other in (*_INCOMPLETE, "mixed", ""):
        if other != reason:
            changed = {**history, SELECTION_FIELD: {"version": 1, "reason": other}}
            assert not review_has_current_foundation(changed, source=source, file="unit.c")
    unrecorded = {key: value for key, value in history.items() if key != SELECTION_FIELD}
    assert not review_has_current_foundation(unrecorded, source=source, file="unit.c")


@requires_ts("c")
def test_a_review_without_the_parser_serves_only_while_it_is_missing(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr("core.audit.ts_extract._parse_file", lambda *_args: None)
        history = _history(_PLAIN)
        assert history[SELECTION_FIELD]["reason"] == "parser_unavailable"
        assert review_has_current_foundation(history, source=_PLAIN, file="unit.c")
    simple = "int f(int a) { return a; }"
    for source in (_PLAIN, simple, _BROKEN):
        assert not review_has_current_foundation(history, source=source, file="unit.c")
    assert review_has_current_foundation(_history(simple), source=simple, file="unit.c")


@requires_ts("c")
def test_the_recorded_reason_stays_with_merged_reviews():
    broken, plain = _history(_BROKEN), _history(_PLAIN)
    assert SELECTION_FIELD not in plain
    for merged in (record_intake(broken, []), merge_history(None, broken), merge_history(broken, broken),
                   panel_context_history(broken, [{"review_claims": broken}])):
        assert merged is not None and read_history(merged) is not None
        assert merged[SELECTION_FIELD] == broken[SELECTION_FIELD]
    for merged in (merge_history(plain, broken), merge_history(broken, plain),
                   panel_context_history(plain, [{"review_claims": broken}])):
        assert merged is not None and merged[SELECTION_FIELD]["reason"] == "mixed"
        assert not review_has_current_foundation(merged, source=_BROKEN, file="unit.c")
        assert not review_has_current_foundation(merged, source=_PLAIN, file="unit.c")


@requires_ts("c")
def test_reading_that_was_not_delivered_records_no_reason():
    answers = foundation_answers("c", request_id="owned", source=_BROKEN, file="unit.c")
    assert delivered_selection(answers, None) is None
    assert delivered_selection(answers, {"version": 1}) is None


@pytest.mark.slow
@pytest.mark.parametrize("parser", [pytest.param(True, marks=requires_ts("c")), False],
                         ids=["with-parser", "without-parser"])
def test_a_second_audit_of_unchanged_files_asks_for_no_review_again(tmp_path, parser):
    target = tmp_path / "src"
    target.mkdir()
    (target / "run.py").write_text(
        "import subprocess\n\n\ndef run(name):\n    return subprocess.run('ls ' + name, shell=True)\n")
    (target / "odd.c").write_text("int odd(const int *p, int n) {\n    if (p[n] >) return p[n - 1];\n"
                                  "    return p[n];\n}\n")
    spec = importlib.util.find_spec("tree_sitter_c")
    packages = str(Path(spec.origin).parents[1]) if parser and spec and spec.origin else ""
    with StandInModel(follow_ups=[_ASKED] * 2) as model:
        def run(command, *arguments):
            done = audit_command(tmp_path, model, *arguments, command=command,
                                 **({"settings": {"PYTHONPATH": packages}} if parser
                                    else {"without": ("tree_sitter_c",)}))
            assert done.returncode == 0, done.stdout + done.stderr
            return done.stdout

        def audit():
            seen = len(model.reviews)
            said = run("raptor-audit", "run", str(target), "--project", "small", "--model", "gpt-4.1-mini")
            return set(model.reviews[seen:]), said

        run("raptor-project-manager", "create", "small", "--target", str(target),
            "--output-dir", str(tmp_path / "project"))
        first, _said = audit()
        again, said = audit()
    assert first >= {"run", "odd"}
    assert again == set()
    assert "2 reused from prior runs" in said and "due again" not in said
