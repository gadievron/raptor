"""Functions that the user names with --pin are reviewed, whatever a quick check says."""
import pytest

from core.audit.gaps import compute_gaps, hoist_pins
from core.audit.orchestrator import (OrchestratorConfig, OrchestratorResult, ReviewOutcome,
                                     review_one_function)
from core.audit.shared_state import SharedState
from core.audit.strategy import strategies_from_item
from core.audit.tests.test_left_out_functions import SKIPS, _row
from core.audit.tests.test_listed_source import _make_project
from core.coverage.journal import append_entry, left_out_reason, merge_into_index
from core.staleness import hash_span
from core.testing.stand_in_model import StandInModel, audit_command


@pytest.mark.parametrize("flag", ["lexical_dead", "module_aborts_on_load", "build_excluded", "accessor"])
@pytest.mark.parametrize("pinned", [False, True])
def test_a_named_function_passes_each_check(tmp_path, flag, pinned):
    text = "int get_n(void) {\n    return 3;\n}\n"
    (tmp_path / "a.c").write_text(text)
    out = tmp_path / "out"
    out.mkdir()
    gap = {"file": "a.c", "name": "get_n", "line_start": 1, "line_end": 3, "sloc": 3, flag: True}
    if pinned:
        gap = hoist_pins([gap], ["a.c:get_n"])[0]
    asked = []

    def review(ctx, _config):
        asked.append(ctx["function"])
        return ReviewOutcome(file="a.c", function="get_n", status="clean", body="Looks fine.")

    shared = SharedState(checklist={"files": [{"path": "a.c", "items": [
        {"name": "get_n", "line_start": 1, "line_end": 3}]}]})
    outcome = review_one_function(gap, shared, OrchestratorConfig(target_path=tmp_path, out_dir=out),
                                  review, OrchestratorResult())
    assert asked == (["get_n"] if pinned else [])
    assert bool(left_out_reason(outcome)) is not pinned


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("sink", [None, {}])
def test_naming_a_function_that_an_earlier_audit_left_out_makes_it_due_again(tmp_path, sink):
    project, run, target = tmp_path / "project", tmp_path / "project" / "audit-1", tmp_path / "src"
    run.mkdir(parents=True)
    target.mkdir()
    text = "class Box:\n    def get_n(self):\n        return self.n\n\n    def other(self):\n        return self.m\n"
    (target / "a.py").write_text(text)
    for name, line in (("get_n", 2), ("other", 5)):
        row = _row(name, tools=["prefilter:skip"], body=SKIPS[2][2], line=line)
        row.file, row.line_end, row.clean_basis = "a.py", line + 1, "verdict"
        row.strategies = sorted(strategies_from_item({"name": name, "kind": "function"}, "a.py"))
        row.source_hash = hash_span(target / "a.py", line, line + 1)
        append_entry(run, row)
    merge_into_index(project, run)
    checklist = {"target_path": str(target), "files": [{"path": "a.py", "language": "python", "items": [
        {"name": name, "kind": "function", "line_start": line, "line_end": line + 1,
         "metadata": {"class_name": "Box"}} for name, line in (("get_n", 2), ("other", 5))]}]}

    def due(pins):
        found = compute_gaps(checklist, [], out_dir=tmp_path / "new", project_dir=project,
                             reuse_sink=sink, pins=pins)
        return {gap["name"] for gap in found}

    before = due(None)
    assert due(["a.py:Box.get_n"]) == due(["a.py:get_n"]) == before | {"get_n"}
    assert "get_n" not in before


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("later", [None, "error", "provisional"])
@pytest.mark.parametrize("merged", [False, True])
@pytest.mark.parametrize("own", [False, True])
@pytest.mark.parametrize("sink", [None, {}])
def test_only_a_settled_review_of_a_named_function_counts(tmp_path, merged, own, sink, later):
    project, first, second = tmp_path / "p", tmp_path / "p" / "audit-1", tmp_path / "p" / "audit-2"
    target = tmp_path / "src"
    for d in (first, second, target):
        d.mkdir(parents=True)
    (target / "a.py").write_text("def get_n(self):\n    return self.n\n")
    strategies = sorted(strategies_from_item({"name": "get_n", "kind": "function"}, "a.py"))

    def row(**kw):
        r = _row("get_n", **kw)
        r.file, r.line_end, r.clean_basis, r.strategies = "a.py", 2, "verdict", strategies
        r.source_hash = hash_span(target / "a.py", 1, 2)
        return r
    append_entry(first, row(tools=["prefilter:skip"], body=SKIPS[2][2]))
    merge_into_index(project, first)
    review = row(model="m", body="Looks fine.")
    review.run_id = "audit-2"
    if later == "error":
        review.verdict = "error"
    elif later:
        review.verdict, review.provisional = "finding", True
    append_entry(second, review)
    if merged:
        merge_into_index(project, second)
    checklist = {"target_path": str(target), "files": [{"path": "a.py", "language": "python", "items": [
        {"name": "get_n", "kind": "function", "line_start": 1, "line_end": 2}]}]}

    def due(pins):
        return {g["name"] for g in compute_gaps(checklist, [], out_dir=second, project_dir=project,
                reuse_sink=sink, own_run_reuse=own, current_model="m", pins=pins)}
    assert due(["a.py:get_n"]) == ({"get_n"} if later else set())


@pytest.mark.slow
def test_a_resume_of_an_audit_with_a_named_function_repeats_only_the_interrupted_review(tmp_path):
    tmp_path.chmod(0o700)
    target, project = tmp_path / "target", tmp_path / "project"
    target.mkdir()
    (target / "box.py").write_text("class Box:\n    def get_n(self):\n        return self.n\n")
    start = "import subprocess\n\n\ndef {}(name):\n    return subprocess.run('ls ' + name, shell=True)\n"
    (target / "one.py").write_text(start.format("first"))
    _make_project(tmp_path, target, project)
    with StandInModel(clean=("get_n", "first", "second")) as model:
        def audit(*arguments):
            model.reviews.clear()
            done = audit_command(tmp_path, model, *arguments)
            assert done.returncode == 0, done.stderr[-3000:]
            return set(model.reviews), done.stdout

        def new(name, *extra):
            return audit("run", str(target), "--project", "demo", "--out", str(project / name), "--model",
                         "gpt-4.1-mini", "--max-workers", "1", "--max-cost", "5", *extra)

        asked, text = new("a")
        assert asked == {"first"} and "1 function left out by the quick check" in text
        (target / "two.py").write_text(start.format("second"))
        model.mode = "junk:second"
        asked, text = new("b", "--pin", "box.py:get_n")
        assert asked == {"get_n", "second"} and "Terminated: complete" not in text
        model.mode = "ok"
        asked, text = audit("resume", str(project / "b"))
        assert asked == {"second"} and "Terminated: complete" in text
