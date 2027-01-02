"""A review is sent only while the lines still hold the listed function."""
import ast
import hashlib
import json
import re
import shlex
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from core.audit import discovery
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.listed_source import (
    SOURCE_CHANGED, edited_files, listed_source_current, missing_files, name_changed_source, remember_missing_files,
    require_listed_source, returned_files)
from core.audit.report import generate_report
from core.audit.review_availability import review_deferral_reason
from core.audit.review_failures import (
    MAX_NAMED, _Listing, conclude_reviews, load_review_failures, name_failures, note_refused_review)
from core.audit.source_anchor import hash_source_spans, parse_source_anchor
from core.audit.triage import TriageBucket, classify_all
from core.coverage.journal import ReviewJournalEntry, append_entry
from core.inventory import save_checklist
from core.inventory.builder import build_inventory
from core.inventory.perlasm import NOT_GENERATED
from core.json import load_json, save_json
from core.testing.stand_in_model import REPO, StandInModel, audit_command

# They get the finished request from a caller that built it with ``_build_context``.
SENDERS = {
    ("core/audit/deepen_continuation.py", "dispatch"),
    ("core/audit/knowledge_runtime.py", "wrap_review"),
    ("core/audit/late_joern_continuation.py", "dispatch"),
    ("core/audit/live_sink_continuation.py", "dispatch"),
    ("core/audit/multi_review.py", "build_task_factory"),
    ("core/audit/orchestrator.py", "_multi_pass_review"),
    ("core/audit/orchestrator.py", "_timeout_reduced_retry"),
}
# They ask about several functions or a data flow and give no function a verdict.
QUESTIONS = {
    ("core/audit/discovery.py", "run_assumption_mining"),
    ("core/audit/discovery.py", "run_contract_discovery"),
    ("core/audit/discovery.py", "run_focused_lens_sweep"),
    ("core/audit/discovery.py", "run_state_machine_discovery"),
    ("core/audit/discovery.py", "run_workflow_discovery"),
    ("core/audit/orchestrator.py", "_review_flow_traces"),
}
CODE = "def one(x):\n    return x + 1\n\n\ndef two(x):\n    return x * 2\n"


@pytest.fixture
def listed(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    unit = target / "unit.py"
    unit.write_text(CODE)
    checklist = build_inventory(str(target), str(tmp_path / "list"))
    gaps = {item["name"]: {"file": "unit.py", **{k: item[k] for k in ("name", "line_start", "line_end")}}
            for item in checklist["files"][0]["items"] if item["kind"] == "function"}
    return target, unit, checklist, gaps


def test_unchanged_functions_pass(listed):
    target, unit, checklist, gaps = listed
    assert all(listed_source_current(checklist, target, gap) for gap in gaps.values())
    unit.write_text(CODE.replace("x * 2", "x * 3"))
    assert listed_source_current(checklist, target, gaps["one"])


@pytest.mark.parametrize("text", [
    CODE.replace("x * 2", "x * 3"), "import os\n\n" + CODE, "", None])
def test_other_code_in_these_lines_is_refused(listed, text):
    target, unit, checklist, gaps = listed
    unit.unlink() if text is None else unit.write_text(text)
    assert not listed_source_current(checklist, target, gaps["two"])
    with pytest.raises(KnowledgeCallRefused) as refused:
        require_listed_source(checklist, target, gaps["two"])
    assert refused.value.reason == SOURCE_CHANGED
    assert "Source code changed" in review_deferral_reason(SOURCE_CHANGED)


def test_a_function_without_measured_end_needs_the_unchanged_file(listed):
    target, unit, checklist, gaps = listed
    gap = {**gaps["one"], "line_end": None}
    assert listed_source_current(checklist, target, gap)
    unit.write_text(CODE + "\n")
    assert not listed_source_current(checklist, target, gap)


def test_a_file_that_is_not_in_the_list_cannot_be_checked(listed):
    target, _unit, checklist, gaps = listed
    assert listed_source_current(None, target, gaps["one"])
    assert listed_source_current({"files": [{"path": "unit.py"}]}, target, gaps["one"])
    assert listed_source_current(checklist, target, {**gaps["one"], "file": "other.py"})


def test_a_function_of_a_compiled_program_is_checked_elsewhere(tmp_path):
    gap = {"file": "binary:/tool", "name": "main", "line_start": 0}
    assert listed_source_current(
        {"files": [{"path": "binary:/tool", "language": "binary", "sha256": "0" * 64, "items": []}]}, tmp_path, gap)


SHIFTED = "import os\nimport re\nimport sys\n"


def test_questions_about_several_functions_never_hold_lines_of_other_code(tmp_path):
    source = "".join(
        f"def {name}(value):\n    save(value)\n    total = 1\n    total += 2\n    return {called}(value)\n\n\n"
        for name, called in (("caller", "callee"), ("callee", "print"), ("other", "callee")))
    unit = tmp_path / "unit.py"
    unit.write_text(source)
    checklist = build_inventory(str(tmp_path), str(tmp_path.parent / "list"))
    index = discovery._build_func_index(checklist)
    sites = [{"file": "unit.py", "line": line, "function": "f", "code": "total"} for line in (3, 10, 17)]
    census = {"fields": {"total": {"writes": sites, "reads": sites}}}

    def questions():
        return (
            [name for name in index if discovery._read_function_source(tmp_path, index[name], 1000)],
            [name for name in index if discovery._detect_side_effects(name, index[name], tmp_path)],
            discovery._collect_caller_signatures("unit.py:callee", checklist, tmp_path),
            discovery.build_state_machine_bundles(
                census, target_path=tmp_path, min_files=1, checklist=checklist))

    texts, effects, callers, states = questions()
    assert len(texts) == len(effects) == 3 and callers.count("Caller:") == 2
    assert len(states[0].handler_sites) == 6
    unit.write_text(SHIFTED + source)
    assert questions() == ([], [], "", [])
    # Only the function that is still in its lines is asked about.
    unit.write_text(source.replace("def other", SHIFTED + "def other"))
    texts, effects, callers, states = questions()
    assert texts == effects == ["unit.py:caller", "unit.py:callee"] and callers.count("Caller:") == 1
    assert len(states[0].handler_sites) == 4


def test_a_function_is_not_skipped_for_what_other_lines_hold(tmp_path):
    source = "int small(int a) {\n    return a + 1;\n}\n"
    unit = tmp_path / "unit.c"
    unit.write_text(source)
    checklist = build_inventory(str(tmp_path), str(tmp_path.parent / "list"))
    item = next(item for item in checklist["files"][0]["items"] if item["name"] == "small")
    gap = {**item, "file": "unit.c", "sloc": 3}

    def decision():
        found, = classify_all([gap], sink_unreachable_keys=frozenset({"unit.c:small"}),
                              target_path=tmp_path, checklist=checklist).values()
        return found.bucket

    assert decision() == TriageBucket.SKIP
    unit.write_text("char buf[8];\nvoid f(void) {}\n\n" + source)
    assert decision() != TriageBucket.SKIP


@pytest.mark.parametrize("gaps, named", [
    ([], None), (["a.pl: generation failed"], "a.pl: generation failed"),
    ([f"{number}.pl: failed" for number in range(5)], "2.pl: failed; and 2 more")])
def test_the_report_names_scripts_without_generated_assembly(tmp_path, gaps, named):
    save_checklist(tmp_path, {"files": [], "perlasm": {"gaps": gaps}})
    told = [line for line in generate_report(tmp_path, final_status="completed")["completeness"]["missing"]
            if line.startswith(NOT_GENERATED)]
    assert (len(told) == 1 and told[0].endswith(named)) if named else not told


@pytest.mark.parametrize("count", [1, MAX_NAMED + 3])
def test_a_refused_function_counts_as_not_reviewed(tmp_path, count):
    result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
    for number in range(count):
        note_refused_review(result, {"file": "unit.py", "name": f"f{number}", "line_start": number + 1},
                            SOURCE_CHANGED)
    conclude_reviews(tmp_path, result, resumed=False)
    assert result.terminated_by == "no_review_succeeded"
    lines = name_failures(load_review_failures(tmp_path))
    assert lines[0] == ("model review of unit.py:f0 "
                        "(its source code changed after the function list was made)")
    assert len(lines) == min(count, MAX_NAMED + 1)
    assert count == 1 or lines[-1].startswith("model reviews of 3 more functions")


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_an_earlier_failure_follows_the_function_to_its_new_line(tmp_path):
    def conclude(resumed, *names):
        result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
        for name in names:
            note_refused_review(result, {"file": "unit.py", "name": name, "line_start": 5}, SOURCE_CHANGED)
        conclude_reviews(tmp_path, result, resumed=resumed)
        failures = load_review_failures(tmp_path)
        return failures and [(row["function"], row["line"]) for row in failures["failed"]]

    assert conclude(False, "gone", "two") == [("gone", 5), ("two", 5)]
    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.py").write_text("import os\n\n\n" + CODE)
    listed = build_inventory(str(target), str(tmp_path / "list"))
    save_checklist(tmp_path, listed)
    two = next(item for item in listed["files"][0]["items"] if item["name"] == "two")
    assert conclude(True) == [("two", 8)]
    append_entry(tmp_path, ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", source_hash=two["span_hash"], file="unit.py", function="two",
        line_start=8, line_end=9, verdict="clean", model="m", run_id="r", body="checked"))
    assert conclude(True) is None


A = "class A:\n    def run(self, x):\n        return x + 1\n\n\n"
B = "class B:\n    def run(self, x):\n        return x + 2\n\n\n"
C = "class C:\n    def run(self, x):\n        return x + 3\n\n\n"
TWICE = "class D:\n    def run(self, x):\n        return 4\n\n    def run(self, x):\n        return {}\n\n\n"


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("imported", [False, True])
@pytest.mark.parametrize("before, failing, after, reviewed, open_ones", [
    # Both moved, and both, one or none of them have a review.
    (A + B, [2, 7], "#\n" + A + B, [3, 8], []),
    (A + B, [2, 7], "#\n" + A + B, [3], [8]),
    (A + B, [2, 7], "#\n" + A + B, [], [3, 8]),
    # One now stands on the old line of the other.
    (A + B, [7], "#\n" * 5 + A + B, [7], [12]),
    (A + B, [7], "#\n" * 5 + A + B, [12], []),
    # One was removed: the failed one, or the other one.
    (A + B, [2], B, [2], []),
    (A + B, [7], B, [], [2]),
    (A + B, [2, 7], "#\n" + B, [3], []),
    # One was added, before or after.
    (A, [2], C + A, [2], [7]),
    (A, [2], C + A, [7], []),
    # They changed places.
    (A + B, [2], B + A, [2], [7]),
    (A + B, [2], B + A, [7], []),
    # One was edited.
    (A + B, [2, 7], A + B.replace("x + 2", "x * 2"), [2], [7]),
    (A + B, [2, 7], "#\n" + A + B.replace("x + 2", "x * 2"), [8], [3]),
    # Nothing but the text tells them apart, or, once that was edited, nothing.
    (TWICE.format(5), [5], "#\n" + TWICE.format(5), [3], [6]),
    (TWICE.format(5), [5], "#\n" + TWICE.format(5), [6], []),
    (TWICE.format(5), [5], "#\n" + TWICE.format(6), [3], [6]),
    (TWICE.format(5), [5], "#\n" + TWICE.format(6), [6], [3]),
    (TWICE.format(5), [5], "#\n" + TWICE.format(6), [3, 6], []),
    # All are gone.
    (A + B, [2, 7], CODE, [], []),
])
def test_functions_of_one_name_are_told_apart_after_an_edit(
        tmp_path, before, failing, after, reviewed, open_ones, imported):
    from core.audit.source_anchor import make_source_anchor
    target = tmp_path / "target"
    target.mkdir()
    (target / "other.py").write_text("#\n" + A)

    def make_list(text):
        (target / "unit.py").write_text(text)
        save_checklist(tmp_path, build_inventory(str(target), str(tmp_path / "list")))

    def conclude(resumed, lines=()):
        result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
        for line in lines:
            note_refused_review(result, {"file": "unit.py", "name": "run", "line_start": line}, SOURCE_CHANGED)
        conclude_reviews(tmp_path, result, resumed=resumed)
        rows = (load_review_failures(tmp_path) or {"failed": ()})["failed"]
        assert result.terminated_by == ("complete" if not rows else result.terminated_by)
        return [row["line"] for row in rows]

    def review(file, line):
        listed = load_json(tmp_path / "list" / "checklist.json")
        record = next(row for row in listed["files"] if row["path"] == file)
        span = next(item["span_hash"] for item in record["items"] if item.get("line_start") == line)
        append_entry(tmp_path, ReviewJournalEntry(
            ts="2026-01-01T00:00:00Z", source_hash=make_source_anchor(record["sha256"], span), file=file,
            function="run", line_start=line, line_end=line + 1, verdict="clean", model="m", run_id="r",
            body="checked", **({"reused": True, "reused_from_run": "other"} if imported else {})))

    make_list(before)
    review("other.py", 3)
    for line in {2, 7} - set(failing) if "class B" in before else ():
        review("unit.py", line)
    assert conclude(False, failing) == failing
    make_list(after)
    for line in reviewed:
        review("unit.py", line)
    assert conclude(True) == open_ones
    for line in open_ones:
        review("unit.py", line)
    assert conclude(True) == []


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("deleted", [True, False])
def test_a_failure_ends_with_its_file(tmp_path, deleted):
    target = tmp_path / "target"
    target.mkdir()
    for name in ("unit.py", "other.py"):
        (target / name).write_text(CODE)
    result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
    note_refused_review(result, {"file": "unit.py", "name": "two", "line_start": 5}, "api_error")
    conclude_reviews(tmp_path, result, resumed=False)
    (target / "unit.py").unlink()
    save_checklist(tmp_path, build_inventory(str(target), str(tmp_path / "list")))
    if not deleted:
        (target / "unit.py").write_text(CODE)  # It is there, but the list does not have it.
    result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
    conclude_reviews(tmp_path, result, resumed=True)
    assert (load_review_failures(tmp_path) is None) is deleted


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_a_review_of_the_old_lines_does_not_settle_a_refusal(tmp_path):
    """The refused function has new lines; its review and the list name the old ones."""
    from core.audit.source_anchor import make_source_anchor
    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.py").write_text(CODE)
    listed = build_inventory(str(target), str(tmp_path / "list"))
    save_checklist(tmp_path, listed)
    record = listed["files"][0]
    two = next(item for item in record["items"] if item["name"] == "two")
    append_entry(tmp_path, ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", source_hash=make_source_anchor(record["sha256"], two["span_hash"]),
        file="unit.py", function="two", line_start=two["line_start"], line_end=two["line_end"],
        verdict="clean", model="m", run_id="r", body="checked"))
    result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
    note_refused_review(result, {**two, "file": "unit.py"}, SOURCE_CHANGED)
    conclude_reviews(tmp_path, result, resumed=True)
    assert result.terminated_by == "reviews_missing"


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("failed_again", [False, True])
def test_a_verdict_of_another_run_settles_an_earlier_failure(tmp_path, failed_again):
    result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
    gap = {"file": "unit.py", "name": "two", "line_start": 5}
    note_refused_review(result, gap, SOURCE_CHANGED)
    conclude_reviews(tmp_path, result, resumed=False)
    append_entry(tmp_path, ReviewJournalEntry(
        ts="2026-01-01T00:00:00Z", source_hash="0" * 12, file="unit.py", function="two", line_start=5,
        line_end=6, verdict="clean", model="m", run_id="r", body="checked", reused=True, reused_from_run="other"))
    result = SimpleNamespace(terminated_by="complete", outcomes=[], failed_reviews={}, _lock=threading.Lock())
    if failed_again:
        note_refused_review(result, {**gap, "name": "one", "line_start": 1}, SOURCE_CHANGED)
    conclude_reviews(tmp_path, result, resumed=True)
    failures = load_review_failures(tmp_path)
    assert [row["function"] for row in failures["failed"]] == ["one"] if failed_again else failures is None


def test_an_edit_is_the_reason_of_every_failure_that_it_causes(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.py").write_text(CODE)
    listed = build_inventory(str(target), str(tmp_path / "list"))
    items = {item["name"]: item for item in listed["files"][0]["items"]}
    one, two = (("unit.py", name, items[name]["line_start"]) for name in ("one", "two"))
    result = SimpleNamespace(
        failed_reviews={one: "native_completion"}, files_before={}, _lock=threading.Lock(), outcomes=[
            SimpleNamespace(file=two[0], function=two[1], line=two[2], status="error")])
    name_changed_source(result, listed, target)
    assert result.failed_reviews == {one: "native_completion"}
    (target / "unit.py").write_text("import os\n" + CODE)
    name_changed_source(result, listed, target)
    assert result.failed_reviews == {one: SOURCE_CHANGED, two: SOURCE_CHANGED}


UNITS = "import subprocess\n" + "".join(f"""

def handle_{number}(name, limit):
    total = 0
    for item in range(limit):
        total += subprocess.call("echo " + name + str(item + {number}), shell=True)
    return total
""" for number in range(3))


@pytest.mark.slow
@pytest.mark.parametrize("edited_at", [1, 2])
def test_a_real_audit_whose_source_is_edited_meanwhile_can_be_finished(tmp_path, edited_at):
    tmp_path.chmod(0o700)
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    unit = target / "unit.py"
    unit.write_text(UNITS)
    names = [f"handle_{number}" for number in range(3)]
    with StandInModel(clean=names) as model:
        def edit():
            if model.requests == edited_at:  # While the model has the request.
                unit.write_text("import os\n\n\n" + UNITS)

        model.on_request = edit
        done = audit_command(tmp_path, model, "run", str(target), "--out", str(out), "--model",
                             "gpt-4.1-mini", "--max-workers", "1", "--max-cost", "5")
        text = done.stdout + done.stderr
        assert done.returncode == (1 if edited_at == 1 else 0), text[-3000:]
        assert "Source files changed" in text or "Fix the cause" in text
        assert load_json(out / ".raptor-run.json")["status"] == "interrupted"
        open_ones = {row["function"] for row in load_review_failures(out)["failed"]}
        assert len(open_ones) == 4 - edited_at and len(model.reviews) == edited_at
        for name in open_ones:
            assert f"Missing: model review of unit.py:{name} (its source code changed" in text
        listing = re.search(r"First make it again: libexec/raptor-build-checklist (.+?) \.", text)
        again = re.search(r"Resume with: libexec/raptor-audit (.+)", text)
        subprocess.run([sys.executable, str(REPO / "libexec" / "raptor-build-checklist"),
                        *shlex.split(listing[1])], check=True, capture_output=True, timeout=300,
                       env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"),
                            "XDG_DATA_HOME": str(tmp_path / "data"), "_RAPTOR_TRUSTED": "1"})
        model.reviews.clear()
        done = audit_command(tmp_path, model, *shlex.split(again[1]))
    assert done.returncode == 0 and "Terminated: complete" in done.stdout, done.stderr[-3000:]
    assert set(model.reviews) == open_ones


@pytest.mark.slow
@pytest.mark.parametrize("written_at", [1, 2])
def test_an_audit_goes_on_after_a_file_was_edited_and_put_back(tmp_path, written_at):
    tmp_path.chmod(0o700)
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    unit = target / "unit.py"
    unit.write_text(UNITS)
    names = [f"handle_{number}" for number in range(3)]
    with StandInModel(clean=names) as model:
        def write():
            if model.requests == written_at:
                unit.write_text("import os\n\n\n" + UNITS)
                unit.write_text(UNITS)

        model.on_request = write
        done = audit_command(tmp_path, model, "run", str(target), "--out", str(out), "--model",
                             "gpt-4.1-mini", "--max-workers", "1", "--max-cost", "5")
        text = done.stdout + done.stderr
        assert load_json(out / ".raptor-run.json")["status"] == "interrupted", text[-3000:]
        assert done.returncode == 0 and "content that is in the function list" in text
        missing, = load_review_failures(out)["failed"]
        assert missing["reason"] == "source_written_during_review"
        again = re.search(r"Resume with: libexec/raptor-audit (.+)", text)
        model.reviews.clear()
        done = audit_command(tmp_path, model, *shlex.split(again[1]))
    assert done.returncode == 0 and "Terminated: complete" in done.stdout, done.stderr[-3000:]
    assert model.reviews == [missing["function"]] and load_review_failures(out) is None


@pytest.mark.slow
def test_reviews_of_another_audit_of_the_project_finish_an_interrupted_one(tmp_path):
    """Also for functions of one name."""
    tmp_path.chmod(0o700)
    target, project = tmp_path / "target", tmp_path / "project"
    target.mkdir()
    unit = target / "unit.py"
    code = UNITS + "\n\n" + A + B
    unit.write_text(code)
    _make_project(tmp_path, target, project)
    with StandInModel(clean=("run", "", *(f"handle_{number}" for number in range(3)))) as model:
        def audit(name, *command):
            done = audit_command(tmp_path, model, *(command or (
                "run", str(target), "--project", "demo", "--out", str(project / name), "--model", "gpt-4.1-mini",
                "--max-workers", "1", "--max-cost", "5")))
            return done, done.stdout + done.stderr

        def edit():
            if len(model.reviews) == 2:
                unit.write_text("#\n" + code)

        model.on_request = edit
        _, text = audit("one")
        assert load_review_failures(project / "one")["failed"], text[-3000:]
        listing = re.search(r"First make it again: libexec/raptor-build-checklist (.+?) \.", text)
        again = re.search(r"Resume with: libexec/raptor-audit (.+)", text)
        model.on_request = lambda: None
        done, text = audit("two")
        assert done.returncode == 0 and "Terminated: complete" in done.stdout, text[-3000:]
        subprocess.run([sys.executable, str(REPO / "libexec" / "raptor-build-checklist"),
                        *shlex.split(listing[1])], check=True, capture_output=True, timeout=300,
                       env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"),
                            "XDG_DATA_HOME": str(tmp_path / "data"), "_RAPTOR_TRUSTED": "1"})
        done, text = audit("one", *shlex.split(again[1]))
    assert load_review_failures(project / "one") is None, text[-3000:]
    assert done.returncode == 0 and "Terminated: complete" in done.stdout, text[-3000:]


@pytest.mark.slow
def test_a_real_audit_with_functions_of_one_name_can_be_finished_after_an_edit(tmp_path):
    tmp_path.chmod(0o700)
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    units = {"unit.py": A + B, "Unit.java": (
        "class Unit {\n  int run(int a) {\n    return a;\n  }\n"
        "  int run(String a) throws Exception {\n    Runtime.getRuntime().exec(a);\n    return 1;\n  }\n}\n")}
    comments = {"unit.py": "#\n", "Unit.java": "//\n"}
    for name, text in units.items():
        (target / name).write_text(text)
    with StandInModel(clean=("run", "")) as model:
        def edit():
            if model.requests == 1:
                for name, text in units.items():
                    (target / name).write_text(comments[name] + text)

        model.on_request = edit
        done = audit_command(tmp_path, model, "run", str(target), "--out", str(out), "--model",
                             "gpt-4.1-mini", "--max-workers", "1", "--max-cost", "5")
        text = done.stdout + done.stderr
        assert load_review_failures(out), text[-3000:]
        listing = re.search(r"First make it again: libexec/raptor-build-checklist (.+?) \.", text)
        again = re.search(r"Resume with: libexec/raptor-audit (.+)", text)
        subprocess.run([sys.executable, str(REPO / "libexec" / "raptor-build-checklist"),
                        *shlex.split(listing[1])], check=True, capture_output=True, timeout=300,
                       env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"),
                            "XDG_DATA_HOME": str(tmp_path / "data"), "_RAPTOR_TRUSTED": "1"})
        done = audit_command(tmp_path, model, *shlex.split(again[1]))
    assert load_review_failures(out) is None, done.stderr[-3000:]
    assert done.returncode == 0 and "Terminated: complete" in done.stdout, done.stderr[-3000:]


def _listed_and_recorded(out, file="unit.py"):
    """The hash in the function list and those of the recorded reviews, per function."""
    listed = {item["name"]: item["span_hash"] for row in load_json(out / "checklist.json")["files"]
              if row["path"] == file for item in row["items"] if item.get("span_hash")}
    recorded, journal = {}, out / "review-journal.jsonl"
    for row in map(json.loads, journal.read_text().splitlines() if journal.exists() else ()):
        if row["line_start"] and row["file"] == file:
            bound = parse_source_anchor(row["source_hash"])
            recorded.setdefault(row["function"], set()).add(bound[1] if bound else row["source_hash"])
    return listed, recorded


@pytest.mark.slow
@pytest.mark.parametrize("edited_at", ["request", "answer"])
def test_a_group_request_never_holds_lines_of_other_code(tmp_path, edited_at):
    """Short functions are reviewed together in one request."""
    tmp_path.chmod(0o700)
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    unit = target / "unit.js"
    code = "".join(f"function small_{number}() {{\n  return {number};\n}}\n\n" for number in range(24))
    unit.write_text(code)
    names = [f"small_{number}" for number in range(24)]
    with StandInModel(clean=names) as model:
        def edit():
            if model.requests == (1 if edited_at == "request" else 2):
                unit.write_text("function added() {\n  return 1;\n}\n\n" + code)

        model.on_request = edit
        done = audit_command(tmp_path, model, "run", str(target), "--out", str(out), "--model",
                             "gpt-4.1-mini", "--max-workers", "1", "--max-cost", "5")
    text = done.stdout + done.stderr
    assert model.groups, text[-3000:]
    listed, recorded = _listed_and_recorded(out, "unit.js")
    assert all(hashes == {listed[name]} for name, hashes in recorded.items())
    failed = {row["function"] for row in load_review_failures(out)["failed"]}
    assert failed and not failed & set(recorded)
    assert load_json(out / ".raptor-run.json")["status"] == "interrupted"
    assert "its source code changed after the function list was made" in text and "Resume with" in text


@pytest.mark.slow
def test_a_second_review_during_an_edit_records_nothing_about_other_code(tmp_path):
    tmp_path.chmod(0o700)
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    unit = target / "unit.py"
    unit.write_text(UNITS)
    with StandInModel() as model:
        def edit():
            if len(model.reviews) == 3:  # The first request after the three first reviews.
                unit.write_text("import os\n\n\n" + UNITS)

        model.on_request = edit
        done = audit_command(tmp_path, model, "run", str(target), "--out", str(out), "--model",
                             "gpt-4.1-mini", "--max-workers", "1", "--max-cost", "5")
    text = done.stdout + done.stderr
    assert done.returncode == 0, text[-3000:]
    assert unit.read_text() != UNITS and "Terminated: source_changed" in done.stdout
    assert load_json(out / ".raptor-run.json")["status"] == "interrupted"
    listed, recorded = _listed_and_recorded(out)
    assert recorded and all(hashes == {listed[name]} for name, hashes in recorded.items())


def _calls(tree, wanted):
    """The outermost function around each call of a function named in *wanted*."""
    found = set()
    for top in tree.body:
        for owner in top.body if isinstance(top, ast.ClassDef) else [top]:
            for node in ast.walk(owner):
                if isinstance(node, ast.Call):
                    name = getattr(node.func, "attr", getattr(node.func, "id", None))
                    if name in wanted:
                        found.add(getattr(owner, "name", "module"))
    return found


@pytest.mark.wall_budget(30)  # Parses the largest source files.
def test_every_review_request_is_built_by_the_shared_function():
    """A new place that builds a request has to use ``_build_context``, which checks the source."""
    builders, senders = set(), set()
    files = [REPO / "libexec" / "raptor-audit", *(REPO / "core").rglob("*.py"), *(REPO / "packages").rglob("*.py")]
    for path in files:
        if "tests" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if "assemble_context" not in text and "review_fn" not in text:
            continue
        tree, name = ast.parse(text), str(path.relative_to(REPO))
        builders |= {(name, owner) for owner in _calls(tree, {"assemble_context"})}
        building = _calls(tree, {"_build_context"})
        senders |= {(name, owner) for owner in _calls(
            tree, {"review_fn", "batch_review_fn", "_knowledge_continuation_review"}) - building}
    # The command ``raptor-audit context`` prints the source for a person and asks no model.
    assert builders == {("core/audit/orchestrator.py", "_build_context"), ("libexec/raptor-audit", "cmd_context")}
    assert senders == SENDERS | QUESTIONS


def _make_project(tmp_path, target, project):
    for name in ("home", "data"):
        (tmp_path / name).mkdir(mode=0o700)
    subprocess.run(
        [sys.executable, str(REPO / "libexec/raptor-project-manager"), "create", "demo", "--target",
         str(target), "--output-dir", str(project)], cwd=REPO, capture_output=True, timeout=300, check=True,
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"), "LANG": "C.UTF-8",
             "XDG_DATA_HOME": str(tmp_path / "data"), "_RAPTOR_TRUSTED": "1"})


@pytest.mark.slow
def test_a_new_audit_in_a_project_reviews_the_present_source(tmp_path):
    """The project keeps one function list; it is older than the edit."""
    tmp_path.chmod(0o700)
    target, project = tmp_path / "target", tmp_path / "project"
    target.mkdir()
    unit, kept, gone = target / "unit.py", target / "kept.py", target / "gone.py"
    unit.write_text(UNITS)
    kept.write_text(UNITS.replace("handle_", "kept_"))
    gone.write_text(UNITS.replace("handle_", "gone_"))
    clean = [f"{kind}_{number}" for kind in ("handle", "kept", "gone", "added", "new") for number in range(3)]

    _make_project(tmp_path, target, project)
    with StandInModel(clean=clean) as model:
        def audit(name):
            model.reviews.clear()
            done = audit_command(tmp_path, model, "run", str(target), "--project", "demo", "--out",
                                 str(project / name), "--model", "gpt-4.1-mini", "--max-workers", "1",
                                 "--max-cost", "5")
            assert done.returncode == 0 and "Terminated: complete" in done.stdout, done.stderr[-3000:]
            return set(model.reviews), done.stdout

        first, _ = audit("one")
        assert first == {f"{kind}_{number}" for kind in ("handle", "kept", "gone") for number in range(3)}
        assert (project / "one" / "checklist.json").is_symlink()
        unit.write_text("import os\n\n\n" + UNITS.replace("handle_1", "added_1"))
        gone.unlink()
        (target / "new.py").write_text(UNITS.replace("handle_", "new_"))
        second, text = audit("two")
    assert "Source files changed since the function list was made" in text
    assert second == {"added_1", "new_0", "new_1", "new_2"}
    listed, recorded = _listed_and_recorded(project / "two", "unit.py")
    assert all(hashes == {listed[name]} for name, hashes in recorded.items() if name in listed)
    assert "gone.py" not in {row["path"] for row in load_json(project / "checklist.json")["files"]}


def test_a_review_that_was_never_sent_does_not_replace_a_review(tmp_path):
    from core.coverage.journal import (
        ReviewJournalEntry, append_entry, entry_earns_function_coverage, is_mechanical_echo,
        load_entries)
    for verdict, second in (("clean", 1), ("deferred", 2)):
        append_entry(tmp_path, ReviewJournalEntry(
            ts=f"2026-01-01T00:00:0{second}+00:00", run_id="r", file="a.py", function="f", line_start=1,
            line_end=2, verdict=verdict, source_hash="0" * 12))
    rows = load_entries(tmp_path)
    assert [row.verdict for row in rows] == ["clean", "deferred"]
    assert [is_mechanical_echo(row) for row in rows] == [False, True]
    assert [entry_earns_function_coverage(row) for row in rows] == [True, False]


def test_no_row_is_written_for_a_review_that_was_never_sent(tmp_path):
    from core.audit.collector import append_journal_for_outcome
    from core.audit.orchestrator import ReviewOutcome
    outcome = ReviewOutcome("a.py", "f", "deferred", body="source_changed_since_listing")
    assert append_journal_for_outcome(out_dir=tmp_path, target_path=tmp_path, run_id="r",
                                      outcome=outcome, gap={"line_start": 1}) is None
    assert not (tmp_path / "review-journal.jsonl").exists()


@pytest.mark.parametrize("ending", ["\n", "\r\n", "\r"])
def test_the_one_place_that_builds_a_request_refuses_changed_lines(tmp_path, ending):
    from core.audit.orchestrator import _build_context
    from core.audit.pipeline import AuditPipelineOpts, ReviewMode, _build_orchestrator_config
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    unit = target / "unit.py"
    unit.write_bytes(CODE.replace("\n", ending).encode())
    checklist = build_inventory(str(target), str(out))
    gap = {**next(item for item in checklist["files"][0]["items"] if item["name"] == "two"), "file": "unit.py"}
    config = _build_orchestrator_config(
        AuditPipelineOpts(target_path=target, out_dir=out), None, ["captured"], ReviewMode.SECURITY)
    config.enable_session_context = False
    assert "return x * 2" in _build_context(config, gap, checklist, None)["source"]
    unit.write_bytes(("import os\n\n" + CODE).encode())
    with pytest.raises(KnowledgeCallRefused, match=SOURCE_CHANGED):
        _build_context(config, gap, checklist, None)


def test_the_user_is_told_that_parsers_avoid_needless_refusals(monkeypatch):
    from core.audit.listed_source import advise_on_refusals
    monkeypatch.setattr("core.inventory.extractors._get_ts_languages", lambda: ["go"])
    checklist = {"files": [{"path": f"a.{language}", "language": language, "items": [
        {"name": "f", "line_start": 1, "line_end": end}]}
        for language, end in (("ruby", None), ("go", None), ("perl", None), ("python", 2))]}
    failures = {"failed": [{"file": f"a.{language}", "function": "f", "reason": SOURCE_CHANGED}
                           for language in ("go", "perl", "python")]}
    assert advise_on_refusals(checklist, failures) == ""
    failures["failed"].append({"file": "a.ruby", "function": "f", "reason": SOURCE_CHANGED})
    advice = advise_on_refusals(checklist, failures)
    assert "(ruby)" in advice and "uv sync --locked --inexact --extra grammars" in advice


WORKFLOW = b"on: push\njobs:\n  build:\n    runs-on: x\n    steps:\n      - run: echo one\n      - run: echo two\n"
KINDS = {
    "plain.py": CODE.encode(),
    "crlf.py": CODE.replace("\n", "\r\n").encode(),
    "cr.py": CODE.replace("\n", "\r").encode(),
    "bom.py": b"\xef\xbb\xbf" + CODE.encode(),
    "latin.py": b"# \xe9\n" + CODE.encode(),
    "noend.py": CODE.rstrip().encode(),
    "feed.py": CODE.replace("\n\n", "\n\x0c\n").encode(),
    "broken.py": CODE.encode() + b"def (:\n",
    "unit.c": b"#define ONE 1\n#ifdef X\nint a(int x)\n{\n    return x;\n}\n#else\nint a(int x)\n{\n    return ONE;\n}\n#endif\n",
    "unit.h": b"static inline int h(int x)\n{\n    return x;\n}\n",
    "unit.js": b"function f(a) {\n  return a;\n}\neval(f(1));\n",
    "unit.S": b".globl k\nk:\n\tret\n",
    "page.php": b"<html>\n<?php\nfunction p($a) {\n  return $a;\n}\necho p(1);\n",
    "extra.module": b"<?php\nfunction m($a) {\n  return $a;\n}\n",
    "tool": b"#!/bin/sh\nrun() {\n  eval \"$1\"\n}\nrun \"$@\"\n",
    ".github/workflows/ci.yml": WORKFLOW,
    "odd name \u00e9.py": CODE.encode(),
}


@pytest.mark.parametrize("name", KINDS)
def test_each_kind_of_listed_file_passes_until_it_is_edited(tmp_path, name):
    from core.audit.context import _read_source
    from core.audit.listed_source import edited_files
    from core.inventory import read_checklist
    target = tmp_path / "target"
    unit = target / name
    unit.parent.mkdir(parents=True)
    unit.write_bytes(KINDS[name])
    build_inventory(str(target), str(tmp_path / "list"))
    checklist = read_checklist(tmp_path / "list")
    gaps = [{"file": name, **item} for row in checklist["files"] if row["path"] == name for item in row["items"]]
    assert gaps and edited_files(checklist, target) == {}

    def request(gap):
        shown = _read_source(target, name, gap.get("line_start") or 0, gap.get("line_end"))
        assert shown.strip()
        require_listed_source(checklist, target, gap, shown)

    for gap in gaps:
        assert listed_source_current(checklist, target, gap)
        request(gap)
    unit.write_bytes(KINDS[name].replace(b"\r", b" ").replace(b"\n", b" # edited \n") + b"\n# edited\n")
    assert set(edited_files(checklist, target)) == {name}
    for gap in gaps:
        with pytest.raises(KnowledgeCallRefused):
            request(gap)


def test_a_link_in_place_of_a_listed_file_is_refused(listed, tmp_path):
    target, unit, checklist, gaps = listed
    other = tmp_path / "other.py"
    unit.rename(other)
    unit.symlink_to(other)
    assert not listed_source_current(checklist, target, gaps["two"])


def test_a_list_for_a_part_of_the_target_is_checked_in_this_part(tmp_path):
    from core.audit.listed_source import edited_files
    from packages.exploitability_validation import build_checklist
    target = tmp_path / "target"
    for part in ("in", "out"):
        (target / part).mkdir(parents=True)
        (target / part / "unit.py").write_text(CODE)
    checklist = build_checklist(str(target), str(tmp_path / "list"), scope=["in/"])
    assert [row["path"] for row in checklist["files"]] == ["in/unit.py"]
    for part in ("out", "in"):
        assert edited_files(checklist, target) == {}
        (target / part / "unit.py").write_text(CODE + "\n")
    assert set(edited_files(checklist, target)) == {"in/unit.py"}


GENERATOR = """#! /usr/bin/env perl
$output = pop;
$flavour = shift;
$0 =~ m/(.*[\\/])[^\\/]+$/; $dir=$1;
$xlate="${dir}arm-xlate.pl";
open OUT,"| \\"$^X\\" $xlate $flavour \\"$output\\"";
*STDOUT=*OUT;
print <<___;
.globl	demo_kernel
demo_kernel:
	add x0, x0, x1
	ret
.size	demo_kernel,.-demo_kernel
.p2align	4
___
close STDOUT or die;
"""
GENERATED = ".perlasm-generated/asm/demo.pl.linux64.S"


def _with_generator(target):
    (target / "asm").mkdir(parents=True)
    (target / "asm" / "demo.pl").write_text(GENERATOR)
    (target / "asm" / "arm-xlate.pl").write_text(
        "my ($f, $o) = @ARGV; open(O, '>', $o) or die; print O while <STDIN>; close O;\n")


@pytest.fixture
def generated(tmp_path, monkeypatch):
    """A target with a script that writes assembly, and its function list."""
    import core.sandbox.context
    monkeypatch.setenv("RAPTOR_PERLASM_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr("core.inventory.perlasm._repo_cache_dir", lambda: tmp_path / "other")

    def run(command, **_options):
        text = (target / "asm" / "demo.pl").read_text()
        with open(command[3], "w") as out:
            out.write(text[text.index(".globl"):text.index("___\nclose")])
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(core.sandbox.context, "run_untrusted", run)
    monkeypatch.setattr("core.inventory.perlasm.shutil.which", lambda name: "/usr/bin/perl")
    target = tmp_path / "target"
    _with_generator(target)

    def make_list():
        checklist = build_inventory(str(target), str(tmp_path / "list"))
        record = next(row for row in checklist["files"] if row["path"] == GENERATED)
        return checklist, {**record["items"][0], "file": GENERATED}

    return target, make_list


@pytest.mark.parametrize("edited", ["demo.pl", "arm-xlate.pl"])
def test_generated_assembly_is_shown_and_follows_its_script(generated, edited):
    from core.audit.context import _read_source
    from core.audit.gaps import read_gap_source
    from core.audit.listed_source import advise_on_refusals, edited_files
    target, make_list = generated
    checklist, gap = make_list()
    shown = _read_source(target, GENERATED, gap["line_start"], gap["line_end"])
    assert "add x0, x0, x1" in shown and "add x0, x0, x1" in read_gap_source(
        {**gap, "line_end": 5}, target)
    require_listed_source(checklist, target, gap, shown)
    assert edited_files(checklist, target) == {}
    script = target / "asm" / edited
    script.write_text(script.read_text().replace("add x0", "sub x0") + "# edited\n")
    with pytest.raises(KnowledgeCallRefused, match=SOURCE_CHANGED):
        require_listed_source(checklist, target, gap, shown + "x")
    assert set(edited_files(checklist, target)) == {GENERATED, f"asm/{edited}"}
    assert "asm/demo.pl ." in advise_on_refusals(checklist, {"failed": [
        {"file": GENERATED, "function": gap["name"], "reason": SOURCE_CHANGED}]})
    checklist, gap = make_list()
    shown = _read_source(target, GENERATED, gap["line_start"], gap["line_end"])
    assert ("sub x0" in shown) == (edited == "demo.pl")
    require_listed_source(checklist, target, gap, shown)


def test_stored_assembly_that_is_lost_or_altered_is_refused(generated, tmp_path):
    from core.audit.listed_source import edited_files
    target, make_list = generated
    checklist, gap = make_list()
    stored, = (tmp_path / "cache").glob("*.S")
    text = stored.read_text()
    for change in (lambda: stored.write_text(text.replace("add", "sub")), stored.unlink):
        change()
        assert not listed_source_current(checklist, target, gap)
        assert set(edited_files(checklist, target)) == {GENERATED}
    checklist, gap = make_list()
    assert listed_source_current(checklist, target, gap) and stored.read_text() == text


def test_a_folder_of_the_target_does_not_escape_the_check(generated):
    """The names that RAPTOR uses itself can also stand in a scanned project."""
    from core.audit.context import _read_source
    target, make_list = generated
    checklist, gap = make_list()
    own = target / GENERATED
    own.parent.mkdir(parents=True)
    own.write_text("planted:\n\tret\n")
    assert "planted" not in _read_source(target, GENERATED, 1, 9)
    assert listed_source_current(checklist, target, gap)
    (target / "asm" / "demo.pl").write_text(GENERATOR + "# edited\n")
    assert "planted" not in _read_source(target, GENERATED, 1, 9)
    assert not listed_source_current(checklist, target, gap)
    for folder in ("binary:", ".perlasm-generated"):
        unit = target / folder / "unit.py"
        unit.parent.mkdir(exist_ok=True)
        unit.write_text(CODE)
        digest = hashlib.sha256(unit.read_bytes()).hexdigest()
        listing = {"files": [{"path": f"{folder}/unit.py", "language": "python", "sha256": digest, "items": []}]}
        function = {"file": f"{folder}/unit.py", "name": "two", "line_start": 5, "line_end": 6}
        assert listed_source_current(listing, target, function)
        unit.write_text("import os\n\n" + CODE)
        assert not listed_source_current(listing, target, function)


def _assembly_shown(text, function):
    """The numbered assembly of *function* in a request, not the script that prints it."""
    return [part for part in text.split("```") if f"  {function}:" in part and "$" not in part]


def test_every_check_of_a_review_uses_the_generated_text(generated, tmp_path):
    from core.audit.record import _compute_hash
    from core.audit.resume import compute_drift
    target, make_list = generated
    _, function = make_list()
    lines = function["line_start"], function["line_end"]
    recorded = _compute_hash(target, GENERATED, *lines)
    assert recorded and recorded == hash_source_spans(target, GENERATED, [lines])[0][0]
    out = tmp_path / "out"
    out.mkdir()
    append_entry(out, ReviewJournalEntry(
        ts="2026-01-01T00:00:00+00:00", run_id="r", file=GENERATED, function="demo_kernel",
        line_start=lines[0], line_end=lines[1], verdict="clean", source_hash=recorded))
    assert compute_drift(out, target) == ([], 1)
    script = target / "asm" / "demo.pl"
    script.write_text(script.read_text().replace("add x0", "sub x0"))
    assert len(compute_drift(out, target)[0]) == 1
    make_list()
    assert len(compute_drift(out, target)[0]) == 1


def test_a_file_beside_the_script_belongs_to_the_generated_text(generated):
    """However the script finds it: the audit notices the edit at once."""
    target, make_list = generated
    helper = target / "asm" / "helper.any"
    helper.write_text("1;\n")
    checklist, function = make_list()
    assert listed_source_current(checklist, target, function)
    helper.write_text("2;\n")
    assert not listed_source_current(checklist, target, function)
    checklist, function = make_list()
    assert listed_source_current(checklist, target, function)


def test_a_verdict_about_generated_assembly_without_a_hash_does_not_count(generated, tmp_path):
    """Older versions asked about such functions without their code."""
    from core.audit.gaps import compute_gaps
    target, make_list = generated
    checklist, function = make_list()
    out = tmp_path / "out"
    out.mkdir()
    save_checklist(out, checklist)
    (target / "unit.py").write_text(CODE)
    for file, name, lines in ((GENERATED, "demo_kernel", (function["line_start"], function["line_end"])),
                              ("unit.py", "one", (1, 2))):
        append_entry(out, ReviewJournalEntry(
            ts="2026-01-01T00:00:00+00:00", run_id="r", file=file, function=name,
            line_start=lines[0], line_end=lines[1], verdict="clean", source_hash=""))
    unit = {"path": "unit.py", "language": "python", "sha256": "0" * 64, "items": [
        {"name": "one", "kind": "function", "line_start": 1, "line_end": 2}]}
    checklist = {**checklist, "files": [*checklist["files"], unit]}
    gaps = compute_gaps(checklist, [], out_dir=out, require_c_foundation=False)
    open_functions = {gap["name"] for gap in gaps}
    assert "demo_kernel" in open_functions and "one" not in open_functions


def test_no_verdict_is_recorded_without_a_hash(tmp_path):
    from core.audit.listed_source import forget_listing, remember_listing, verdict_is_for_listed_source
    unit = tmp_path / "unit.py"
    unit.write_text(CODE)
    row = {"path": "unit.py", "language": "python", "sha256": hashlib.sha256(unit.read_bytes()).hexdigest(),
           "items": [{"name": "two", "line_start": 50, "line_end": 60}]}
    gap = {**row["items"][0], "file": "unit.py"}
    with pytest.raises(KnowledgeCallRefused, match="source_lines_unreadable"):
        require_listed_source({"files": [row]}, tmp_path, gap)
    remember_listing("run", {"files": [row]})
    try:
        assert not verdict_is_for_listed_source("run", tmp_path, gap, "")
    finally:
        forget_listing("run")


@pytest.mark.slow
def test_audits_of_a_project_review_generated_assembly_again_after_an_edit(tmp_path):
    """Short functions share a request. The script and a file that it loads are edited."""
    tmp_path.chmod(0o700)
    target = tmp_path / "target"
    _with_generator(target)
    script, helper = target / "asm" / "demo.pl", target / "asm" / "helper.pl"
    second = GENERATOR[GENERATOR.index(".globl"):GENERATOR.index("___\nclose")].replace("demo_kernel", "demo_other")
    text = GENERATOR.replace("___\nclose", second + "___\nclose").replace(
        "print <<___;", 'require "${dir}helper.pl"; $x = helper();\nprint <<___;').replace(
        "add x0, x0, x1", "add x0, x0, x1$x")
    (target / "unit.py").write_text("def one(value):\n    return value\n")
    names = ("demo_kernel", "demo_other")
    _make_project(tmp_path, target, tmp_path / "project")
    with StandInModel(clean=("", "one", *names)) as model:
        for name, instruction, shift in (
                ("one", "add", 1), ("two", "add", 1), ("three", "sub", 1), ("four", "sub", 7)):
            script.write_text(text.replace("add x0", f"{instruction} x0"))
            helper.write_text(f'sub helper {{ return ", lsl #{shift}"; }} 1;\n')
            model.texts.clear()
            out = tmp_path / "project" / name
            done = audit_command(tmp_path, model, "run", str(target), "--project", "demo", "--out", str(out),
                                 "--model", "gpt-4.1-mini", "--max-cost", "5", "--no-binary-oracle")
            assert done.returncode == 0 and "Terminated: complete" in done.stdout, (done.stderr + done.stdout)[-3000:]
            wanted = f"{instruction} x0, x0, x1, lsl #{shift}"
            for function in names:
                shown = [part for text_ in model.texts for part in _assembly_shown(text_, function)]
                assert bool(shown) == (name != "two") and all(wanted in part for part in shown), (name, function)
            present = {item["name"]: hash_source_spans(
                target, GENERATED, [(item["line_start"], item["line_end"])])[0][0]
                for row in load_json(out / "checklist.json")["files"] if row["path"] == GENERATED
                for item in row["items"]}
            recorded = _listed_and_recorded(out, GENERATED)[1]
            assert all(present[function] and recorded[function] == {present[function]} for function in names)
    assert any(set(names) & set(group) for group in model.groups)


@pytest.mark.slow
def test_a_real_audit_reviews_generated_assembly(tmp_path):
    """The script runs in the sandbox, before and after an edit."""
    target = tmp_path / "target"
    _with_generator(target)
    for name, instruction in (("first", "add x0, x0, x1"), ("second", "sub x0, x0, x1")):
        script = target / "asm" / "demo.pl"
        script.write_text(GENERATOR.replace("add x0, x0, x1", instruction))
        out = tmp_path / name
        with StandInModel(clean=("", "demo_kernel")) as model:
            done = audit_command(tmp_path, model, "run", str(target), "--out", str(out), "--model", "gpt-4.1-mini",
                                 "--max-cost", "5", "--no-supervisor-bound", "--no-binary-oracle")
        assert done.returncode == 0 and "Terminated: complete" in done.stdout, (done.stderr + done.stdout)[-3000:]
        texts = [text for text in model.texts if f"## {GENERATED}:demo_kernel" in text]
        assert texts and all(instruction in text for text in texts)
        assert "demo_kernel" in _listed_and_recorded(out, GENERATED)[1]


def test_a_file_without_source_now_holds_no_review_up(tmp_path):
    target, out = tmp_path / "src", tmp_path / "out"
    for folder in (target / "folder.py", out):
        folder.mkdir(parents=True)
    (target / "empty.py").write_text("")
    (target / "full.py").write_text("def f(): pass\n")
    save_json(out / "checklist.json", {"target_path": str(target), "files": [{"path": "other.py"}]})
    listing = _Listing(out)
    assert [listing.is_gone(name) for name in (
        "folder.py", "empty.py", "deleted.py", "other.py/inside.py", "full.py")] == [True] * 4 + [False]


def test_which_files_are_missing(tmp_path):
    """Programs, rows without a hash and generated assembly do not show that the folder is there."""
    row = {"sha256": "0" * 64}
    checklist = {"files": [{**row, "path": "a.c"}, {**row, "path": "b.c"}, {**row, "path": GENERATED},
                           {"path": "no-hash.c"}, {**row, "path": "binary:/bin/x", "language": "binary"}]}
    assert missing_files(checklist, edited_files(checklist, tmp_path)) == (["a.c", "b.c"], True)
    assert missing_files(checklist, {"a.c": None, "b.c": "1" * 64}) == (["a.c"], False)
    assert missing_files(checklist, {GENERATED: None}) == ([], False)


def test_files_that_left_the_list_are_found_when_they_are_back(tmp_path):
    target, out = tmp_path / "src", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    assert returned_files(out, target) == []
    remember_missing_files(out, ["a.py", "b.py"])
    remember_missing_files(out, ["c.py"])
    assert returned_files(out, target) == []
    (target / "b.py").write_text("def f(): pass\n")
    (target / "c.py").write_text("def f(): pass\n")
    assert returned_files(out, target) == ["b.py", "c.py"]
    assert returned_files(out, target, {"files": [{"path": "b.py"}]}) == ["c.py"]
    (target / "b.py").write_text("")
    assert returned_files(out, target) == ["c.py"]  # The list leaves out empty files.
    save_json(out / "files-missing-from-list.json", ["/etc/passwd", "../src/b.py", 7])
    assert returned_files(out, target) == []
