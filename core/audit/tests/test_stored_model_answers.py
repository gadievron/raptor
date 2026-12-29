"""Stored model answers in real audits of one project."""
from __future__ import annotations

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from core.audit.review_failures import (
    blocked_by_stored_answers, conclude_reviews, load_review_failures, name_failures, slow_answer_advice)
from core.audit.tests.test_listed_source import _make_project
from core.audit.tests.test_no_review_succeeded import _result
from core.json import load_json
from core.testing.stand_in_model import REPO, StandInModel, audit_command

#: Its question holds no random marker, so each audit asks it word for word again.
TOOL = "sub lookup { my $n = shift; return `cat /srv/$n`; }\n1;\n"


@pytest.fixture
def project(tmp_path):
    tmp_path.chmod(0o700)
    target = tmp_path / "target"
    target.mkdir()
    (target / "tool.pl").write_text(TOOL)
    (target / "unit.py").write_text("def one(value):\n    return value\n")
    _make_project(tmp_path, target, tmp_path / "project")

    def audit(model, name, *options):
        model.reviews.clear()
        model.texts.clear()
        return audit_command(
            tmp_path, model, "run", str(target), "--project", "demo", "--out", str(tmp_path / "project" / name),
            "--model", "gpt-4.1-mini", "--max-cost", "5", "--no-binary-oracle", *options)
    return target, audit


def _first_questions(model) -> int:
    """How often the first review of ``lookup`` was paid for.

    The function stays suspicious, so each audit also asks a second question
    that builds on the answer to the first. That one is always different.
    """
    return sum("## tool.pl:lookup\n" in text and "### Prior review verdict" not in text for text in model.texts)


def _links(tmp_path) -> list[Path]:
    """The links to the finished reviews of ``lookup`` in this test's own audits."""
    found = []
    for path in (REPO / "out" / "llm_cache" / "ordinary-g-links").glob("*.json"):
        link = load_json(path) or {}
        if link.get("origin_run", "").startswith(str(tmp_path)) and link["origin_row"]["function"] == "lookup":
            found.append(path)
    assert found
    return found


@pytest.mark.slow
def test_model_is_asked_once_after_a_change_and_not_again(tmp_path, project):
    target, audit = project
    with StandInModel(clean=("", "one")) as model:
        done = audit(model, "one")
        assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
        assert _first_questions(model) == 1

        other = ("--study-job-call-limit", "3")
        done = audit(model, "two", *other)
        assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
        assert _first_questions(model) == 1

        (target / "tool.pl").write_text(TOOL + "# A line below the function.\n")
        done = audit(model, "three", *other)
        assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
        assert _first_questions(model) == 1

        done = audit(model, "four", *other)
        assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
        assert "1 local cache hits" in done.stderr
        assert _first_questions(model) == 0


@pytest.mark.slow
def test_model_is_asked_once_after_the_earlier_audit_was_cleaned_up(tmp_path, project):
    _target, audit = project
    with StandInModel(clean=("", "one")) as model:
        for name, calls in (("one", 1), ("two", 0)):
            done = audit(model, name)
            assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
            assert _first_questions(model) == calls
        cleaned = subprocess.run(
            [sys.executable, str(REPO / "libexec/raptor-project-manager"), "clean", "demo", "--keep", "1", "--yes"],
            cwd=REPO, capture_output=True, text=True, timeout=300,
            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"), "LANG": "C.UTF-8",
                 "XDG_DATA_HOME": str(tmp_path / "data"), "_RAPTOR_TRUSTED": "1"})
        assert cleaned.returncode == 0, cleaned.stdout + cleaned.stderr
        # The answer came from the first audit; the second one only used it.
        assert [(tmp_path / "project" / name).exists() for name in ("one", "two")] == [False, True]
        for name, calls in (("three", 1), ("four", 0)):
            done = audit(model, name)
            assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
            assert _first_questions(model) == calls
            # The user is told why a question costs again.
            told = done.stderr.count("asks the model again for at least one review")
            assert told == calls and ("review was deleted" in done.stderr) == bool(calls), done.stderr


@pytest.mark.slow
def test_altered_answer_is_named_and_the_advised_resume_finishes_the_audit(tmp_path, project):
    _target, audit = project
    with StandInModel(clean=("", "one")) as model:
        done = audit(model, "one")
        assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
        for link in _links(tmp_path):
            link.write_bytes(link.read_bytes().replace(b'"tool.pl"', b'"unit.py"'))

        out = tmp_path / "project" / "two"
        done = audit(model, "two")
        assert "lookup" not in model.reviews
        assert ("Missing: model review of tool.pl:lookup "
                "(the stored model answer to it was altered or damaged)") in done.stdout, done.stdout + done.stderr
        assert f"Resume with: RAPTOR_LLM_CACHE=off libexec/raptor-audit resume {out}" in done.stdout + done.stderr
        assert "RAPTOR_LLM_CACHE=off" in (out / "audit-report.md").read_text()

        model.reviews.clear()
        model.texts.clear()
        limit = load_json(out / "audit-run-config.json")["max_cost_usd"]
        done = audit_command(tmp_path, model, "resume", str(out), settings={"RAPTOR_LLM_CACHE": "off"})
        assert "Terminated: complete" in done.stdout, done.stdout + done.stderr
        assert set(model.reviews) == {"lookup"} and _first_questions(model) == 1
        assert load_json(out / "audit-run-config.json")["max_cost_usd"] == limit == 5


@pytest.mark.slow
def test_two_copies_audited_at_the_same_time_each_keep_their_answer(tmp_path):
    tmp_path.chmod(0o700)
    copies = [tmp_path / "copy1", tmp_path / "copy2"]
    for copy in copies:
        copy.mkdir()
        (copy / "tool.pl").write_text(TOOL)
    with StandInModel() as model, ThreadPoolExecutor(2) as pool:
        # The first command makes the folders and the settings that both share.
        audit_command(tmp_path, model, "--help")

        def audit(name, targets=copies):
            model.reviews.clear()
            model.texts.clear()
            done = list(pool.map(lambda row: audit_command(
                tmp_path, model, "run", str(row[1]), "--out", str(tmp_path / f"{name}-{row[0]}"),
                "--model", "gpt-4.1-mini", "--max-cost", "5", "--no-binary-oracle"), enumerate(targets)))
            for one in done:
                assert "Terminated: complete" in one.stdout, one.stdout + one.stderr
            return _first_questions(model)

        assert audit("first") == 2
        assert audit("second") == 0

        # Two audits of one folder: whichever ends last, its answer or that of
        # the other one stays usable.
        (copies[0] / "tool.pl").write_text(TOOL + "# A line below the function.\n")
        assert audit("together", [copies[0], copies[0]]) in (1, 2)
        assert audit("after", [copies[0]]) == 0


@pytest.mark.parametrize("reason,blocked", [
    ("stored_answer_altered", True),
    ("stored_answer_unfinished", False), ("stored_answer_not_compared", False), ("api_error", False)])
def test_only_a_refused_answer_needs_a_resume_without_stored_answers(tmp_path, reason, blocked):
    result = _result()
    result.failed_reviews[("tool.pl", "lookup", 1)] = reason
    conclude_reviews(tmp_path, result, resumed=False)
    failures = load_review_failures(tmp_path)
    assert blocked_by_stored_answers(failures) is blocked
    assert ("RAPTOR_LLM_CACHE=off" in slow_answer_advice(failures)) is (reason == "stored_answer_not_compared")
    assert ("stored model answer" in name_failures(failures)[0]) is reason.startswith("stored_answer")
