"""A patch check with a file that Semgrep can read only in part."""
import json

import pytest

from packages.llm_analysis import patch_gate
from packages.semgrep import runner
from packages.semgrep.models import SemgrepFinding, SemgrepResult, parse_json_output

_PATCH = "```diff\n--- a/vuln.py\n+++ b/vuln.py\n@@ -1,3 +1,3 @@\n a = 1\n b = 2\n-c = 3\n+c = 4\n```\n"
_JUDGED, _BROKEN, _UNKNOWN = "silenced", "patched file not fully readable", "cannot be judged by Semgrep"


def _entries(path, state):
    """Semgrep's entries about *path*; the first is one of Semgrep 1.177.0 for a broken file."""
    return {
        False: [{"code": 3, "level": "warn", "path": path,
                 "type": ["PartialParsing", [{"path": path, "start": {"line": 1, "col": 1, "offset": 0},
                                              "end": {"line": 3, "col": 6, "offset": 16}}]],
                 "message": f"Syntax error at line {path}:1:\n `a = 1\nb = (2\nc = 4` was unexpected"}],
        "late": [{"code": 2, "level": "warn", "type": "Timeout", "rule_id": "own", "path": path,
                  "message": f"Timeout when running own on {path}:\n "}],
        "memory": [{"code": 2, "level": "warn", "type": "Out of memory", "path": path, "message": "Out of memory"}],
    }.get(state, [])


def _scan(file, state, lines):
    """The result for *file*: read fully (True), in part (False), or not checked for another reason."""
    path = str(file)
    if state == "crash":
        return SemgrepResult(returncode=2, errors=["semgrep exited with code 2"])
    parsed = parse_json_output(json.dumps(
        {"version": "1.177.0", "paths": {"scanned": [path]}, "errors": _entries(path, state)}))
    return SemgrepResult(
        findings=[SemgrepFinding(file=path, line=line, rule_id="own", message="m") for line in lines],
        files_examined=parsed["files_examined"], files_failed=parsed["files_failed"], errors=parsed["errors"],
        cut_short=parsed["cut_short"])


@pytest.mark.parametrize(("before", "after", "detector", "control"), [
    ((True, (3,)), (True, ()), _JUDGED, "ok"),
    ((True, (3,)), (False, ()), _BROKEN, "ok"),
    ((True, ()), (False, ()), _BROKEN, "FAILED"),
    ((True, (3,)), (False, (3,)), "still-firing", "ok"),
    ((False, (3,)), (False, ()), _UNKNOWN, "skipped"),
    ((False, ()), (True, ()), _UNKNOWN, "skipped"),
    ((False, (3,)), (True, ()), _JUDGED, "ok"),
    ((False, (3,)), (False, (3,)), "still-firing", "ok"),
    ((False, ()), (True, (3,)), "still-firing", "FAILED"),
    ((False, ()), (False, (3,)), "still-firing", "FAILED"),
    (("crash", ()), (False, ()), "error", "skipped"),
    (("late", ()), (False, ()), "error", "skipped"),
    ((True, (3,)), ("memory", ()), _BROKEN, "ok"),
])
def test_the_check_says_what_semgrep_could_read(tmp_path, monkeypatch, before, after, detector, control):
    (tmp_path / "vuln.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
    checkers = tmp_path / "checkers"
    checkers.mkdir()
    (checkers / "own.yml").write_text("rules: []\n", encoding="utf-8")
    scanned = []

    def run_rule(target, **_kwargs):
        scanned.append(target.parent.name)
        return _scan(target, *(before if target.parent.name == "baseline" else after))

    monkeypatch.setattr(runner, "run_rule", run_rule)
    monkeypatch.setattr(patch_gate, "_make_runner", lambda *args: None)
    monkeypatch.setattr(patch_gate, "_compile_annotation", lambda *args: "skipped")
    monkeypatch.setattr(patch_gate, "_import_sandbox_run", lambda: lambda *args: None)
    monkeypatch.setattr(patch_gate, "_git_apply", lambda *args: (True, ""))
    result = patch_gate.run_patch_gate(
        _PATCH, repo_path=tmp_path, file_path="vuln.py", start_line=1, end_line=3, rule_id="own", tool="semgrep",
        checkers_dir=checkers)
    # Both copies are read anew in each check.
    assert scanned == ["baseline", "patched"]
    assert (result.detector, result.control) == (detector, control), result.notes
    told = [note for note in result.notes if "could not read the whole" in note]
    assert len(told) == (detector in (_BROKEN, _UNKNOWN))
    if told:
        assert ("vuln.py (Out of memory)" if after[0] == "memory" else "vuln.py, line 1") in told[0]
        assert "b = (2" not in told[0] and str(tmp_path) not in told[0] and "raptor_pg_" not in told[0]
        assert ("may break the syntax" in told[0]) is (before == (True, (3,)) and after[0] is False)
    assert result.reliable is (detector in (_JUDGED, "still-firing") and control == "ok"), result.notes
