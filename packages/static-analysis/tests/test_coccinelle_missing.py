"""A scan says once that Coccinelle is missing, on screen and in its report."""

import importlib.util
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest

from core.reporting.document import ReportContext
from core.reporting.service import complete_reporting

_PATH = Path(__file__).resolve().parents[1] / "scanner.py"
_spec = importlib.util.spec_from_file_location("static_analysis_scanner_cocci_missing", _PATH)
_scanner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_scanner)

_SAID = "semantic rules did not run"


def _line(project, *, found=False):
    notes = []
    with patch("packages.coccinelle.runner.is_available", return_value=found):
        _scanner._say_when_coccinelle_is_missing(notes, project)
    return "".join(notes)


@pytest.mark.parametrize("name", ["a.c", "deep/er/a.c"])
def test_a_project_with_c_files_gets_the_line(tmp_path, name):
    for number in range(300):
        (tmp_path / f"{number}.py").write_text("")
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("")
    line = _line(tmp_path)
    assert _SAID in line and "coccinelle" in line and "\n" not in line
    assert _line(tmp_path, found=True) == ""


@pytest.mark.parametrize("name", ["a.py", "a.h", "a.cpp", "node_modules/a.c", ".git/a.c"])
def test_a_project_without_c_files_gets_no_line(tmp_path, name):
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text("")
    assert _line(tmp_path) == ""


def _report(folder, *, found):
    folder.mkdir()
    (folder / "a.c").write_text("")
    context = ReportContext("scan", "run", target="project", state="completed",
                            diagnostics=[f"note {number}" for number in range(40)])
    with patch("packages.coccinelle.runner.is_available", return_value=found):
        _scanner._say_when_coccinelle_is_missing(context.diagnostics, folder)
    screen = StringIO()
    complete_reporting(context, folder, stem="scan-report", stream=screen)
    return context, screen.getvalue(), (folder / "scan-report.md").read_text(encoding="utf-8")


def test_the_screen_and_the_report_have_the_line_once(tmp_path):
    context, screen, report = _report(tmp_path / "missing", found=False)
    assert (screen.count(_SAID), report.count(_SAID)) == (1, 1)
    plain, screen, report = _report(tmp_path / "found", found=True)
    assert _SAID not in screen + report
    assert context.state == plain.state == "completed"
