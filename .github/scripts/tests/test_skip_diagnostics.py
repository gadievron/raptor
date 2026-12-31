"""Exercise skip diagnostics through the gate's argument parser."""

from pathlib import Path
import runpy
import xml.etree.ElementTree as ET


def _report(path, reasons):
    suite = ET.Element("testsuite", skipped=str(len(reasons)))
    for i, reason in enumerate(reasons):
        case = ET.SubElement(suite, "testcase", classname="tests.cpu", name=f"test_{i}")
        ET.SubElement(case, "skipped", message=reason)
    ET.ElementTree(suite).write(path)


def _run(monkeypatch, capsys, tmp_path, *reports):
    script = Path(__file__).resolve().parents[1] / "check_skip_budget.py"
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"nightly": {"skips": 90}}', encoding="utf-8")
    args = [str(script), "--full", "--lane", "nightly", "--baseline", str(baseline)]
    for report in reports:
        args.extend(["--junit-xml", str(report)])
    monkeypatch.setattr("sys.argv", args)
    status = runpy.run_path(str(script))["main"]()
    return status, capsys.readouterr()


def test_excess_groups_reasons_across_reports(monkeypatch, capsys, tmp_path):
    a, b, c = (tmp_path / name for name in ("a.xml", "b.xml", "c.xml"))
    _report(a, ["offline"] * 40 + ["no device"] * 10)
    _report(b, ["offline"] * 40)
    status, log = _run(monkeypatch, capsys, tmp_path, a, b)
    assert status == 0
    assert "offline" not in log.out and "a.xml" not in log.out

    _report(c, [""])
    status, log = _run(monkeypatch, capsys, tmp_path, a, b, c)
    assert status == 1
    assert "observed 91 > recorded 90" in log.out
    assert "a.xml: 50 skip(s)" in log.out
    assert "b.xml: 40 skip(s)" in log.out
    assert "c.xml: 1 skip(s)" in log.out
    assert "80 skips: offline (example: tests.cpu::test_0)" in log.out
    assert "10 skips: no device (example: tests.cpu::test_40)" in log.out
    assert "(no reason) (example: tests.cpu::test_0)" in log.out


def test_a_report_in_a_deep_folder_is_named(monkeypatch, capsys, tmp_path):
    folder = tmp_path / ("a" * 90) / ("b" * 90)
    folder.mkdir(parents=True)
    _report(folder / "deep.xml", ["offline"] * 91)
    status, log = _run(monkeypatch, capsys, tmp_path, folder / "deep.xml")
    assert status == 1
    assert "deep.xml: 91 skip(s)" in log.out


def test_missing_report_takes_priority_over_excess(monkeypatch, capsys, tmp_path):
    path = tmp_path / "report.xml"
    _report(path, [""] * 91)
    status, log = _run(monkeypatch, capsys, tmp_path, path, tmp_path / "missing.xml")
    assert status == 2
    assert "missing.xml" in log.err
    assert not log.out


def test_diagnostics_limit_untrusted_output(monkeypatch, capsys, tmp_path):
    path = tmp_path / "report.xml"
    unsafe = "line\r\n::error::oops##[warning]" + "x" * 500
    _report(path, [str(i) for i in range(10)] + [unsafe] * 2)
    status, log = _run(monkeypatch, capsys, tmp_path, *([path] * 11))
    assert status == 1
    assert "observed 132" in log.out
    assert "1 further reports included" in log.out
    assert log.out.count("(example:") == 5
    assert "22 skips: line" in log.out
    assert "##[" not in log.out and "x" * 161 not in log.out
    assert all(line.startswith("[skip-budget]") for line in log.out.splitlines())
