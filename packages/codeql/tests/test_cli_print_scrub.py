"""Dev-CLI mains scrub SARIF-derived text before the terminal.

SARIF rule ids and message text quote hostile scanned source verbatim —
a finding carrying an OSC 52 clipboard write or CSI screen rewrite must
reach the operator's terminal escaped, never live.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# OSC 52 clipboard write + CSI clear-screen — the finding's scenario.
_OSC52 = "\x1b]52;c;ZXZpbA==\x07"
_CSI = "\x1b[2J"


@pytest.fixture
def hostile_sarif(tmp_path: Path) -> Path:
    sarif = {
        "version": "2.1.0",
        "runs": [{
            "results": [{
                "ruleId": f"js/evil{_OSC52}",
                "message": {"text": f"tainted {_CSI} flow"},
            }],
        }],
    }
    path = tmp_path / "hostile.sarif"
    path.write_text(json.dumps(sarif), encoding="utf-8")
    return path


def test_dataflow_validator_main_scrubs(
    hostile_sarif: Path, tmp_path: Path, capsys, monkeypatch,
) -> None:
    from packages.codeql import dataflow_validator
    monkeypatch.setattr(sys, "argv", [
        "dataflow_validator",
        "--sarif", str(hostile_sarif),
        "--repo", str(tmp_path),
    ])
    dataflow_validator.main()
    out = capsys.readouterr().out
    assert "Rule:" in out and "Message:" in out
    assert "\x1b" not in out
    assert "\\x1b" in out


def test_autonomous_analyzer_main_scrubs(
    hostile_sarif: Path, tmp_path: Path, capsys, monkeypatch,
) -> None:
    from packages.codeql import autonomous_analyzer
    monkeypatch.setattr(sys, "argv", [
        "autonomous_analyzer",
        "--sarif", str(hostile_sarif),
        "--repo", str(tmp_path),
        "--out", str(tmp_path / "out"),
    ])
    autonomous_analyzer.main()
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\\x1b" in out
