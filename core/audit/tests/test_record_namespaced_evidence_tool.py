"""`record` G2 gate accepts namespaced evidence tools.

VALID_EVIDENCE_TOOLS stores namespaced tools (dynamic:crash,
frida:token-at-sink, dark_verify:*) under their full colon-qualified
names.
The G2 validity check must therefore test the full normalized string
as well as the stripped base name — checking only the base rejected
every namespaced choice the argument parser itself offers, so findings
backed by dynamic/frida/dark_verify evidence could never be recorded.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.testing.standalone_cli import run_standalone_cli

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO_ROOT / "libexec" / "raptor-audit"


def _load_cli():
    loader = SourceFileLoader("raptor_audit_cli_g2", str(_SCRIPT))
    spec = importlib.util.spec_from_loader("raptor_audit_cli_g2", loader)
    mod = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        loader.exec_module(mod)
    return mod


def _record_args(out_dir: Path, target: Path, **overrides) -> SimpleNamespace:
    base = dict(
        out=str(out_dir),
        target=str(target),
        file="src/a.c",
        function="foo",
        status="finding",
        body="dynamic crash replay output",
        line_start=None,
        line_end=None,
        cwe=None,
        strategies=None,
        evidence_tool="dynamic:crash",
        hypothesis="if input reaches memcpy without bound check, CWE-787",
        vuln_type="buffer_overflow",
        related_to=None,
        reach_via="exported API",
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _seed_run(
    tmp_path: Path, *,
    sweep_tool: str = "dynamic:crash",
    sweep_rule_id: str | None = None,
):
    """Minimal run dir: context breadcrumb + confirmed sweep receipt."""
    from core.audit.record import append_audit_log

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "a.c").write_text(
        "int foo(char *p) { return p[0]; }\n"
    )
    append_audit_log(out_dir, {
        "action": "context", "key": "src/a.c:foo",
        "file": "src/a.c", "function": "foo",
    })
    sweep_entry = {
        "action": "sweep", "key": "src/a.c:foo",
        "file": "src/a.c", "function": "foo",
        "tool": sweep_tool, "outcome": "confirmed",
    }
    if sweep_rule_id is not None:
        sweep_entry["rule_id"] = sweep_rule_id
    append_audit_log(out_dir, sweep_entry)
    return out_dir, target


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_namespaced_evidence_tool_records_finding(tmp_path, capsys):
    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path)
    rc = mod.cmd_record(_record_args(out_dir, target))
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "not a recognised tool" not in captured.err
    assert "recorded: src/a.c:foo" in captured.out


@pytest.mark.parametrize("stale_launch", [False, True])
def test_namespaced_evidence_tool_accepted_via_cli(tmp_path, monkeypatch, stale_launch):
    """Full argparse surface: choices offer dynamic:crash and the gate
    must not then reject its own choice."""
    out_dir, target = _seed_run(tmp_path)
    if stale_launch:
        monkeypatch.setenv("_RAPTOR_SCRATCH_AUTH", "stale-parent-authorisation")
        monkeypatch.setenv("TMPDIR", str(tmp_path / "missing-scratch"))
    cp = run_standalone_cli(
        [sys.executable, str(_SCRIPT), "record",
         "--out", str(out_dir), "--target", str(target),
         "--file", "src/a.c", "--function", "foo",
         "--status", "finding",
         "--hypothesis", "if input reaches memcpy unchecked, CWE-787",
         "--evidence-tool", "dynamic:crash",
         "--vuln-type", "buffer_overflow",
         "--reach-via", "exported API",
         "--body", "crash replay output"],
        data_home=os.environ["XDG_DATA_HOME"],
        capture_output=True, text=True, check=False, timeout=120,
    )
    assert cp.returncode == 0, cp.stderr
    assert "not a recognised tool" not in cp.stderr

    from core.audit.record import load_verified_audit_log

    recorded = [row for row in load_verified_audit_log(out_dir)
                if row.get("action") == "record"]
    assert len(recorded) == 1
    assert recorded[0]["evidence_tool"] == "dynamic:crash"
    assert recorded[0]["status"] == "finding"


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_unknown_evidence_tool_still_rejected(tmp_path, capsys):
    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path)
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool="wizardry"),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "not a recognised tool" in captured.err


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_unknown_namespaced_tool_still_rejected(tmp_path, capsys):
    """A namespaced string whose base AND full form are both unknown
    must not slip through the full-string acceptance."""
    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path)
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool="wizardry:crash"),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "not a recognised tool" in captured.err


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_detection_grade_frida_receipt_rejected(tmp_path, capsys):
    """Bare frida:runtime is a detection-role observation (presence
    corroboration, not an attributed execution fact) — the G2 gate
    must reject it even with a confirmed sweep receipt present, and
    even though the 'frida' namespace root carries verification
    spellings."""
    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path, sweep_tool="frida:runtime")
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool="frida:runtime"),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "not a recognised tool" in captured.err


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_attributed_frida_receipt_records_finding(tmp_path, capsys):
    """Positive control for the frida rejection above: an attributed
    execution fact (verification role) passes the same gate."""
    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path, sweep_tool="frida:token-at-sink")
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool="frida:token-at-sink",
                     body="ingest token observed in exec argv"),
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "not a recognised tool" not in captured.err
    assert "recorded: src/a.c:foo" in captured.out


@pytest.mark.parametrize("sweep_tool,evidence_tool", [
    # The receipt gate matches sweep entries by BASE tool, so a
    # detection-role receipt from the same namespace used to satisfy
    # the verification spelling named on --evidence-tool: the registry
    # namespaces have no channel classifier module and defaulted to
    # verification-grade in _verification_grade.
    ("frida:runtime", "frida:token-at-sink"),
    ("frida:sink-observed", "frida:token-at-sink"),
    ("dynamic:exception", "dynamic:crash"),
    ("dark_verify:confirmed", "dark_verify:sanitizer-violation"),
])
@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_detection_grade_receipt_cannot_ground_sibling_spelling(
        tmp_path, capsys, sweep_tool, evidence_tool):
    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path, sweep_tool=sweep_tool)
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool=evidence_tool),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "detection-grade" in captured.err


@pytest.mark.parametrize("sweep_tool", ["frida", "dynamic"])
@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_bare_namespace_root_receipt_fails_closed(
        tmp_path, capsys, sweep_tool):
    """A sweep receipt carrying only the namespace root names no
    spelling the registry enumerates — fail closed, like every
    unlisted spelling in a registry-owned namespace."""
    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path, sweep_tool=sweep_tool)
    evidence_tool = (
        "frida:token-at-sink" if sweep_tool == "frida" else "dynamic:crash"
    )
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool=evidence_tool),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "detection-grade" in captured.err


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_rule_id_spelling_outranks_bare_tool_field(tmp_path, capsys):
    """When the sweep entry's rule_id carries the earned spelling, the
    gate grades that spelling (verification role) even though the tool
    field is the bare namespace root."""
    mod = _load_cli()
    out_dir, target = _seed_run(
        tmp_path, sweep_tool="frida",
        sweep_rule_id="frida:token-at-sink",
    )
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool="frida:token-at-sink",
                     body="ingest token observed in exec argv"),
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "recorded: src/a.c:foo" in captured.out


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_mixed_receipts_record_on_the_verification_entry(tmp_path, capsys):
    """A detection-role receipt next to a verification-role one must
    not veto it — any() semantics are part of the gate's contract."""
    from core.audit.record import append_audit_log

    mod = _load_cli()
    out_dir, target = _seed_run(tmp_path, sweep_tool="frida:runtime")
    append_audit_log(out_dir, {
        "action": "sweep", "key": "src/a.c:foo",
        "file": "src/a.c", "function": "foo",
        "tool": "frida:token-at-sink", "outcome": "confirmed",
    })
    rc = mod.cmd_record(
        _record_args(out_dir, target, evidence_tool="frida:token-at-sink",
                     body="ingest token observed in exec argv"),
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "recorded: src/a.c:foo" in captured.out
