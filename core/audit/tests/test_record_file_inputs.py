"""`record` accepts its free-text inputs via files.

Review bodies and hypotheses quote target/tool-derived bytes
(attacker-chosen code excerpts, tool output). Passing them as inline
``--body``/``--hypothesis`` values forces the calling agent to place
that text on a shell command line, where the shell expands ``$(...)``
or backticks carried in the quoted bytes. ``--body-file`` ('-' =
stdin, mirroring raptor-annotate) and ``--hypothesis-file`` are the
file-mediated channel; these tests pin that hostile content rides
through them verbatim as data and that misuse refuses loudly.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO_ROOT / "libexec" / "raptor-audit"

_FILE = "src/a.py"
_FUNCTION = "called"


def _load_cli():
    loader = SourceFileLoader("raptor_audit_cli_fileinputs", str(_SCRIPT))
    spec = importlib.util.spec_from_loader(
        "raptor_audit_cli_fileinputs", loader)
    mod = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        loader.exec_module(mod)
    return mod


def _record_args(out_dir: Path, target: Path, **overrides) -> SimpleNamespace:
    base = dict(
        out=str(out_dir),
        target=str(target),
        file=_FILE,
        function=_FUNCTION,
        status="clean",
        body="",
        body_file=None,
        line_start=None,
        line_end=None,
        cwe=None,
        strategies=None,
        evidence_tool=None,
        hypothesis=None,
        hypothesis_file=None,
        vuln_type=None,
        related_to=None,
        reach_via=None,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _seed_run(tmp_path: Path) -> tuple[Path, Path]:
    """Run dir with the G5 context breadcrumb and a confirmed sweep
    receipt for the reviewed function, so only the text-input handling
    is under test."""
    from core.audit.record import append_audit_log

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "a.py").write_text(
        "def called(p):\n"
        "    return p[0]\n"
        "\n"
        "\n"
        "def main(p):\n"
        "    return called(p)\n"
    )
    (out_dir / "checklist.json").write_text(json.dumps({"files": [{
        "path": _FILE, "language": "python",
        "items": [
            {"name": "called", "line_start": 1, "line_end": 2},
            {"name": "main", "line_start": 5, "line_end": 6},
        ],
        "call_graph": {"imports": {}, "calls": [
            {"caller": "main", "chain": ["called"], "line": 6},
        ]},
    }]}))
    key = f"{_FILE}:{_FUNCTION}"
    append_audit_log(out_dir, {
        "action": "context", "key": key,
        "file": _FILE, "function": _FUNCTION,
    })
    append_audit_log(out_dir, {
        "action": "sweep", "key": key,
        "file": _FILE, "function": _FUNCTION,
        "tool": "semgrep", "outcome": "confirmed",
    })
    return out_dir, target


def _journal_entries(out_dir: Path) -> list[dict]:
    journal = out_dir / "review-journal.jsonl"
    assert journal.exists()
    return [json.loads(line)
            for line in journal.read_text().splitlines() if line.strip()]


_HOSTILE_BODY = (
    "Semgrep run clean. Sink excerpt: system(\"$(cat /etc/passwd)\"); "
    "`id`; no taint reaches it."
)


class TestBodyFile:
    def test_hostile_body_rides_verbatim_as_data(self, tmp_path, capsys):
        mod = _load_cli()
        out_dir, target = _seed_run(tmp_path)
        body_path = tmp_path / "body.md"
        body_path.write_text(_HOSTILE_BODY, encoding="utf-8")
        rc = mod.cmd_record(_record_args(
            out_dir, target, body_file=str(body_path)))
        assert rc == 0, capsys.readouterr().err
        entries = _journal_entries(out_dir)
        assert len(entries) == 1
        # The shell metacharacters arrived as literal bytes.
        assert "$(cat /etc/passwd)" in entries[0]["body"]
        assert "`id`" in entries[0]["body"]

    def test_stdin_dash_reads_standard_input(self, tmp_path, monkeypatch,
                                             capsys):
        mod = _load_cli()
        out_dir, target = _seed_run(tmp_path)
        monkeypatch.setattr(sys, "stdin", io.StringIO(_HOSTILE_BODY))
        rc = mod.cmd_record(_record_args(out_dir, target, body_file="-"))
        assert rc == 0, capsys.readouterr().err
        assert "$(cat /etc/passwd)" in _journal_entries(out_dir)[0]["body"]

    def test_inline_and_file_body_mutually_exclusive(self, tmp_path, capsys):
        mod = _load_cli()
        out_dir, target = _seed_run(tmp_path)
        body_path = tmp_path / "body.md"
        body_path.write_text("x", encoding="utf-8")
        rc = mod.cmd_record(_record_args(
            out_dir, target, body="inline", body_file=str(body_path)))
        assert rc == 1
        assert "mutually exclusive" in capsys.readouterr().err
        assert not (out_dir / "review-journal.jsonl").exists()

    def test_missing_body_file_refuses(self, tmp_path, capsys):
        mod = _load_cli()
        out_dir, target = _seed_run(tmp_path)
        rc = mod.cmd_record(_record_args(
            out_dir, target, body_file=str(tmp_path / "missing.md")))
        assert rc == 1
        assert "cannot read" in capsys.readouterr().err
        assert not (out_dir / "review-journal.jsonl").exists()


class TestHypothesisFile:
    def test_hypothesis_file_feeds_suspicious_record(self, tmp_path, capsys):
        mod = _load_cli()
        out_dir, target = _seed_run(tmp_path)
        body_path = tmp_path / "body.md"
        body_path.write_text("Index bound unproven near `p[0]`.",
                             encoding="utf-8")
        hyp_path = tmp_path / "hypothesis.md"
        hyp_path.write_text(
            "if `$(id)`-named input reaches p unchecked, CWE-787\n",
            encoding="utf-8")
        rc = mod.cmd_record(_record_args(
            out_dir, target, status="suspicious",
            body_file=str(body_path), hypothesis_file=str(hyp_path)))
        assert rc == 0, capsys.readouterr().err
        entries = _journal_entries(out_dir)
        assert "$(id)" in entries[0]["hypotheses"][0]["claim"]

    def test_inline_and_file_hypothesis_mutually_exclusive(
            self, tmp_path, capsys):
        mod = _load_cli()
        out_dir, target = _seed_run(tmp_path)
        hyp_path = tmp_path / "hypothesis.md"
        hyp_path.write_text("x", encoding="utf-8")
        rc = mod.cmd_record(_record_args(
            out_dir, target, status="suspicious", body="b",
            hypothesis="inline", hypothesis_file=str(hyp_path)))
        assert rc == 1
        assert "mutually exclusive" in capsys.readouterr().err


class TestLegacyNamespaces:
    def test_namespace_without_file_attrs_still_records(self, tmp_path,
                                                        capsys):
        # Programmatic callers build bare namespaces; the file channel
        # must be strictly additive.
        mod = _load_cli()
        out_dir, target = _seed_run(tmp_path)
        args = _record_args(out_dir, target, body="inline body")
        del args.body_file
        del args.hypothesis_file
        rc = mod.cmd_record(args)
        assert rc == 0, capsys.readouterr().err
        assert _journal_entries(out_dir)[0]["body"] == "inline body"
