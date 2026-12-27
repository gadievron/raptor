"""End-to-end test for /audit pipeline.

Exercises: checklist build → gaps → context → sweep → record → report
on a synthetic target. No LLM calls. Verifies findings.json emission,
gate enforcement, and report accuracy.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from core.audit.tests.checklist_corpus import ChecklistBuildCache
from core.testing.record_account import run_registered_cli
from core.testing.standalone_cli import run_standalone_cli

_RAPTOR_DIR = Path(__file__).resolve().parents[3]
_AUDIT_CLI = str(_RAPTOR_DIR / "libexec" / "raptor-audit")
_CHECKLIST_CLI = str(_RAPTOR_DIR / "libexec" / "raptor-build-checklist")

# G2's receipt gate demands an EXECUTED confirmed sweep — a missing
# semgrep binary turns every sweep into outcome=error, so the record/
# report/feedback chains below cannot be exercised at all. semgrep is
# deliberately not a Python requirement (same treatment as the other
# optional tools); skip-with-reason instead of failing red on hosts
# without it. The nightly workflow installs semgrep so these run in CI.
needs_semgrep = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed",
)


def _run(args, **kwargs):
    env = dict(os.environ, CLAUDECODE="1", _RAPTOR_TRUSTED="1",
               PYTHONPATH=str(_RAPTOR_DIR))
    if args[:2] == [_AUDIT_CLI, "record"]:
        # Only record needs the account's journal registration.
        return run_registered_cli(
            [sys.executable] + args,
            env=env, data_home=env["XDG_DATA_HOME"], capture_output=True, text=True, check=False, **kwargs,
        )
    return run_standalone_cli(
        [sys.executable] + args,
        env=env, data_home=env["XDG_DATA_HOME"], capture_output=True, text=True, check=False, **kwargs,
    )


def _confirmed_sweep(args):
    result = _run(args)
    assert result.returncode == 0, result.stderr
    assert "→ confirmed" in result.stdout, result.stdout + "\n" + result.stderr
    return result


_VULN_C = """\
#include <stdio.h>
#include <string.h>

void safe_fn(const char *msg) {
    printf("%.100s\\n", msg);
}

void vuln_fn(char *user_input) {
    char buf[64];
    sprintf(buf, user_input);
}

int main(int argc, char **argv) {
    safe_fn(argv[1]);
    vuln_fn(argv[1]);
    return 0;
}
"""


def _write_target(tmp_path):
    """Create a small C target with a known bug and a clean function."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "vuln.c").write_text(_VULN_C)
    return target


def _write_semgrep_rule(out_dir):
    rules_dir = out_dir / "sweep-rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_path = rules_dir / "sprintf-format-string.yaml"
    rule_path.write_text("""\
rules:
  - id: sprintf-format-string
    pattern: sprintf($BUF, $FMT)
    message: "sprintf with format string from variable"
    languages: [c]
    severity: ERROR
""")
    return str(rule_path)


@pytest.mark.slow
class TestAuditE2E:

    @pytest.fixture()
    def setup(self, tmp_path):
        target = _write_target(tmp_path)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        return target, out_dir

    @pytest.fixture()
    def built(
        self, checklist_builds: ChecklistBuildCache, tmp_path: Path,
    ) -> tuple[Path, Path]:
        """Shared prebuilt checklist over the standard corpus (one CLI
        build per process): private writable run dir + shared
        read-only target. Tests that exercise the build itself, the
        gaps auto-build, or mutate the target keep ``setup`` and
        build their own."""
        build = checklist_builds.build({"vuln.c": _VULN_C})
        out_dir = build.make_run_dir(tmp_path / "out")
        return build.target, out_dir

    def test_checklist_build(self, setup):
        target, out_dir = setup
        r = _run([_CHECKLIST_CLI, str(target), str(out_dir)])
        assert r.returncode == 0, r.stderr
        cl = json.loads((out_dir / "checklist.json").read_text())
        assert cl["total_files"] >= 1
        names = {
            item["name"]
            for f in cl["files"]
            for item in f.get("items", [])
        }
        assert "vuln_fn" in names
        assert "safe_fn" in names

    def test_gaps_auto_builds_checklist(self, setup):
        target, out_dir = setup
        r = _run([_AUDIT_CLI, "gaps", "--out", str(out_dir),
                  "--target", str(target)])
        assert r.returncode == 0, r.stderr
        assert (out_dir / "checklist.json").exists()
        assert (out_dir / "gaps.json").exists()
        gaps = json.loads((out_dir / "gaps.json").read_text())
        assert gaps["count"] >= 2

    def test_gaps_warns_no_context_map(self, setup):
        target, out_dir = setup
        r = _run([_AUDIT_CLI, "gaps", "--out", str(out_dir),
                  "--target", str(target)])
        assert "no context-map.json" in r.stderr

    def test_context_assembly(self, built):
        target, out_dir = built
        r = _run([_AUDIT_CLI, "context", "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--line", "8", "--out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        assert "sprintf" in r.stdout

    @needs_semgrep
    def test_record_finding_emits_findings_json(self, built):
        target, out_dir = built
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])

        rule_path = _write_semgrep_rule(out_dir)
        _confirmed_sweep([_AUDIT_CLI, "sweep",
              "--rule-file", rule_path,
              "--tool", "semgrep",
              "--file", "vuln.c", "--function", "vuln_fn",
              "--out", str(out_dir), "--target", str(target)])

        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--status", "finding",
                  "--hypothesis", "user_input flows to sprintf format arg",
                  "--evidence-tool", "semgrep",
                  "--vuln-type", "CWE-134",
                  "--body", "Semgrep confirmed sprintf(buf, user_input)",
                  "--line-start", "8",
                  "--reach-via", "called from main"])
        assert r.returncode == 0, r.stderr
        assert "Finding" in r.stdout

        findings_path = out_dir / "findings.json"
        assert findings_path.exists(), "findings.json not created"
        findings = json.loads(findings_path.read_text())
        assert len(findings) == 1
        assert findings[0]["file"] == "vuln.c"
        assert findings[0]["function"] == "vuln_fn"
        assert findings[0]["cwe"] == "CWE-134"

    def test_record_clean_no_findings_json(self, built):
        target, out_dir = built
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "safe_fn",
              "--line", "4", "--out", str(out_dir)])

        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "safe_fn",
                  "--status", "clean",
                  "--body", "printf with %.100s truncation, safe"])
        assert r.returncode == 0, r.stderr
        findings_path = out_dir / "findings.json"
        if findings_path.exists():
            findings = json.loads(findings_path.read_text())
            assert not any(f["function"] == "safe_fn" for f in findings)

    def test_g5_blocks_without_context(self, built):
        target, out_dir = built
        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--status", "clean", "--body", "test"])
        assert r.returncode != 0
        assert "G5 READ-FIRST" in r.stderr

    @needs_semgrep
    def test_g7_blocks_finding_no_reach_via(self, setup):
        target, out_dir = setup
        # orphan_fn has no caller anywhere in the target, so the
        # checklist's own call graph (the callers inventory the G7
        # gate consumes) reports zero callers for it.
        (target / "orphan.c").write_text("""\
#include <stdio.h>

void orphan_fn(char *user_input) {
    char buf[64];
    sprintf(buf, user_input);
}
""")
        _run([_CHECKLIST_CLI, str(target), str(out_dir)])

        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "orphan.c", "--function", "orphan_fn",
              "--line", "3", "--out", str(out_dir)])

        rule_path = _write_semgrep_rule(out_dir)
        _confirmed_sweep([_AUDIT_CLI, "sweep",
              "--rule-file", rule_path,
              "--tool", "semgrep",
              "--file", "orphan.c", "--function", "orphan_fn",
              "--out", str(out_dir), "--target", str(target)])

        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "orphan.c", "--function", "orphan_fn",
                  "--status", "finding",
                  "--hypothesis", "format string",
                  "--evidence-tool", "semgrep",
                  "--vuln-type", "CWE-134",
                  "--body", "confirmed"])
        assert r.returncode != 0
        assert "G7 REACHABILITY" in r.stderr

        # Same record WITH --reach-via passes the gate.
        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "orphan.c", "--function", "orphan_fn",
                  "--status", "finding",
                  "--hypothesis", "format string",
                  "--evidence-tool", "semgrep",
                  "--vuln-type", "CWE-134",
                  "--reach-via", "exported API",
                  "--body", "confirmed"])
        assert r.returncode == 0, r.stderr

    @needs_semgrep
    def test_g7_passes_finding_with_callers(self, built):
        # vuln_fn IS called (from main) — the checklist call graph
        # must satisfy G7 with no --reach-via.
        target, out_dir = built
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])

        rule_path = _write_semgrep_rule(out_dir)
        _confirmed_sweep([_AUDIT_CLI, "sweep",
              "--rule-file", rule_path,
              "--tool", "semgrep",
              "--file", "vuln.c", "--function", "vuln_fn",
              "--out", str(out_dir), "--target", str(target)])

        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--status", "finding",
                  "--hypothesis", "format string",
                  "--evidence-tool", "semgrep",
                  "--vuln-type", "CWE-134",
                  "--body", "confirmed"])
        assert r.returncode == 0, r.stderr

    @needs_semgrep
    def test_report_counts_match(self, built):
        target, out_dir = built
        for fn, line, status in [("safe_fn", "4", "clean"),
                                 ("main", "13", "clean")]:
            _run([_AUDIT_CLI, "context", "--target", str(target),
                  "--file", "vuln.c", "--function", fn,
                  "--line", line, "--out", str(out_dir)])
            _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", fn,
                  "--status", status, "--body", "reviewed"])

        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])
        rule_path = _write_semgrep_rule(out_dir)
        _confirmed_sweep([_AUDIT_CLI, "sweep",
              "--rule-file", rule_path,
              "--tool", "semgrep",
              "--file", "vuln.c", "--function", "vuln_fn",
              "--out", str(out_dir), "--target", str(target)])
        _run([_AUDIT_CLI, "record",
              "--out", str(out_dir), "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--status", "finding",
              "--hypothesis", "format string",
              "--evidence-tool", "semgrep",
              "--vuln-type", "CWE-134",
              "--body", "confirmed",
              "--line-start", "8",
              "--reach-via", "called from main"])

        r = _run([_AUDIT_CLI, "report",
                  "--out", str(out_dir), "--target", str(target)])
        assert r.returncode == 0, r.stderr
        assert "Functions LLM-reviewed: 3" in r.stdout
        assert "Clean: 2" in r.stdout
        assert "Finding: 1" in r.stdout
        assert "Tool-confirmed findings: 1" in r.stdout

    @needs_semgrep
    def test_critique_identifies_mode2_gap(self, built):
        """Critique identifies confirmed findings without codebase-wide rules."""
        target, out_dir = built
        # Review vuln_fn: context → sweep → finding
        r = _run([_AUDIT_CLI, "context", "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--line", "8", "--out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        rule_path = _write_semgrep_rule(out_dir)
        r = _confirmed_sweep([_AUDIT_CLI, "sweep",
                  "--rule-file", rule_path,
                  "--tool", "semgrep",
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--out", str(out_dir), "--target", str(target)])
        assert r.returncode == 0, r.stderr
        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--status", "finding",
                  "--hypothesis", "format string",
                  "--evidence-tool", "semgrep",
                  "--vuln-type", "CWE-134",
                  "--body", "confirmed",
                  "--line-start", "8",
                  "--reach-via", "called from main"])
        assert r.returncode == 0, r.stderr

        # Review safe_fn: context → clean (only 0 sweeps)
        r = _run([_AUDIT_CLI, "context", "--target", str(target),
                  "--file", "vuln.c", "--function", "safe_fn",
                  "--line", "4", "--out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "safe_fn",
                  "--status", "clean", "--body", "reviewed"])
        assert r.returncode == 0, r.stderr

        r = _run([_AUDIT_CLI, "critique", "--out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        # Should flag vuln_fn as Mode 2 gap (finding without rule)
        assert "Mode 2 gap" in r.stdout
        assert "vuln_fn" in r.stdout
        # Should flag safe_fn as low sweep coverage
        assert "Low tool coverage" in r.stdout

    def test_smt_sweep_manual(self, built):
        """SMT sweep logs a manual entry when no auto-run is possible."""
        target, out_dir = built
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])

        r = _run([_AUDIT_CLI, "sweep",
                  "--tool", "smt",
                  "--smt-verb", "check-overflow",
                  "--smt-args",
                  '{"var":"len","type":"int32","op":"len*4"}',
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--out", str(out_dir), "--target", str(target)])
        assert r.returncode == 0, r.stderr
        assert "smt:check-overflow" in r.stdout

    def test_context_includes_strategy_exemplars(self, built):
        """Context assembly includes per-strategy CVE exemplars."""
        target, out_dir = built
        r = _run([_AUDIT_CLI, "context", "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--line", "8", "--out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        # General strategy exemplars should always appear
        assert "CVE-2022-0995" in r.stdout or "Strategy exemplars" in r.stdout

    @needs_semgrep
    def test_feedback_downgrades_disproven_finding(self, built):
        """Feedback loop: /validate disproved → annotation downgraded."""
        target, out_dir = built
        # Review vuln_fn as finding
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])
        rule_path = _write_semgrep_rule(out_dir)
        _confirmed_sweep([_AUDIT_CLI, "sweep",
              "--rule-file", rule_path,
              "--tool", "semgrep",
              "--file", "vuln.c", "--function", "vuln_fn",
              "--out", str(out_dir), "--target", str(target)])
        _run([_AUDIT_CLI, "record",
              "--out", str(out_dir), "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--status", "finding",
              "--hypothesis", "format string",
              "--evidence-tool", "semgrep",
              "--vuln-type", "CWE-134",
              "--body", "confirmed format string",
              "--line-start", "8",
              "--reach-via", "called from main"])

        # Write a fake /validate report that disproves it. The finding
        # carries a semgrep receipt, so the downgrade referee only
        # allows a clean downgrade when the ruling rests on a
        # MECHANICAL disqualifier — an LLM-stage ruling (D-*) caps at
        # suspicious (covered in test_feedback.py). Record the disproof
        # the way /validate does when the dark-verify witness executed
        # and refuted the prediction: the mechanical stage stamps the
        # witness_execution record with the provenance key, and the
        # feedback referee verifies the stamp before granting the
        # disqualifier mechanical authority (an unstamped record is
        # indistinguishable from a forgery and demotes).
        from core.witness.provenance import stamp_witness_execution
        validate_report = out_dir / "validate-findings.json"
        import json as _json
        finding = {
            "file": "vuln.c",
            "function": "vuln_fn",
            "ruling": {
                "status": "ruled_out",
                "disqualifier": "witness_refuted",
                "reason": "witness executed; prediction refuted",
            },
            "witness_execution": {"verdict": "refuted"},
            "is_true_positive": False,
        }
        stamp_witness_execution(
            finding, finding["witness_execution"], out_dir)
        validate_report.write_text(_json.dumps([finding]))

        ann_dir = out_dir / "annotations"
        r = _run([_AUDIT_CLI, "feedback",
                  "--validation-report", str(validate_report),
                  "--annotations-dir", str(ann_dir),
                  "--audit-out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        assert "Downgraded to clean: 1" in r.stdout

        # Verify journal carries the corrected verdict
        journal_path = out_dir / "review-journal.jsonl"
        assert journal_path.exists(), "review-journal.jsonl not created"
        entries = json.loads("[" + ",".join(
            journal_path.read_text().strip().splitlines()
        ) + "]")
        correction = [
            e for e in entries
            if e.get("function") == "vuln_fn"
            and e.get("prior_review")
        ]
        assert correction, "no correction entry in journal"
        assert correction[-1]["verdict"] == "clean"
        assert correction[-1]["prior_review"] == "finding"

    def test_feedback_upgrades_missed_clean(self, built):
        """Feedback loop: /validate confirms → clean upgraded to finding."""
        target, out_dir = built
        # Review safe_fn as clean
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "safe_fn",
              "--line", "4", "--out", str(out_dir)])
        _run([_AUDIT_CLI, "record",
              "--out", str(out_dir), "--target", str(target),
              "--file", "vuln.c", "--function", "safe_fn",
              "--status", "clean", "--body", "looks safe"])

        # Model a trusted /validate confirmation. A bare ruling or boolean
        # has no mechanical authority and must not upgrade a clean review.
        from core.witness.provenance import (
            stamp_ruling_confirmation,
            verify_ruling_confirmation,
        )

        validate_report = out_dir / "validate-findings.json"
        finding = {
            "file": "vuln.c",
            "function": "safe_fn",
            "ruling": {"status": "exploitable"},
            "is_true_positive": True,
        }
        stamp_ruling_confirmation(finding, finding["ruling"], out_dir)
        assert verify_ruling_confirmation(finding, out_dir)
        validate_report.write_text(json.dumps([finding]))

        ann_dir = out_dir / "annotations"
        r = _run([_AUDIT_CLI, "feedback",
                  "--validation-report", str(validate_report),
                  "--annotations-dir", str(ann_dir),
                  "--audit-out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        assert "Upgraded: 1" in r.stdout

        # Verify journal carries the upgraded verdict
        journal_path = out_dir / "review-journal.jsonl"
        assert journal_path.exists(), "review-journal.jsonl not created"
        entries = json.loads("[" + ",".join(
            journal_path.read_text().strip().splitlines()
        ) + "]")
        correction = [
            e for e in entries
            if e.get("function") == "safe_fn"
            and e.get("prior_review")
        ]
        assert correction, "no correction entry in journal"
        assert correction[-1]["verdict"] == "finding"
        assert correction[-1]["prior_review"] == "clean"

    def test_g1_blocks_finding_without_hypothesis(self, built):
        """G1: finding without --hypothesis is rejected."""
        target, out_dir = built
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])

        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--status", "finding",
                  "--evidence-tool", "semgrep",
                  "--vuln-type", "CWE-134",
                  "--body", "format string",
                  "--line-start", "8",
                  "--reach-via", "called from main"])
        assert r.returncode != 0
        assert "G1" in r.stderr

    def test_g2_blocks_finding_without_evidence_tool(self, built):
        """G2: finding without --evidence-tool is rejected."""
        target, out_dir = built
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])

        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "vuln_fn",
                  "--status", "finding",
                  "--hypothesis", "format string",
                  "--vuln-type", "CWE-134",
                  "--body", "format string",
                  "--line-start", "8",
                  "--reach-via", "called from main"])
        assert r.returncode != 0
        assert "G2" in r.stderr

    def test_related_to_same_file(self, built):
        """--related-to allows recording sibling functions."""
        target, out_dir = built
        # Read context for vuln_fn
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])

        # Record safe_fn with --related-to vuln_fn (same file)
        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "vuln.c", "--function", "safe_fn",
                  "--status", "clean", "--body", "reviewed as sibling",
                  "--related-to", "vuln.c:vuln_fn"])
        assert r.returncode == 0, r.stderr

    def test_related_to_different_file_blocked(self, built):
        """--related-to rejects cross-file references."""
        target, out_dir = built
        _run([_AUDIT_CLI, "context", "--target", str(target),
              "--file", "vuln.c", "--function", "vuln_fn",
              "--line", "8", "--out", str(out_dir)])

        r = _run([_AUDIT_CLI, "record",
                  "--out", str(out_dir), "--target", str(target),
                  "--file", "other.c", "--function", "other_fn",
                  "--status", "clean", "--body", "cross-file",
                  "--related-to", "vuln.c:vuln_fn"])
        assert r.returncode != 0
        assert "different file" in r.stderr

    def test_rules_save_and_list(self, setup):
        """Rules subcommand: save and list."""
        _target, out_dir = setup

        rule_content = (
            "rules:\n"
            "  - id: test-rule\n"
            "    pattern: printf($FMT)\n"
            "    message: potential format string\n"
            "    severity: WARNING\n"
            "    languages: [c]\n"
        )
        rule_file = out_dir / "test-rule.yaml"
        rule_file.write_text(rule_content)

        r = _run([_AUDIT_CLI, "rules", "save",
                  "--rule-id", "format-string-check",
                  "--tool", "semgrep",
                  "--content-file", str(rule_file),
                  "--out", str(out_dir)])
        assert r.returncode == 0, r.stderr

        r = _run([_AUDIT_CLI, "rules", "list",
                  "--out", str(out_dir)])
        assert r.returncode == 0, r.stderr
        assert "format-string-check" in r.stdout

    def test_gaps_prioritize_flag(self, setup):
        """--prioritize scores and re-sorts gaps by attack surface."""
        target, out_dir = setup

        context_map = {
            "entry_points": [{"file": "vuln.c", "name": "vuln_fn"}],
            "sinks": [],
        }
        (out_dir / "context-map.json").write_text(
            json.dumps(context_map)
        )

        r = _run([_AUDIT_CLI, "gaps",
                  "--out", str(out_dir),
                  "--target", str(target),
                  "--prioritize"])
        assert r.returncode == 0, r.stderr
        assert "gaps:" in r.stdout

        gaps = json.loads((out_dir / "gaps.json").read_text())
        scored = [g for g in gaps["gaps"] if "priority_score" in g]
        assert len(scored) > 0

    def test_context_annotations_dir(self, setup):
        """--annotations-dir lets context use a custom dir."""
        target, out_dir = setup

        ann_dir = out_dir / "custom-ann"
        ann_dir.mkdir()

        r = _run([_AUDIT_CLI, "context",
                  "--target", str(target),
                  "--file", "vuln.c",
                  "--function", "vuln_fn",
                  "--annotations-dir", str(ann_dir),
                  "--out", str(out_dir),
                  "--json"])
        assert r.returncode == 0, r.stderr
