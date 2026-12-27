"""SAGE build-reliability memory must record zero-finding runs.

Regression: run_autonomous_workflow early-returned on
total_findings == 0 before reaching store_codeql_build_reliability, so
the "no_findings" outcome branch was dead code and only "success" runs
were ever recorded.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parents[3]
if __name__ == "__main__":
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))

import raptor_codeql


def _make_args(**overrides):
    base = {
        "repo": "/tmp/some-repo",
        "out": None,
        "codeql_cli": None,
        "languages": None,
        "build_command": None,
        "force": False,
        "extended": False,
        "min_files": 1,
        "traced_build": False,
        "scan_only": False,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


class BuildReliabilityOutcomeTests(unittest.TestCase):

    def _run_with_findings(self, total_findings: int, lost=(), code=0, **args) -> MagicMock:
        scan_result = SimpleNamespace(
            success=True, total_findings=total_findings,
            lost_languages=lost, execution_status="partial" if lost else "ok",
            exit_code=1 if lost else 0,
        )
        agent = MagicMock()
        agent.run_autonomous_analysis.return_value = scan_result
        store = MagicMock()
        with patch.object(raptor_codeql, "CodeQLAgent", return_value=agent), \
             patch.object(raptor_codeql, "store_codeql_build_reliability",
                          store):
            self.assertEqual(
                raptor_codeql.run_autonomous_workflow(_make_args(**args)), code)
        return store

    def test_zero_findings_records_no_findings_outcome(self):
        store = self._run_with_findings(0)
        store.assert_called_once()
        kwargs = store.call_args.kwargs
        self.assertEqual(kwargs["auto_detect_outcome"], "no_findings")
        self.assertEqual(kwargs["analyses_completed"], 0)

    def test_lost_language_is_partial_and_exits_nonzero(self):
        for findings, scan_only in ((3, True), (0, True), (0, False)):
            with self.subTest(findings=findings, scan_only=scan_only):
                store = self._run_with_findings(
                    findings, lost=["java"], code=1, scan_only=scan_only)
                kwargs = store.call_args.kwargs
                self.assertEqual(kwargs["auto_detect_outcome"], "partial")

    def test_main_exits_with_the_workflow_code(self):
        for code in (0, 1):
            with patch.object(raptor_codeql, "run_autonomous_workflow", return_value=code), \
                 patch.object(sys, "argv", ["raptor_codeql.py", "--repo", str(REPO_ROOT)]):
                if code:
                    with self.assertRaises(SystemExit) as caught:
                        raptor_codeql.main()
                    self.assertEqual(caught.exception.code, code)
                else:
                    raptor_codeql.main()


if __name__ == "__main__":
    unittest.main()
