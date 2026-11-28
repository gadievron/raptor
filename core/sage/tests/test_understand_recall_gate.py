"""The /understand SAGE loop is closed and tree-hash gated.

``store_map_results``/``store_trace_result`` used to write prose rows
that nothing ever recalled, and the ``raptor-findings-*`` domain was
queried by the CodeQL build recall with no producer anywhere.  These
tests prove the consumers read what the producers write — and that the
freshness gate drops any row not stamped with the CURRENT tree hash.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from core.sage.hooks import (
    _findings_domain,
    _understand_domain,
    _understand_tree_hash,
    recall_understand_context,
    store_agentic_findings_summary,
    store_map_results,
    store_trace_result,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "libexec" / "raptor-understand"


def _client_mock(query_result: list[dict[str, Any]] | None = None) -> MagicMock:
    client = MagicMock()
    client.propose.return_value = True
    client.query.return_value = query_result or []
    return client


def _row(content: str) -> dict[str, Any]:
    return {"content": content, "confidence": 0.8}


class TestTreeHash:
    def test_hash_changes_with_content(self, tmp_path: Path) -> None:
        src = tmp_path / "a.c"
        src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        first = _understand_tree_hash(str(tmp_path))
        assert first
        src.write_text("int main(void) { return 1; }\n", encoding="utf-8")
        second = _understand_tree_hash(str(tmp_path))
        assert second
        assert second != first

    def test_failure_degrades_to_empty(self) -> None:
        with patch(
            "packages.joern.runner._target_content_hash",
            side_effect=OSError("boom"),
        ):
            assert _understand_tree_hash("/nonexistent") == ""


class TestRecallGate:
    def test_matching_stamp_returned(self, tmp_path: Path) -> None:
        rows = [_row("Attack-surface map …\nTree hash: h1")]
        client = _client_mock(rows)
        with patch("core.sage.hooks._get_client", return_value=client), \
             patch("core.sage.hooks._understand_tree_hash",
                   return_value="h1"):
            out = recall_understand_context(str(tmp_path))
        assert out == rows
        assert client.query.call_args.kwargs["domain_tag"] == (
            _understand_domain(str(tmp_path))
        )

    def test_mismatched_and_unstamped_rows_dropped(
        self, tmp_path: Path,
    ) -> None:
        rows = [
            _row("stale map\nTree hash: old-hash"),
            _row("pre-stamp legacy row with no hash line"),
            _row("fresh map\nTree hash: h1"),
        ]
        client = _client_mock(rows)
        with patch("core.sage.hooks._get_client", return_value=client), \
             patch("core.sage.hooks._understand_tree_hash",
                   return_value="h1"):
            out = recall_understand_context(str(tmp_path))
        assert [r["content"] for r in out] == ["fresh map\nTree hash: h1"]

    def test_unknown_current_hash_skips_the_query(
        self, tmp_path: Path,
    ) -> None:
        client = _client_mock([_row("anything\nTree hash: h1")])
        with patch("core.sage.hooks._get_client", return_value=client), \
             patch("core.sage.hooks._understand_tree_hash",
                   return_value=""):
            assert recall_understand_context(str(tmp_path)) == []
        client.query.assert_not_called()

    def test_no_client_returns_empty(self, tmp_path: Path) -> None:
        with patch("core.sage.hooks._get_client", return_value=None):
            assert recall_understand_context(str(tmp_path)) == []


class TestStoresStampTreeHash:
    def test_map_store_stamps_current_hash(self, tmp_path: Path) -> None:
        client = _client_mock()
        with patch("core.sage.hooks._get_client", return_value=client), \
             patch("core.sage.hooks._understand_tree_hash",
                   return_value="h1"):
            assert store_map_results(
                str(tmp_path), {"entry_points": [], "sinks": []},
            )
        content = client.propose.call_args.kwargs["content"]
        assert content.endswith("\nTree hash: h1")

    def test_trace_store_stamps_current_hash(self, tmp_path: Path) -> None:
        client = _client_mock()
        with patch("core.sage.hooks._get_client", return_value=client), \
             patch("core.sage.hooks._understand_tree_hash",
                   return_value="h1"):
            assert store_trace_result(
                str(tmp_path), {"entry": "main", "sink": "system"},
            )
        content = client.propose.call_args.kwargs["content"]
        assert content.endswith("\nTree hash: h1")

    def test_unavailable_hash_stores_without_stamp(
        self, tmp_path: Path,
    ) -> None:
        client = _client_mock()
        with patch("core.sage.hooks._get_client", return_value=client), \
             patch("core.sage.hooks._understand_tree_hash",
                   return_value=""):
            assert store_map_results(
                str(tmp_path), {"entry_points": [], "sinks": []},
            )
        assert "Tree hash:" not in client.propose.call_args.kwargs["content"]

    def test_round_trip_store_then_recall(self, tmp_path: Path) -> None:
        """A stored row recalls on the same tree and drops after edits."""
        src = tmp_path / "a.c"
        src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        client = _client_mock()
        with patch("core.sage.hooks._get_client", return_value=client):
            assert store_map_results(
                str(tmp_path),
                {"entry_points": [{"name": "main"}], "sinks": []},
            )
            stored = client.propose.call_args.kwargs["content"]
            client.query.return_value = [_row(stored)]
            fresh = recall_understand_context(str(tmp_path))
            assert [r["content"] for r in fresh] == [stored]
            src.write_text("int main(void) { return 1; }\n",
                           encoding="utf-8")
            assert recall_understand_context(str(tmp_path)) == []


class TestStoreAgenticFindingsSummary:
    def _results(self) -> list[dict[str, Any]]:
        return [
            {"is_true_positive": True, "is_exploitable": True,
             "vuln_type": "sql_injection", "file": "src/db.py"},
            {"is_true_positive": True, "is_exploitable": False,
             "vuln_type": "path_traversal", "file": "src/files.py"},
            {"is_true_positive": False, "vuln_type": "xss",
             "file": "src/web.py"},
            # Abstention (None) and malformed shapes must not count.
            {"is_true_positive": None, "vuln_type": "ssrf"},
            {"is_true_positive": "true", "vuln_type": "rce"},
            "not-a-dict",
        ]

    def test_confirmed_summary_reaches_the_findings_domain(
        self, tmp_path: Path,
    ) -> None:
        client = _client_mock()
        with patch("core.sage.hooks._get_client", return_value=client):
            assert store_agentic_findings_summary(
                str(tmp_path), self._results(),
            )
        kwargs = client.propose.call_args.kwargs
        assert kwargs["domain_tag"] == _findings_domain(str(tmp_path))
        content = kwargs["content"]
        assert "2 true positive(s), 1 exploitable" in content
        assert "sql_injection" in content and "path_traversal" in content
        assert "src/db.py" in content
        # FP / abstained rows never leak into the summary.
        assert "xss" not in content and "ssrf" not in content

    def test_nothing_confirmed_stores_nothing(self, tmp_path: Path) -> None:
        client = _client_mock()
        with patch("core.sage.hooks._get_client", return_value=client):
            assert not store_agentic_findings_summary(
                str(tmp_path),
                [{"is_true_positive": False}, {"is_true_positive": None}],
            )
        client.propose.assert_not_called()

    def test_no_client_degrades_silently(self, tmp_path: Path) -> None:
        with patch("core.sage.hooks._get_client", return_value=None):
            assert not store_agentic_findings_summary(
                str(tmp_path), self._results(),
            )


class TestUnderstandShimPrintsThePrior:
    """The libexec consumer actually surfaces the recalled rows."""

    def _load_shim(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
        loader = importlib.machinery.SourceFileLoader(
            "raptor_understand_prior_test", str(SCRIPT))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def test_fresh_rows_print_sanitised_first_lines(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        mod = self._load_shim(monkeypatch)
        rows = [_row("Attack-surface map: 3 entry points\x1b[31m\ndetail")]
        with patch("core.sage.hooks.recall_understand_context",
                   return_value=rows):
            mod._print_sage_prior(str(tmp_path))
        out = capsys.readouterr().out
        assert "SAGE prior (fresh for this tree):" in out
        assert "Attack-surface map: 3 entry points" in out
        # Escape-sequence bytes from memory content never hit the
        # terminal raw.
        assert "\x1b" not in out

    def test_no_fresh_rows_prints_nothing(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        mod = self._load_shim(monkeypatch)
        with patch("core.sage.hooks.recall_understand_context",
                   return_value=[]):
            mod._print_sage_prior(str(tmp_path))
        assert capsys.readouterr().out == ""
