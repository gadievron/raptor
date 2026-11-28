"""Merged panel outcomes keep the canonical bookkeeping fields.

The self-consistency / cross-model merge constructors and the
single-pass rebuild previously dropped ``error_class`` (so a transient
provider failure during a panel was never re-queued by the end-of-run
recoverable-error retry pass and ``errors`` diverged from
``sum(error_counts)``), ``context_reduced`` (so deepen never
re-reviewed reduced verdicts at full context), and the token/cache
columns (so cost-breakdown's token columns read zero whenever
review_passes > 1).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.audit.orchestrator import (
    _RECOVERABLE_ERROR_CLASSES,
    OrchestratorConfig,
    OrchestratorResult,
    ReviewOutcome,
    _multi_pass_review,
    _outcome_to_panel_result,
    _tally_outcome,
    _untally_outcome,
)


def _config(tmp_path: Path, passes: int = 2) -> OrchestratorConfig:
    return OrchestratorConfig(
        target_path=tmp_path,
        out_dir=tmp_path,
        models=["scripted"],
        review_passes=passes,
    )


def _outcome(**overrides: Any) -> ReviewOutcome:
    base: dict[str, Any] = {
        "file": "a.c",
        "function": "f",
        "status": "clean",
        "body": "ok",
    }
    base.update(overrides)
    return ReviewOutcome(**base)


CTX = {"file": "a.c", "function": "f"}


class TestSelfConsistencyErrorClass:
    def test_transient_error_is_classified_recoverable(self, tmp_path):
        def review(_ctx: dict, _cfg: Any) -> ReviewOutcome:
            raise ConnectionError("connection reset by peer")

        out = _multi_pass_review(review, dict(CTX), _config(tmp_path), 2)
        assert out.status == "error"
        assert out.error_class == "api_error"
        assert out.error_class in _RECOVERABLE_ERROR_CLASSES

    def test_error_tally_matches_error_counts(self, tmp_path):
        def review(_ctx: dict, _cfg: Any) -> ReviewOutcome:
            raise ConnectionError("connection reset by peer")

        out = _multi_pass_review(review, dict(CTX), _config(tmp_path), 2)
        result = OrchestratorResult()
        _tally_outcome(result, out)
        assert result.errors == 1
        assert result.errors == sum(result.error_counts.values())


class TestSelfConsistencyTokenAggregation:
    def test_token_and_cache_columns_are_summed(self, tmp_path):
        def review(_ctx: dict, _cfg: Any) -> ReviewOutcome:
            return _outcome(
                tokens_in=100,
                tokens_out=10,
                cache_read_tokens=5,
                cache_write_tokens=2,
                cost_usd=0.1,
            )

        out = _multi_pass_review(review, dict(CTX), _config(tmp_path), 2)
        assert out.status == "clean"
        assert out.tokens_in == 200
        assert out.tokens_out == 20
        assert out.cache_read_tokens == 10
        assert out.cache_write_tokens == 4

    def test_reduced_context_member_marks_merged_outcome(self, tmp_path):
        produced: list[int] = []

        def review(_ctx: dict, _cfg: Any) -> ReviewOutcome:
            produced.append(1)
            return _outcome(context_reduced=(len(produced) == 1))

        out = _multi_pass_review(review, dict(CTX), _config(tmp_path), 2)
        assert len(produced) == 2
        assert out.context_reduced is True


class TestSinglePassRebuild:
    def test_rebuild_preserves_bookkeeping_fields(self, tmp_path):
        def review(_ctx: dict, _cfg: Any) -> ReviewOutcome:
            return _outcome(
                tokens_in=7,
                tokens_out=3,
                cache_read_tokens=1,
                cache_write_tokens=4,
                context_reduced=True,
            )

        out = _multi_pass_review(review, dict(CTX), _config(tmp_path, 1), 1)
        assert out.tokens_in == 7
        assert out.tokens_out == 3
        assert out.cache_read_tokens == 1
        assert out.cache_write_tokens == 4
        assert out.context_reduced is True

    def test_single_pass_error_is_classified(self, tmp_path):
        def review(_ctx: dict, _cfg: Any) -> ReviewOutcome:
            raise ConnectionError("connection reset by peer")

        out = _multi_pass_review(review, dict(CTX), _config(tmp_path, 1), 1)
        assert out.status == "error"
        assert out.error_class == "api_error"


class TestPanelProjection:
    def test_projection_carries_bookkeeping_fields(self):
        o = _outcome(
            status="error",
            body="boom",
            error_class="api_error",
            context_reduced=True,
            tokens_in=5,
            tokens_out=6,
            cache_read_tokens=7,
            cache_write_tokens=8,
        )
        r = _outcome_to_panel_result(o, "scripted")
        assert r["error_class"] == "api_error"
        assert r["context_reduced"] is True
        assert r["tokens_in"] == 5
        assert r["tokens_out"] == 6
        assert r["cache_read_tokens"] == 7
        assert r["cache_write_tokens"] == 8


class TestErrorCountHygiene:
    def test_untally_drops_exhausted_error_class(self):
        result = OrchestratorResult()
        o = _outcome(status="error", body="boom", error_class="api_error")
        _tally_outcome(result, o)
        assert result.error_counts == {"api_error": 1}
        _untally_outcome(result, o)
        assert result.errors == 0
        assert "api_error" not in result.error_counts
