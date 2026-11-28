"""URL-target behavior of the run-dir target checks."""

from __future__ import annotations

import pytest

from core.run.output import TargetMismatchError, _check_target_mismatch, volatile_target_reason


def test_volatile_reason_names_urls_instead_of_misdiagnosing():
    reason = volatile_target_reason("https://example.test")

    assert reason is not None
    assert "URL" in reason
    assert "does not exist" not in reason


def test_url_run_against_matching_url_project_passes():
    _check_target_mismatch(
        "https://example.test/", "webapp", "https://example.test",
    )


def test_url_run_against_different_url_project_raises():
    with pytest.raises(TargetMismatchError):
        _check_target_mismatch(
            "https://other.test", "webapp", "https://example.test",
        )


def test_url_run_against_filesystem_project_still_skips(tmp_path):
    # Mixed projects (a repo project whose deployment gets /web scans)
    # keep the historical skip: only URL-vs-URL is comparable.
    _check_target_mismatch(
        "https://example.test", "repo", str(tmp_path),
    )


class TestUrlIdentityNormaliser:
    """url_norm_for_identity is the ONE normaliser for URL-vs-URL
    target identity — shared by _check_target_mismatch and the
    one-target trust gate."""

    def test_scheme_and_host_casefold(self):
        from core.run.output import url_norm_for_identity
        assert (url_norm_for_identity("HTTPS://Example.com/x")
                == url_norm_for_identity("https://example.com/x"))

    def test_path_stays_case_sensitive(self):
        from core.run.output import url_norm_for_identity
        assert (url_norm_for_identity("https://example.com/X")
                != url_norm_for_identity("https://example.com/x"))

    def test_trailing_slash_tolerant(self):
        from core.run.output import url_norm_for_identity
        assert (url_norm_for_identity("https://example.com/x/")
                == url_norm_for_identity("https://example.com/x"))

    def test_mismatch_check_accepts_case_variant_spelling(self):
        _check_target_mismatch(
            "HTTPS://Example.test/app", "webapp",
            "https://example.test/app",
        )
