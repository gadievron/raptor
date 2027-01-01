"""Tests for ``packages.sca.clean_cache``.

The ``raptor-sca clean-cache`` subcommand replaces the legacy
``raptor-sca-gate --clean-cache`` mode. Verifies arg validation and
the eviction call surface.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch


from packages.sca import clean_cache
from packages.sca.cache_eviction import EvictionResult


def test_negative_max_age_returns_2(capsys):
    rc = clean_cache.main(["--max-age", "-1"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "must be positive" in err


def test_zero_max_age_returns_2(capsys):
    rc = clean_cache.main(["--max-age", "0"])
    assert rc == 2


def test_default_max_age_uses_module_default(capsys, tmp_path):
    """When --max-age is omitted, the eviction call uses the package
    default. Just verify it doesn't error and reports something."""
    # Mock evict_stale to avoid touching the real cache.
    fake_result = MagicMock(
        files_removed=0, files_scanned=0, dirs_removed=0,
        bytes_freed=0, errors=0, bytes_remaining=0, busy=False, budget_exceeded=False,
    )
    with patch("packages.sca.clean_cache.evict_stale",
               return_value=fake_result) as m:
        rc = clean_cache.main(["--cache-root", str(tmp_path)])
    assert rc == 0
    # evict_stale called once with cache_root + a positive max_age.
    assert m.call_count == 1
    args, kwargs = m.call_args
    assert args[0] == tmp_path
    assert kwargs["max_age_days"] > 0


def test_eviction_failure_returns_3(capsys, tmp_path):
    """OSError / RuntimeError from evict_stale → exit 3."""
    with patch("packages.sca.clean_cache.evict_stale",
               side_effect=OSError("disk gone")):
        rc = clean_cache.main(["--cache-root", str(tmp_path)])
    assert rc == 3
    err = capsys.readouterr().err
    assert "cache eviction failed" in err
    assert "disk gone" in err


def test_reports_cleaned_count(capsys, tmp_path):
    """Output prints the eviction stats."""
    fake_result = MagicMock(
        files_removed=42, files_scanned=100, dirs_removed=3,
        bytes_freed=1024 * 1024 * 5,  # 5 MiB
        errors=0, bytes_remaining=0, busy=False, budget_exceeded=False,
    )
    with patch("packages.sca.clean_cache.evict_stale",
               return_value=fake_result):
        rc = clean_cache.main(["--cache-root", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "42/100" in out
    assert "5.0 MB" in out
    assert "removed 3 directories" in out


def test_dry_run_omits_partial_directory_count(capsys, tmp_path):
    preview = EvictionResult(
        files_removed=2, files_scanned=3, dirs_removed=1,
        bytes_freed=5 * 1024**2, bytes_remaining=1024**2,
    )
    with patch.object(clean_cache, "evict_stale", return_value=preview) as evict:
        rc = clean_cache.main(["--cache-root", str(tmp_path), "--dry-run"])
    assert rc == 0
    assert evict.call_args.kwargs["dry_run"] is True
    out = capsys.readouterr().out
    assert "would clean 2/3 entries (5.0 MB) from " in out
    assert "Disposable cache remaining (projected): 1.0 MiB" in out


def test_eviction_failure_bounds_terminal_output(capsys, tmp_path):
    error = OSError("disk\nerror\x1b" + "x" * 500)
    with patch.object(clean_cache, "evict_stale", side_effect=error):
        rc = clean_cache.main(["--cache-root", str(tmp_path)])
    assert rc == 3
    err = capsys.readouterr().err
    prefix = "raptor-sca clean-cache: cache eviction failed: "
    assert err.startswith(prefix + r"disk\x0aerror\x1b")
    assert err.count("\n") == 1
    assert len(err.removeprefix(prefix).partition("...[+")[0]) == 256
    assert err.endswith(" chars]\n")
