"""Tests for ``semgrep_scan_parallel`` and ``semgrep_scan_sequential``.

Adapted from Josh's PR #60 ``core/tests/test_semgrep_parallel.py``.
Phase 2.1 of the centralisation refactor kept these functions in
scanner.py rather than ``core/``, so the mock targets retarget from
``core.semgrep.X`` to the scanner module loaded via importlib.

The pack-id assertions below tolerate either the raw pack id (e.g.
``"category/crypto"``) OR a local-cache-resolved path containing the
pack name. PR #196 added ``RaptorConfig.get_semgrep_config`` to
rewrite registry pack ids into shipped local YAMLs, so a test that
hard-codes the registry id would otherwise fail post-#196.
"""

from __future__ import annotations

from contextlib import ExitStack

import importlib.util
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from core.config import RaptorConfig
from core.sandbox import calibrated_hosts
from core.testing.logging_state import owned_log_handler
from core.testing.module_state import isolated_module_state

# The dispatchers under test resolve baseline registry packs via
# ``RaptorConfig.get_semgrep_config`` and then drop unresolved
# (``p/...``) packs when semgrep.dev is unreachable — so on hosts
# without registry access (CI: no cache, no network, no proxy) every
# baseline-pack assertion below would fail. Pin the cached path with
# the stub registry cache so pack resolution is local and
# deterministic on every host (see conftest.py).

from core.testing.module_bindings import patch_module_attribute

pytestmark = pytest.mark.usefixtures("stub_semgrep_registry_cache")


# packages/static-analysis has a hyphen — load via importlib.
_SCANNER_PATH = Path(__file__).parent.parent / "scanner.py"
_spec = importlib.util.spec_from_file_location(
    "static_analysis_scanner_semgrep_parallel", _SCANNER_PATH,
)
_scanner_mod = importlib.util.module_from_spec(_spec)
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
_spec.loader.exec_module(_scanner_mod)

semgrep_scan_parallel = _scanner_mod.semgrep_scan_parallel
semgrep_scan_sequential = _scanner_mod.semgrep_scan_sequential


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _stub_run_single(name, config, repo_path, out_dir, timeout,
                     progress_callback=None, **_ignored):
    """Side-effect for run_single_semgrep: creates the expected files and returns."""
    safe = name.replace("/", "_").replace(":", "_")
    sarif = out_dir / f"semgrep_{safe}.sarif"
    sarif.write_text('{"runs": []}')
    (out_dir / f"semgrep_{safe}.stderr.log").write_text("")
    (out_dir / f"semgrep_{safe}.exit").write_text("0")
    if progress_callback:
        progress_callback(f"Scanning with {name}")
    return str(sarif), True


# ---------------------------------------------------------------------------
# semgrep_scan_parallel
# ---------------------------------------------------------------------------


class TestSemgrepScanParallel:

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_returns_sarif_paths_and_failed_list(self, mock_single, tmp_path):
        paths, failed = semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        assert isinstance(paths, list)
        assert isinstance(failed, list)
        for p in paths:
            assert isinstance(p, str)
        # Clean run: no failures.
        assert failed == []

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_creates_out_dir_if_missing(self, mock_single, tmp_path):
        out_dir = tmp_path / "new_subdir"
        assert not out_dir.exists()
        semgrep_scan_parallel(tmp_path, [], out_dir, timeout=10)
        assert out_dir.exists()

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_baseline_packs_always_included(self, mock_single, tmp_path):
        """Even with no rule dirs, baseline packs are always scanned."""
        semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        # Check by scan name (c.args[0]) rather than config path: post-#196
        # the config path is the resolved local-cache JSON (e.g.
        # ``.../c.p.security-audit.json``), so substring-matching the raw
        # registry id no longer works. Names like ``semgrep_security_audit``
        # stay clean and unambiguous.
        called_names = [c.args[0] for c in mock_single.call_args_list]
        for pack_name, _ in RaptorConfig.BASELINE_SEMGREP_PACKS:
            assert pack_name in called_names, (
                f"Baseline pack {pack_name!r} not scanned"
            )

    @pytest.mark.parametrize("last_first", [False, True])
    def test_results_keep_the_order_of_the_rule_packs(self, tmp_path, last_first):
        """Which pack finishes first differs from run to run."""
        def finished(futures):
            futures = list(futures)
            return reversed(futures) if last_first else futures

        packs = RaptorConfig.BASELINE_SEMGREP_PACKS
        assert len(packs) > 1
        with (patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single),
              patch.object(_scanner_mod, "as_completed", side_effect=finished)):
            paths, failed = semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        assert [Path(path).stem for path in paths] == [f"semgrep_{name}" for name, _ in packs]
        assert failed == []

    @pytest.mark.parametrize("last_first", [False, True])
    def test_a_failed_pack_does_not_change_the_order_of_the_others(self, tmp_path, last_first):
        packs = [name for name, _ in RaptorConfig.BASELINE_SEMGREP_PACKS]
        assert len(packs) > 2

        def scan(name, *arguments, **options):
            path, _ = _stub_run_single(name, *arguments, **options)
            if name == packs[0]:
                raise OSError("the scanner could not be started")
            return path, name != packs[1]  # The scan of this one ran into its time limit.

        with (patch.object(_scanner_mod, "run_single_semgrep", side_effect=scan),
              patch.object(_scanner_mod, "as_completed",
                           side_effect=lambda futures: list(futures)[::-1 if last_first else 1])):
            paths, failed = semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        assert [Path(path).stem for path in paths] == [f"semgrep_{name}" for name in packs[1:]]
        assert sorted(failed) == sorted(packs[:2])

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_nonexistent_rules_dir_skipped(self, mock_single, tmp_path):
        """Non-existent rule directories should be skipped without error."""
        paths, _failed = semgrep_scan_parallel(
            tmp_path,
            [str(tmp_path / "does_not_exist")],
            tmp_path,
            timeout=10,
        )
        assert isinstance(paths, list)

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_existing_rules_dir_adds_local_scan(self, mock_single, tmp_path):
        """A rules dir that exists should add a local scan config."""
        crypto_dir = tmp_path / "crypto"
        crypto_dir.mkdir()
        semgrep_scan_parallel(tmp_path, [str(crypto_dir)], tmp_path, timeout=10)
        called_configs = [c.args[1] for c in mock_single.call_args_list]
        assert str(crypto_dir) in called_configs

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_known_category_adds_standard_pack(self, mock_single, tmp_path):
        """A rules dir matching a known category key also triggers its standard pack."""
        # 'auth' maps to ('semgrep_auth', 'p/jwt') in POLICY_GROUP_TO_SEMGREP_PACK.
        # (Josh's original used crypto which has since been unmapped; see
        #  RaptorConfig.POLICY_GROUP_TO_SEMGREP_PACK for the current set.)
        auth_dir = tmp_path / "auth"
        auth_dir.mkdir()
        semgrep_scan_parallel(tmp_path, [str(auth_dir)], tmp_path, timeout=10)
        called_names = [c.args[0] for c in mock_single.call_args_list]
        auth_pack_name = RaptorConfig.POLICY_GROUP_TO_SEMGREP_PACK["auth"][0]
        assert auth_pack_name in called_names

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_no_duplicate_packs(self, mock_single, tmp_path):
        """The same standard pack must not be submitted more than once."""
        # Add two rule dirs that both map to the same pack (edge case simulation)
        # secrets appears in both POLICY_GROUP and BASELINE — should appear once
        secrets_dir = tmp_path / "secrets"
        secrets_dir.mkdir()
        semgrep_scan_parallel(tmp_path, [str(secrets_dir)], tmp_path, timeout=10)
        # secrets pack is in both POLICY_GROUP and BASELINE — must de-dup
        # (the local-rules dir gets its own ``category_secrets`` entry, which
        # is intentional and not considered a duplicate).
        called_names = [c.args[0] for c in mock_single.call_args_list]
        assert called_names.count("semgrep_secrets") == 1

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_progress_callback_called(self, mock_single, tmp_path):
        progress_msgs = []
        semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10,
                               progress_callback=progress_msgs.append)
        assert len(progress_msgs) > 0

    @patch.object(_scanner_mod, "run_single_semgrep")
    def test_exception_in_worker_does_not_crash(self, mock_single, tmp_path):
        """An exception raised by a worker should be caught and logged, not propagate."""
        mock_single.side_effect = RuntimeError("worker exploded")
        # Must not raise
        paths, _failed = semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        assert isinstance(paths, list)

    @patch.object(_scanner_mod, "run_single_semgrep")
    def test_failed_scan_still_returns_partial_results(self, mock_single, tmp_path):
        """If one scan fails, the others' SARIFs are still returned."""
        good_sarif = str(tmp_path / "semgrep_ok.sarif")

        call_count = 0

        def side_effect(name, config, repo_path, out_dir, timeout,
                        progress_callback=None, **_ignored):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                # first call succeeds
                Path(good_sarif).write_text('{"runs": []}')
                return good_sarif, True
            raise RuntimeError("boom")

        mock_single.side_effect = side_effect
        paths, failed = semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        # At least one path from the successful scan
        assert len(paths) >= 1
        # Worker exceptions land in the failed list (per-name).
        assert len(failed) >= 1


class TestSemgrepScanParallelSilentDropDetection:
    """The silent-drop class: a worker returns (sarif_path, success=True)
    but no SARIF file ends up on disk. Pre-fix this looked clean —
    ``failure_count`` was 0, the missing SARIFs were invisible. The
    cross-check between submitted pack names and SARIFs landed on disk
    promotes silent drops to ``failed`` so callers can surface them.
    """

    @patch.object(_scanner_mod, "run_single_semgrep")
    def test_missing_sarif_promoted_to_failed(self, mock_single, tmp_path):
        # Stub: claims success but DOESN'T write the SARIF file.
        # Realistic surrogate for the bug class — anything between the
        # worker's success return and the file actually landing
        # (filesystem write failure, sandbox teardown, race) lands
        # here.
        def lying_stub(name, config, repo_path, out_dir, timeout, progress_callback=None, **_ignored):
            suffix = name.replace("/", "_").replace(":", "_")
            sarif = out_dir / f"semgrep_{suffix}.sarif"
            # Return success + sarif path — but never write the file.
            return str(sarif), True
        mock_single.side_effect = lying_stub
        _paths, failed = semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        # Every submitted pack name appears in failed (since none
        # produced an on-disk SARIF). Worker returned success so
        # `failure_count` from the future loop alone would have
        # reported 0 — the cross-check picks them up.
        baseline_names = {n for n, _ in RaptorConfig.BASELINE_SEMGREP_PACKS}
        assert baseline_names.issubset(set(failed)), (
            f"Expected baseline packs to be marked failed, got: {failed!r}"
        )

    @patch.object(_scanner_mod, "run_single_semgrep")
    def test_partial_landing_marks_only_missing_as_failed(self, mock_single, tmp_path):
        # First call writes its SARIF (real success). Second + third
        # claim success but produce no file (silent drop).
        call_count = 0

        def mixed_stub(name, config, repo_path, out_dir, timeout, progress_callback=None, **_ignored):
            nonlocal call_count
            call_count += 1
            suffix = name.replace("/", "_").replace(":", "_")
            sarif = out_dir / f"semgrep_{suffix}.sarif"
            if call_count == 1:
                sarif.write_text('{"runs": []}')
            # else: silent drop — return success but write nothing.
            return str(sarif), True

        mock_single.side_effect = mixed_stub
        _paths, failed = semgrep_scan_parallel(tmp_path, [], tmp_path, timeout=10)
        # First pack landed → not in failed. Remaining baselines → in failed.
        # (The exact count is len(BASELINE_SEMGREP_PACKS) - 1; threading
        # makes the call-order non-deterministic so we don't assert which
        # specific name survives — just that ≥1 succeeded and the rest
        # are flagged.)
        total = len(RaptorConfig.BASELINE_SEMGREP_PACKS)
        assert 0 < total - len(failed) <= total
        assert len(failed) >= 1


# ---------------------------------------------------------------------------
# semgrep_scan_sequential
# ---------------------------------------------------------------------------

class TestSemgrepScanSequential:

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_returns_sarif_paths_and_failed_list(self, mock_single, tmp_path):
        paths, failed = semgrep_scan_sequential(tmp_path, [], tmp_path, timeout=10)
        assert isinstance(paths, list)
        assert isinstance(failed, list)
        # Clean run: no failures.
        assert failed == []

    @patch.object(_scanner_mod, "run_single_semgrep")
    def test_silent_drop_promoted_to_failed(self, mock_single, tmp_path):
        # Same shape as the parallel-path test: worker claims success
        # but no SARIF on disk. Sequential should detect via the same
        # submitted-vs-landed cross-check.
        def lying_stub(name, config, repo_path, out_dir, timeout, progress_callback=None, **_ignored):
            suffix = name.replace("/", "_").replace(":", "_")
            sarif = out_dir / f"semgrep_{suffix}.sarif"
            return str(sarif), True  # claim success, never write
        mock_single.side_effect = lying_stub
        _paths, failed = semgrep_scan_sequential(tmp_path, [], tmp_path, timeout=10)
        baseline_names = {n for n, _ in RaptorConfig.BASELINE_SEMGREP_PACKS}
        assert baseline_names.issubset(set(failed))

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_creates_out_dir(self, mock_single, tmp_path):
        out_dir = tmp_path / "seq_out"
        semgrep_scan_sequential(tmp_path, [], out_dir, timeout=10)
        assert out_dir.exists()

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_includes_baseline_packs(self, mock_single, tmp_path):
        semgrep_scan_sequential(tmp_path, [], tmp_path, timeout=10)
        called_names = [c.args[0] for c in mock_single.call_args_list]
        for pack_name, _ in RaptorConfig.BASELINE_SEMGREP_PACKS:
            assert pack_name in called_names

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_no_duplicate_packs(self, mock_single, tmp_path):
        secrets_dir = tmp_path / "secrets"
        secrets_dir.mkdir()
        semgrep_scan_sequential(tmp_path, [str(secrets_dir)], tmp_path, timeout=10)
        # secrets pack is in both POLICY_GROUP and BASELINE — must de-dup
        # (the local-rules dir gets its own ``category_secrets`` entry, which
        # is intentional and not considered a duplicate).
        called_names = [c.args[0] for c in mock_single.call_args_list]
        assert called_names.count("semgrep_secrets") == 1


# ---------------------------------------------------------------------------
# filter_sarif_by_exclude_globs — operator-side --exclude-dir post-filter
# ---------------------------------------------------------------------------

class TestFilterSarifByExcludeGlobs:
    """Drop SARIF results whose file URI matches any exclude glob.
    Order-preserving for what remains. No-op when globs are empty."""

    @staticmethod
    def _result(uri: str, rule_id: str = "rule-x"):
        return {
            "ruleId": rule_id,
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                }
            }],
        }

    def _sarif(self, *uris):
        return {"runs": [{"results": [self._result(u) for u in uris]}]}

    def test_none_globs_is_noop(self):
        sarif = self._sarif("a.c", "b.c")
        out, dropped = _scanner_mod.filter_sarif_by_exclude_globs(sarif, None)
        assert out == sarif
        assert dropped == 0

    def test_empty_globs_is_noop(self):
        sarif = self._sarif("a.c", "b.c")
        out, dropped = _scanner_mod.filter_sarif_by_exclude_globs(sarif, [])
        assert out == sarif
        assert dropped == 0

    def test_single_glob_drops_matches(self):
        sarif = self._sarif("vendor/lib.c", "src/http/server.c", "vendor/util.c")
        out, dropped = _scanner_mod.filter_sarif_by_exclude_globs(
            sarif, ["vendor/*"],
        )
        kept_uris = [
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in out["runs"][0]["results"]
        ]
        assert kept_uris == ["src/http/server.c"]
        assert dropped == 2

    def test_multiple_globs_or_semantics(self):
        sarif = self._sarif(
            "src/util.c", "vendor/lib.c", "tests/test_x.c", "src/http/server.c",
        )
        out, dropped = _scanner_mod.filter_sarif_by_exclude_globs(
            sarif, ["vendor/*", "tests/*"],
        )
        kept_uris = [
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in out["runs"][0]["results"]
        ]
        assert kept_uris == ["src/util.c", "src/http/server.c"]
        assert dropped == 2

    def test_missing_uri_kept_defensively(self):
        # Malformed location: no artifactLocation. operator-exclude
        # shouldn't silently drop these.
        sarif = {"runs": [{"results": [
            {"ruleId": "rule-x", "locations": [{"physicalLocation": {}}]},
            self._result("vendor/lib.c"),
        ]}]}
        out, dropped = _scanner_mod.filter_sarif_by_exclude_globs(
            sarif, ["vendor/*"],
        )
        assert dropped == 1
        # Malformed entry survives.
        assert len(out["runs"][0]["results"]) == 1
        assert out["runs"][0]["results"][0]["ruleId"] == "rule-x"

    def test_does_not_mutate_input(self):
        # Caller may want to keep the original for forensic record.
        sarif = self._sarif("vendor/a.c", "src/b.c")
        out, _ = _scanner_mod.filter_sarif_by_exclude_globs(
            sarif, ["vendor/*"],
        )
        # Input still has both results.
        assert len(sarif["runs"][0]["results"]) == 2
        # Output has one.
        assert len(out["runs"][0]["results"]) == 1

    def test_multi_run_sarif(self):
        # Some emitters produce multiple runs in one SARIF file.
        sarif = {
            "runs": [
                {"results": [self._result("vendor/a.c"),
                             self._result("src/x.c")]},
                {"results": [self._result("vendor/b.c"),
                             self._result("src/y.c")]},
            ],
        }
        out, dropped = _scanner_mod.filter_sarif_by_exclude_globs(
            sarif, ["vendor/*"],
        )
        assert dropped == 2
        assert len(out["runs"][0]["results"]) == 1
        assert len(out["runs"][1]["results"]) == 1

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_scans_run_in_order(self, mock_single, tmp_path):
        """Sequential mode must call run_single_semgrep in a deterministic order."""
        semgrep_scan_sequential(tmp_path, [], tmp_path, timeout=10)
        # All calls happened (not in parallel threads that could interleave)
        assert mock_single.call_count == len(RaptorConfig.BASELINE_SEMGREP_PACKS)

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_parallel_and_sequential_produce_same_config_set(self, mock_single, tmp_path):
        """Both modes must scan the same set of configs (just in different order/parallelism)."""
        crypto_dir = tmp_path / "crypto"
        crypto_dir.mkdir()
        rules = [str(crypto_dir)]

        out_seq = tmp_path / "seq"
        out_seq.mkdir()
        mock_single.reset_mock()
        mock_single.side_effect = _stub_run_single
        semgrep_scan_sequential(tmp_path, rules, out_seq, timeout=10)
        seq_configs = {c.args[1] for c in mock_single.call_args_list}

        out_par = tmp_path / "par"
        out_par.mkdir()
        mock_single.reset_mock()
        mock_single.side_effect = _stub_run_single
        semgrep_scan_parallel(tmp_path, rules, out_par, timeout=10)
        par_configs = {c.args[1] for c in mock_single.call_args_list}

        assert seq_configs == par_configs


# ---------------------------------------------------------------------------
# Clean environment behaviour (run_semgrep venv stripping)
# ---------------------------------------------------------------------------

class TestCleanEnvironment:

    @patch.object(_scanner_mod, "run")
    @patch.object(_scanner_mod, "validate_sarif", return_value=True)
    @patch('_raptor_scanner_semgrep_parallel_mock_target.shutil.which', return_value="/usr/bin/semgrep")
    def test_virtual_env_stripped_from_env(self, mock_which, mock_validate, mock_run, tmp_path):
        """VIRTUAL_ENV and PYTHONPATH must not be forwarded to semgrep."""
        run_single_semgrep = _scanner_mod.run_single_semgrep
        mock_run.return_value = (0, '{"runs": []}', "")

        with patch.dict("os.environ", {"VIRTUAL_ENV": "/some/venv", "PYTHONPATH": "/bad/path"}):
            run_single_semgrep(
                name="env_test", config="p/default",
                repo_path=tmp_path, out_dir=tmp_path, timeout=10,
            )

        assert mock_run.called
        env_arg = mock_run.call_args.kwargs.get("env")
        assert env_arg is not None
        assert "VIRTUAL_ENV" not in env_arg
        assert "PYTHONPATH" not in env_arg

    @patch.object(_scanner_mod, "run")
    @patch.object(_scanner_mod, "validate_sarif", return_value=True)
    @patch('_raptor_scanner_semgrep_parallel_mock_target.shutil.which', return_value="/usr/bin/semgrep")
    def test_venv_paths_stripped_from_PATH(self, mock_which, mock_validate, mock_run, tmp_path):
        """venv directories must be stripped from PATH before calling semgrep."""
        run_single_semgrep = _scanner_mod.run_single_semgrep
        mock_run.return_value = (0, '{"runs": []}', "")

        venv_path = "/home/user/project/.venv/bin"
        normal_path = "/usr/bin:/usr/local/bin"
        with patch.dict("os.environ", {"PATH": f"{venv_path}:{normal_path}"}):
            run_single_semgrep(
                name="path_test", config="p/default",
                repo_path=tmp_path, out_dir=tmp_path, timeout=10,
            )

        assert mock_run.called
        env_arg = mock_run.call_args.kwargs.get("env")
        assert env_arg is not None
        assert "PATH" in env_arg
        assert venv_path not in env_arg["PATH"]


class TestJobsPerWorker:
    """Per-process --jobs so concurrent packs share the host instead of
    each defaulting to every core."""

    def test_divides_cores_by_active_workers(self):
        f = _scanner_mod._semgrep_jobs_per_worker
        assert f(n_configs=8, max_workers=4, cpu_count=64) == 16
        assert f(n_configs=2, max_workers=4, cpu_count=64) == 32  # only 2 run
        assert f(n_configs=1, max_workers=32, cpu_count=64) == 64  # solo pack

    def test_floors_at_one(self):
        f = _scanner_mod._semgrep_jobs_per_worker
        assert f(n_configs=128, max_workers=128, cpu_count=4) == 1
        assert f(n_configs=0, max_workers=4, cpu_count=8) == 8  # degenerate

    def test_jobs_flag_reaches_argv(self, tmp_path):
        from packages import semgrep as semgrep_pkg
        cmd = semgrep_pkg.build_cmd(
            tmp_path, "p/default", extra_args=["--jobs", "16"],
        )
        i = cmd.index("--jobs")
        assert cmd[i + 1] == "16"


class TestMaxMemoryPerWorker:
    def test_divides_ram_share(self):
        f = _scanner_mod._semgrep_max_memory_mb
        # 64 GiB host, 4 active packs → 12 GiB each (75% / 4).
        assert f(n_configs=8, max_workers=4, total_ram_mb=64 * 1024) == 12 * 1024

    def test_floor_4g(self):
        f = _scanner_mod._semgrep_max_memory_mb
        assert f(n_configs=32, max_workers=32, total_ram_mb=16 * 1024) == 4096

    def test_solo_pack_gets_most_of_ram(self):
        f = _scanner_mod._semgrep_max_memory_mb
        assert f(n_configs=1, max_workers=32, total_ram_mb=64 * 1024) == 48 * 1024


class TestSemgrepDroppedFiles:
    """Timeout/OOM file drops are silent coverage loss — the sweep
    must find them across every pack's JSON and only those types."""

    def _write(self, tmp_path, name, errors):
        import json as _json
        p = tmp_path / name
        p.write_text(_json.dumps({"paths": {"scanned": ["a.c"]},
                                  "errors": errors}))
        return p

    def test_collects_across_packs_and_filters_types(self, tmp_path):
        j1 = self._write(tmp_path, "p1.json", [
            {"type": "Timeout", "path": "src/huge.c", "message": "t"},
            {"type": "SemgrepError", "path": "src/other.c", "message": "x"},
        ])
        j2 = self._write(tmp_path, "p2.json", [
            {"type": "OutOfMemory", "path": "src/huge.c", "message": "m"},
            {"type": "Timeout", "path": "src/gen.c", "message": "t"},
        ])
        d = _scanner_mod._semgrep_dropped_files([j1, j2])
        assert d == {
            "src/gen.c": ["Timeout"],
            "src/huge.c": ["OutOfMemory", "Timeout"],
        }

    def test_unreadable_json_skipped(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not json")
        assert _scanner_mod._semgrep_dropped_files([bad]) == {}


class TestSemgrepSkippedPaths:
    """Cross-pack ``paths.skipped`` aggregation: unique paths per
    reason (every pack walks the same tree, so the same skip repeats
    once per pack — counts must mean paths, not paths x packs)."""

    def _write(self, tmp_path, name, skipped):
        import json as _json
        p = tmp_path / name
        p.write_text(_json.dumps({"paths": {"scanned": ["a.c"],
                                            "skipped": skipped},
                                  "errors": []}))
        return p

    def test_dedupes_across_packs_counts_unique_paths(self, tmp_path):
        j1 = self._write(tmp_path, "p1.json", [
            {"path": "node_modules/x.js", "reason": "cli_exclude_flags_match"},
            {"path": "node_modules/y.js", "reason": "cli_exclude_flags_match"},
            {"path": "big.c", "reason": "exceeded_size_limit"},
        ])
        j2 = self._write(tmp_path, "p2.json", [
            # same tree, second pack — identical skips must not double
            {"path": "node_modules/x.js", "reason": "cli_exclude_flags_match"},
            {"path": "node_modules/y.js", "reason": "cli_exclude_flags_match"},
            {"path": "big.c", "reason": "exceeded_size_limit"},
        ])
        assert _scanner_mod._semgrep_skipped_paths([j1, j2]) == {
            "cli_exclude_flags_match": 2,
            "exceeded_size_limit": 1,
        }

    def test_malformed_entries_and_missing_reason(self, tmp_path):
        j = self._write(tmp_path, "p.json", [
            "bogus", None,
            {"reason": "exceeded_size_limit"},   # no path → not counted
            {"path": "a.c"},                     # no reason → unspecified
        ])
        assert _scanner_mod._semgrep_skipped_paths([j]) == {
            "unspecified": 1,
        }

    def test_unreadable_json_and_no_skips(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not json")
        empty = self._write(tmp_path, "empty.json", [])
        assert _scanner_mod._semgrep_skipped_paths([bad, empty]) == {}
# ---------------------------------------------------------------------------
# _drop_unreachable_registry_packs — loud degradation + metrics record
# ---------------------------------------------------------------------------


class _ProbeSock:
    def close(self):
        pass


def _failing_probe(_addr, timeout=None):
    raise OSError("unreachable")


def _connecting_probe(_addr, timeout=None):
    return _ProbeSock()


class TestDropUnreachableRegistryPacks:
    # The probe uses socket.create_connection (family-agnostic —
    # an AF_INET-only socket misclassified IPv6-only hosts as
    # airgapped), so that is the seam the tests patch.
    CONFIGS = [
        ("semgrep_security_audit", "p/security-audit"),
        ("semgrep_secrets", "p/secrets"),
        ("category_crypto", "/repo/engine/semgrep/rules/crypto"),
    ]

    @pytest.fixture(autouse=True)
    def _owned_dropped_registry_packs(self):
        with isolated_module_state(_scanner_mod, {"_dropped_registry_packs": []}):
            yield

    def test_unreachable_drops_records_and_prints(self, capsys, monkeypatch):
        monkeypatch.setattr(
            "socket.create_connection", _failing_probe,
        )
        kept = _scanner_mod._drop_unreachable_registry_packs(
            list(self.CONFIGS),
        )
        assert kept == [self.CONFIGS[2]]
        assert _scanner_mod._dropped_registry_packs == [
            "semgrep_security_audit", "semgrep_secrets",
        ]
        err = capsys.readouterr().err
        assert "registry pack(s) dropped" in err
        assert "cache-packs.py" in err

    def test_drops_accumulate_without_duplicates(self, monkeypatch):
        monkeypatch.setattr(
            "socket.create_connection", _failing_probe,
        )
        _scanner_mod._drop_unreachable_registry_packs(list(self.CONFIGS))
        _scanner_mod._drop_unreachable_registry_packs(list(self.CONFIGS))
        assert _scanner_mod._dropped_registry_packs == [
            "semgrep_security_audit", "semgrep_secrets",
        ]

    def test_reachable_keeps_everything_quietly(self, capsys, monkeypatch):
        monkeypatch.setattr(
            "socket.create_connection", _connecting_probe,
        )
        kept = _scanner_mod._drop_unreachable_registry_packs(
            list(self.CONFIGS),
        )
        assert kept == list(self.CONFIGS)
        assert _scanner_mod._dropped_registry_packs == []
        assert "dropped" not in capsys.readouterr().err

    def test_probes_the_users_proxy(self, monkeypatch):
        probed = []
        monkeypatch.setattr("socket.create_connection", lambda address, timeout=None: (
            probed.append(address) or _ProbeSock()))
        monkeypatch.setenv("HTTPS_PROXY", "http://ann:p%2Fw@proxy.example:3128")
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        _scanner_mod._drop_unreachable_registry_packs(list(self.CONFIGS))
        assert probed == [("proxy.example", 3128)]

    @pytest.mark.parametrize("login", ["ann:SECRET/more", "ann:12/SECRET", "ann:SECRET\u2100"])
    def test_an_unusable_proxy_address_is_not_shown(self, login, caplog, capfd, monkeypatch):
        monkeypatch.setattr("socket.create_connection", _failing_probe)
        monkeypatch.setenv("HTTPS_PROXY", f"http://{login}@proxy.example:3128")
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        kept = _scanner_mod._drop_unreachable_registry_packs(list(self.CONFIGS))
        assert kept == list(self.CONFIGS)
        shown = caplog.text + "".join(capfd.readouterr())
        assert "percent-encoded" in shown
        assert "SECRET" not in shown and "ann:" not in shown

    def test_local_only_configs_skip_probe(self, monkeypatch):
        def _boom(*_a, **_k):
            raise AssertionError("probe must not run for local configs")

        monkeypatch.setattr("socket.create_connection", _boom)
        local = [("category_crypto", "/repo/rules/crypto")]
        assert _scanner_mod._drop_unreachable_registry_packs(
            list(local),
        ) == local


# ---------------------------------------------------------------------------
# Single-file policy groups (rules entry is a file, not a directory)
# ---------------------------------------------------------------------------


class TestSingleFileRulesEntry:
    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_rule_file_dispatches_with_stem_category(self, mock_single, tmp_path):
        rule_file = tmp_path / "ssrf.yaml"
        rule_file.write_text("rules: []\n")
        semgrep_scan_parallel(
            tmp_path, [str(rule_file)], tmp_path, timeout=10,
        )
        called = {c.args[0]: c.args[1] for c in mock_single.call_args_list}
        assert "category_ssrf" in called
        assert called["category_ssrf"] == str(rule_file)

    @patch.object(_scanner_mod, "run_single_semgrep", side_effect=_stub_run_single)
    def test_rule_file_dispatches_sequential(self, mock_single, tmp_path):
        rule_file = tmp_path / "ssrf.yaml"
        rule_file.write_text("rules: []\n")
        semgrep_scan_sequential(
            tmp_path, [str(rule_file)], tmp_path, timeout=10,
        )
        called_names = [c.args[0] for c in mock_single.call_args_list]
        assert "category_ssrf" in called_names


# ---------------------------------------------------------------------------
# _append_extra_configs — shared --extra-config dedup / collision rename
# ---------------------------------------------------------------------------


class TestAppendExtraConfigs:
    def test_appends_with_extra_prefix(self):
        configs = [("category_crypto", "/repo/rules/crypto")]
        _scanner_mod._append_extra_configs(configs, ["/a/rules.yml"])
        assert ("extra_rules.yml", "/a/rules.yml") in configs

    def test_duplicate_path_dropped(self):
        configs: list = []
        _scanner_mod._append_extra_configs(
            configs, ["/a/rules.yml", "/a/rules.yml"],
        )
        assert len(configs) == 1

    def test_basename_collision_renamed(self):
        configs: list = []
        _scanner_mod._append_extra_configs(
            configs, ["/a/rules.yml", "/b/rules.yml"],
        )
        names = [n for n, _ in configs]
        assert len(configs) == 2
        assert len(set(names)) == 2  # distinct pack names

    def test_none_is_noop(self):
        configs = [("category_crypto", "/repo/rules/crypto")]
        _scanner_mod._append_extra_configs(configs, None)
        assert configs == [("category_crypto", "/repo/rules/crypto")]


# ---------------------------------------------------------------------------
# _CodeQLStageTag — must be attached to the 'raptor' logger
# ---------------------------------------------------------------------------


class TestCodeQLStageTag:
    def _emit_from_codeql_thread(self, attach_to):
        """Log one record via the 'raptor' logger from a
        codeql-stage-named thread with the filter on *attach_to*;
        return the captured message."""
        import logging
        import threading

        raptor_logger = logging.getLogger("raptor")
        records: list = []

        class _Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        cap = _Capture()
        with owned_log_handler(raptor_logger, cap), ExitStack() as cleanup:
            tag = _scanner_mod._CodeQLStageTag()
            cleanup.callback(attach_to.removeFilter, tag)
            attach_to.addFilter(tag)
            t = threading.Thread(
                target=lambda: raptor_logger.warning("db build step"),
                name="codeql-stage_0",
            )
            t.start()
            # Deadline, not a bare join: a wedged thread must FAIL
            # the test, not hang the whole suite.
            t.join(timeout=30)
            assert not t.is_alive(), "log-emitting thread hung"
        assert len(records) == 1
        return records[0]

    def test_raptor_logger_attach_tags_codeql_thread(self):
        # The wiring main() uses: filter on the 'raptor' logger.
        import logging
        msg = self._emit_from_codeql_thread(logging.getLogger("raptor"))
        assert msg.startswith("[codeql] ")

    def test_root_logger_attach_never_fired(self):
        # The pre-fix wiring: 'raptor' has propagate=False and
        # logger-level filters are not consulted cross-logger, so a
        # root-attached filter never tags anything. Documents WHY the
        # attach point matters.
        import logging
        msg = self._emit_from_codeql_thread(logging.getLogger())
        assert not msg.startswith("[codeql] ")

    def test_main_wires_filter_to_raptor_logger(self):
        # Regression pin on the attach point itself.
        src = _SCANNER_PATH.read_text(encoding="utf-8")
        assert 'logging.getLogger("raptor").addFilter(_stage_tag)' in src
        assert 'logging.getLogger("raptor").removeFilter(_stage_tag)' in src
        assert "logging.getLogger().addFilter(_stage_tag)" not in src


def test_parallel_scanner_and_runner_share_one_scope_warning(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from unittest.mock import Mock
    from packages.semgrep import runner

    class StopBeforeExecution(BaseException):
        pass

    def stop(*args, **kwargs):
        raise StopBeforeExecution

    log = Mock()
    monkeypatch.setattr(runner, "_scope_upgrade_warned", False)
    monkeypatch.setattr(runner, "is_available", lambda: True)
    monkeypatch.setattr(runner, "scope_isolation_available", lambda *args: False)
    monkeypatch.setattr(runner, "version", lambda: "1.79.0")
    monkeypatch.setattr(runner, "logger", log)
    monkeypatch.setattr(_scanner_mod, "logger", log)
    monkeypatch.setattr(_scanner_mod.semgrep_pkg, "scope_isolation_available", lambda *args: False)
    monkeypatch.setattr(_scanner_mod.semgrep_pkg, "build_cmd", stop)
    monkeypatch.setattr(runner, "build_cmd", stop)

    def invoke(index):
        with pytest.raises(StopBeforeExecution):
            if index % 2:
                _scanner_mod.run_single_semgrep(
                    f"pack-{index}", "p/example", tmp_path, tmp_path, 1,
                )
            else:
                runner.run_rule(
                    tmp_path, "p/example", json_output_path=tmp_path / f"meta-{index}.json",
                    subprocess_runner=stop,
                )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(invoke, range(32)))
    log.warning.assert_called_once()
    message, _floor = log.warning.call_args.args
    assert "--x-ignore-semgrepignore-files unavailable" in message
    assert "can hide findings" in message


@pytest.fixture(autouse=True)
def _private_discovery_patch_target(monkeypatch):
    """Resolve unittest decorators late against this test's private scanner view."""
    monkeypatch.setitem(sys.modules, "_raptor_scanner_semgrep_parallel_mock_target", _scanner_mod)
    patch_module_attribute(monkeypatch, _scanner_mod, "shutil", "which", _scanner_mod.shutil.which)


@pytest.fixture(autouse=True)
def _hermetic_runtime_probe(monkeypatch):
    """Keep the semgrep runtime probe out of these mocked tests.

    ``run_single_semgrep`` resolves the real runtime before it reaches
    the mocked ``run`` seam: ``resolve_snap_runtime`` plus
    ``scope_isolation_available``, the latter spawning a real
    ``semgrep --version`` subprocess (~5s of semgrep CLI startup) once
    per process — paid by the first test in every xdist worker that
    enters this module. Nothing here tests the probe itself (the
    scope-warning test pins its own ``scope_isolation_available``
    in-test, which overrides this fixture), so pin both answers.

    The proxy-hosts ladder is the other live escape: the registry-pack
    path calls ``proxy_hosts_for_semgrep`` → ``calibrated_profile``,
    which runs a real sandboxed calibration probe (~5s, memoised
    per-process — again paid once per xdist worker). ``_proxy_hosts``
    holds the shared ``core.sandbox.calibrated_hosts`` module object
    and resolves ``calibrated_profile`` at call time, so pinning the
    attribute here reaches the freshly exec'd per-call ``_ph``
    instance too; a None profile falls through to the static-default
    layer with no probe (the ladder's own suite pins the real thing).
    """
    monkeypatch.setattr(
        _scanner_mod.semgrep_pkg, "resolve_snap_runtime",
        lambda binary: None)
    monkeypatch.setattr(
        _scanner_mod.semgrep_pkg, "scope_isolation_available",
        lambda binary=None: True)
    monkeypatch.setattr(
        calibrated_hosts, "calibrated_profile",
        lambda *args, **kwargs: None)


def test_sequential_worker_setup_refusal_retains_sibling_results(tmp_path, monkeypatch):
    seen = []
    refused = tmp_path / 'owned-metadata.json'
    refused.mkdir()

    def worker(name, *args, **kwargs):
        seen.append(name)
        if name == 'refused':
            refused.unlink()
        report = tmp_path / f'semgrep_{name}.sarif'
        report.write_text('{"runs": []}')
        return str(report), True

    monkeypatch.setattr(_scanner_mod, 'run_single_semgrep', worker)
    paths, failures = semgrep_scan_sequential(
        tmp_path, [], tmp_path, 1,
        baseline_packs=[('first', 'first.yaml'), ('refused', 'refused.yaml'), ('last', 'last.yaml')],
    )
    assert seen == ['first', 'refused', 'last']
    assert failures == ['refused']
    assert {Path(path).name for path in paths} == {'semgrep_first.sarif', 'semgrep_last.sarif'}


@pytest.mark.parametrize('abort', [KeyboardInterrupt, _scanner_mod.SandboxSetupError])
def test_sequential_worker_abort_propagates(tmp_path, monkeypatch, abort):
    seen = []

    def worker(name, *args, **kwargs):
        seen.append(name)
        raise abort('owned abort')

    monkeypatch.setattr(_scanner_mod, 'run_single_semgrep', worker)
    with pytest.raises(abort):
        semgrep_scan_sequential(
            tmp_path, [], tmp_path, 1,
            baseline_packs=[('first', 'first.yaml'), ('last', 'last.yaml')],
        )
    assert seen == ['first']


# ---------------------------------------------------------------------------
# Abort paths must cancel still-queued pack scans
# ---------------------------------------------------------------------------


class TestParallelAbortCancelsQueued:
    """An abort escaping the parallel collection loop (the fail-loud
    SandboxSetupError re-raise, or a Ctrl-C landing in the result()
    wait) must not let still-queued pack scans start and run to
    completion during executor shutdown."""

    @pytest.mark.parametrize(
        'abort', [KeyboardInterrupt, _scanner_mod.SandboxSetupError])
    def test_abort_cancels_queued_packs(self, tmp_path, monkeypatch, abort):
        import threading

        started = threading.Event()
        go = threading.Event()
        seen: list[str] = []

        def worker(name, *args, **kwargs):
            seen.append(name)
            if name == 'aborts':
                raise abort('owned abort')
            if name == 'parks':
                # Park the single worker while the abort propagates on
                # the main thread, so the third pack is still queued
                # when the shutdown cancels it. 2s: generous against
                # scheduler stalls between the abort re-raise and the
                # cancel (microseconds of work), small enough to keep
                # the suite fast.
                started.set()
                threading.Timer(2.0, go.set).start()
                go.wait(timeout=10)
            report = tmp_path / f'semgrep_{name}.sarif'
            report.write_text('{"runs": []}')
            return str(report), True

        monkeypatch.setattr(_scanner_mod, 'run_single_semgrep', worker)
        monkeypatch.setattr(RaptorConfig, 'MAX_SEMGREP_WORKERS', 1)
        with pytest.raises(abort):
            semgrep_scan_parallel(
                tmp_path, [], tmp_path, timeout=10,
                baseline_packs=[('aborts', 'aborts.yaml'),
                                ('parks', 'parks.yaml'),
                                ('third', 'third.yaml')],
            )
        assert 'third' not in seen

    def test_executor_shutdown_cancels_queued_futures_in_source(self):
        # The executor must NOT be context-managed: __exit__ is
        # shutdown(wait=True) without cancel_futures, which dequeues
        # and fully executes every queued pack scan before the abort
        # continues.
        source = _SCANNER_PATH.read_text(encoding='utf-8')
        body = source[source.index('def semgrep_scan_parallel('):
                      source.index('def semgrep_scan_sequential(')]
        assert 'executor.shutdown(wait=True, cancel_futures=True)' in body
        assert 'with ThreadPoolExecutor' not in body


@pytest.mark.parametrize('cap,expected', [(1, 1), (2, 2), (8, 4)])
def test_native_jobs_cap_preserves_pack_cpu_share(cap, expected):
    assert _scanner_mod._semgrep_jobs_per_worker(
        n_configs=4, max_workers=4, cpu_count=16, jobs_cap=cap,
    ) == expected
