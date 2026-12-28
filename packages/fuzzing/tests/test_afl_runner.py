"""Tests for packages/fuzzing/afl_runner.py."""


import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

from core.testing.module_bindings import patch_module_attribute
from core.testing.processes import run_in_process_group as _run_memory_process


@pytest.fixture(autouse=True)
def _fake_campaign_afl_binary(monkeypatch):
    # These tests stub campaign execution; discovery must not depend on AFL++.
    monkeypatch.setattr(AFLRunner, "_check_afl_compatibility", lambda self: None)

from packages.fuzzing.afl_runner import AFLRunner


@pytest.fixture(autouse=True)
def _raptor_logger_propagates():
    """Let caplog see records from the 'raptor' logger.

    RaptorLogger sets propagate=False on logging.getLogger('raptor'),
    so records never reach root where pytest's caplog handler lives.
    """
    raptor = logging.getLogger("raptor")
    orig = raptor.propagate
    try:
        raptor.propagate = True
        yield
    finally:
        raptor.propagate = orig


class TestAFLRunnerStatsParsing(unittest.TestCase):

    def test_parse_afl_int_tolerates_stale_stats_formats(self):
        self.assertEqual(AFLRunner._parse_afl_int("56269"), 56269)
        self.assertEqual(AFLRunner._parse_afl_int("51000.00"), 51000)
        self.assertEqual(AFLRunner._parse_afl_int("100.00%"), 100)
        self.assertEqual(AFLRunner._parse_afl_int("N/A"), 0)

    def test_max_crash_execs_uses_afl_filename_metadata(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            crashes = Path(tmpdir)
            (crashes / "README.txt").write_text("ignored")
            (crashes / "id:000000,sig:11,src:000000,time:284,execs:562,op:havoc,rep:3").write_bytes(b"a")
            (crashes / "id:000001,sig:06,src:000020,time:31644,execs:56269,op:havoc,rep:6").write_bytes(b"b")

            self.assertEqual(AFLRunner._max_crash_execs(crashes), 56269)

    def test_paths_found_falls_back_to_current_afl_corpus_fields(self):
        self.assertEqual(AFLRunner._afl_paths_found({"paths_found": "3"}), 3)
        self.assertEqual(AFLRunner._afl_paths_found({"corpus_found": "7"}), 7)
        self.assertEqual(AFLRunner._afl_paths_found({"corpus_count": "8"}), 8)

    def test_sanitizer_detection_ignores_afl_weak_asan_symbol(self):
        self.assertFalse(AFLRunner._has_runtime_sanitizer("__asan_region_is_poisoned", "asan"))
        self.assertTrue(AFLRunner._has_runtime_sanitizer("__asan_init\n__asan_report_store1", "asan"))
        self.assertTrue(AFLRunner._has_runtime_sanitizer("__ubsan_handle_add_overflow", "ubsan"))


# ---------------------------------------------------------------------------
# _create_default_corpus()
# ---------------------------------------------------------------------------

class TestCreateDefaultCorpus:
    """The default-corpus path must be anchored to ``self.output_dir``,
    NOT to the current working directory.

    Regression: previously ``Path("out/corpus_default")`` was CWD-relative,
    so running ``/fuzz`` from inside a target tree planted seed files in
    ``<target>/out/corpus_default/``.
    """

    def _make_runner(self, output_dir: Path) -> AFLRunner:
        # Bypass __init__ — we don't need a real binary or AFL on PATH
        # for this unit test. Only output_dir matters for the method
        # under test.
        runner = AFLRunner.__new__(AFLRunner)
        runner.output_dir = output_dir
        # __init__ assigns seed_profile before resolving the corpus;
        # mirror that contract here.
        runner.seed_profile = "default"
        return runner

    def test_corpus_anchored_to_output_dir_not_cwd(self, tmp_path):
        # Two distinct directories: where the runner lives vs the
        # operator's CWD when they invoke /fuzz.
        output_dir = tmp_path / "fuzz_run"
        output_dir.mkdir()
        cwd = tmp_path / "operator_cwd"
        cwd.mkdir()

        # Restore the caller's directory, retaining the existing fallback
        # only when a prior test already left an unlinked CWD behind.
        try:
            safe_restore = Path.cwd()
        except FileNotFoundError:
            safe_restore = Path(__file__).resolve().parent
        try:
            os.chdir(cwd)
            runner = self._make_runner(output_dir)
            result = runner._create_default_corpus()
        finally:
            os.chdir(safe_restore)

        # Seeds land under output_dir.
        expected = output_dir / "corpus_default"
        assert result == expected
        assert expected.is_dir()
        assert (expected / "manifest.json").is_file()
        assert (expected / "seed-0006-http-get").is_file()

        # CWD is NOT polluted.
        assert not (cwd / "out").exists()
        assert not (cwd / "out" / "corpus_default").exists()

    def test_corpus_returns_absolute_path_under_output_dir(self, tmp_path):
        output_dir = tmp_path / "fuzz_run"
        output_dir.mkdir()

        runner = self._make_runner(output_dir)
        result = runner._create_default_corpus()

        # Path must be absolute and a child of output_dir (not
        # interpreted relative to CWD by some downstream consumer).
        assert result.is_absolute()
        assert output_dir in result.parents or result.parent == output_dir

    def test_ctor_seed_profile_reaches_default_corpus(self, tmp_path,
                                                      monkeypatch):
        # The default-corpus path resolves the corpus during __init__;
        # seed_profile must be assigned first or a non-default profile
        # is silently dropped (the old getattr fallback masked it).
        from packages.fuzzing import afl_runner as mod

        binary = tmp_path / "bin"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        seen = {}

        def fake_prepare(corpus_dir, profile="default"):
            seen["profile"] = profile
            return {"seed_count": 1}

        monkeypatch.setattr(mod, "prepare_builtin_seed_corpus",
                            fake_prepare)
        # Ctor plumbing only — no real AFL++ needed. Stub the
        # availability probe and command validation (the
        # test_host_mode_never_stages pattern) so the test runs on
        # hosts without afl-fuzz installed.
        patch_module_attribute(monkeypatch, mod, "shutil", "which", lambda *_a, **_k: "/usr/bin/afl-fuzz")
        monkeypatch.setattr(AFLRunner, "_validate_afl_command",
                            lambda self: None)
        AFLRunner(
            binary_path=binary,
            output_dir=tmp_path / "out",
            seed_profile="network",
        )
        assert seen["profile"] == "network"

    def test_planted_symlink_at_corpus_default_refused(self, tmp_path):
        # The default-corpus dir sits at a predictable name inside a
        # reused output dir the previous campaign's sandboxed target
        # could write; mkdir's exist_ok follows a symlink to a
        # directory, so every seed (built-in AND the emergency
        # fallback) would land in the attacker's directory.
        output_dir = tmp_path / "fuzz_run"
        output_dir.mkdir()
        attacker = tmp_path / "attacker"
        attacker.mkdir()
        (output_dir / "corpus_default").symlink_to(attacker)

        runner = self._make_runner(output_dir)
        with pytest.raises(RuntimeError,
                           match="refusing default corpus dir"):
            runner._create_default_corpus()
        assert list(attacker.iterdir()) == []
        # Plant left in place, never followed.
        assert (output_dir / "corpus_default").is_symlink()

    def test_seeds_have_expected_content(self, tmp_path):
        output_dir = tmp_path / "fuzz_run"
        output_dir.mkdir()

        runner = self._make_runner(output_dir)
        corpus = runner._create_default_corpus()

        assert (corpus / "seed-0001-text-small").read_bytes() == b"test\n"
        assert b"GET /search" in (corpus / "seed-0006-http-get").read_bytes()
        assert b"STACK:" in (corpus / "seed-0014-command-prefixes").read_bytes()
        assert (corpus / "manifest.json").is_file()


# ---------------------------------------------------------------------------
# _merge_crash_files()
# ---------------------------------------------------------------------------

class TestMergeCrashFiles:
    """Crashes found by secondary instances must reach the returned
    crashes dir.

    Regression: run_fuzzing counted crashes across all parallel
    instances but returned only ``main/crashes``, so secondary-instance
    crashes were reported in the total yet never analysed.
    """

    def _make_runner(self, output_dir: Path) -> AFLRunner:
        runner = AFLRunner.__new__(AFLRunner)
        runner.output_dir = output_dir
        # __init__ assigns seed_profile before resolving the corpus;
        # mirror that contract here.
        runner.seed_profile = "default"
        return runner

    def _plant_crash(self, output_dir: Path, instance: str, name: str,
                     payload: bytes) -> Path:
        crashes = output_dir / instance / "crashes"
        crashes.mkdir(parents=True, exist_ok=True)
        f = crashes / name
        f.write_bytes(payload)
        return f

    def test_main_only_crashes_keep_main_dir(self, tmp_path):
        runner = self._make_runner(tmp_path)
        self._plant_crash(tmp_path, "main",
                          "id:000000,sig:11,src:000000,op:havoc,rep:1", b"a")

        crash_files = runner._collect_all_crash_files()
        result = runner._merge_crash_files(crash_files)

        assert result == tmp_path / "main" / "crashes"
        assert not (tmp_path / "merged_crashes").exists()

    def test_secondary_crashes_are_merged(self, tmp_path):
        runner = self._make_runner(tmp_path)
        self._plant_crash(tmp_path, "main",
                          "id:000000,sig:11,src:000000,op:havoc,rep:1", b"a")
        # Same AFL id in a secondary — must not collide away.
        self._plant_crash(tmp_path, "secondary1",
                          "id:000000,sig:11,src:000000,op:havoc,rep:1", b"b")
        self._plant_crash(tmp_path, "secondary1",
                          "id:000001,sig:06,src:000002,op:havoc,rep:2", b"c")

        crash_files = runner._collect_all_crash_files()
        assert len(crash_files) == 3

        result = runner._merge_crash_files(crash_files)
        assert result == tmp_path / "merged_crashes"

        merged = sorted(result.iterdir())
        assert len(merged) == 3
        # CrashCollector filters on the id: prefix — every merged file
        # must keep it.
        assert all(f.name.startswith("id:") for f in merged)
        assert sorted(f.read_bytes() for f in merged) == [b"a", b"b", b"c"]

    def test_no_crashes_returns_none_when_main_dir_missing(self, tmp_path):
        # Regression: all() over the empty crash list returned a
        # nonexistent main/crashes path; CrashCollector then raised
        # FileNotFoundError on a perfectly healthy zero-crash campaign.
        runner = self._make_runner(tmp_path)
        assert runner._merge_crash_files([]) is None

    def test_no_crashes_returns_main_dir_when_it_exists(self, tmp_path):
        runner = self._make_runner(tmp_path)
        main_crashes = tmp_path / "main" / "crashes"
        main_crashes.mkdir(parents=True)
        assert runner._merge_crash_files([]) == main_crashes

    def test_planted_dangling_symlink_at_dest_is_never_followed(
        self, tmp_path,
    ):
        """merged_crashes is inside the (attacker-built) target's
        sandbox write grant: a planted DANGLING symlink at the merge
        destination passes exists() == False, and the copy fallback
        then created the symlink's target at an attacker-chosen
        path. The lstat gate skips anything occupying the name."""
        runner = self._make_runner(tmp_path)
        self._plant_crash(tmp_path, "main",
                          "id:000000,sig:11,src:000000,op:havoc,rep:1", b"a")
        self._plant_crash(tmp_path, "secondary1",
                          "id:000001,sig:06,src:000002,op:havoc,rep:2", b"b")
        merged = tmp_path / "merged_crashes"
        merged.mkdir()
        victim = tmp_path / "victim"
        planted = (
            merged
            / "id:000000,sig:11,src:000000,op:havoc,rep:1,instance:main"
        )
        planted.symlink_to(victim)

        crash_files = runner._collect_all_crash_files()
        result = runner._merge_crash_files(crash_files)

        assert result == merged
        assert not victim.exists()
        # The other crash still merged normally.
        assert (
            merged
            / "id:000001,sig:06,src:000002,op:havoc,rep:2,instance:secondary1"
        ).read_bytes() == b"b"

    def test_copy_fallback_preserves_crash_mtime(
        self, tmp_path, monkeypatch,
    ):
        # The hardlink path shares the inode, so the crash's
        # timestamps ride along for free; the exclusive-create copy
        # fallback (cross-device merge dirs) must carry them too —
        # triage orders crashes by mtime.
        runner = self._make_runner(tmp_path)
        self._plant_crash(tmp_path, "main",
                          "id:000000,sig:11,src:000000,op:havoc,rep:1", b"a")
        src = self._plant_crash(
            tmp_path, "secondary1",
            "id:000001,sig:06,src:000002,op:havoc,rep:2", b"b")
        stamp = 946684800  # 2000-01-01 — unmistakably not "now"
        os.utime(src, (stamp, stamp))

        def _no_hardlink(self, target):
            raise OSError("cross-device link")

        monkeypatch.setattr(Path, "hardlink_to", _no_hardlink)
        result = runner._merge_crash_files(
            runner._collect_all_crash_files())
        dest = (
            result
            / "id:000001,sig:06,src:000002,op:havoc,rep:2,instance:secondary1"
        )
        assert dest.read_bytes() == b"b"
        assert int(dest.stat().st_mtime) == stamp

    def test_symlinked_crash_entry_refused_at_enumeration(
        self, tmp_path, caplog,
    ):
        """A target-planted ``id:… -> <host file>`` in a crashes dir
        must never enter the merge list: the merge runs unsandboxed
        and would launder the symlink's target into a REGULAR merged
        file that every downstream symlink defense accepts."""
        secret = tmp_path / "host-secret"
        secret.write_bytes(b"PRIVATE KEY MATERIAL")
        self._plant_crash(tmp_path, "main",
                          "id:000000,sig:11,src:000000,op:havoc,rep:1", b"a")
        crashes = tmp_path / "secondary1" / "crashes"
        crashes.mkdir(parents=True)
        (crashes / "id:000042,sig:11,src:000000,op:havoc,rep:1").symlink_to(
            secret)

        runner = self._make_runner(tmp_path)
        with caplog.at_level("WARNING", logger="raptor"):
            crash_files = runner._collect_all_crash_files()

        assert [f.name.split(",")[0] for f in crash_files] == ["id:000000"]
        assert any("non-regular crash entry" in r.getMessage()
                   for r in caplog.records)

    def test_symlinked_instance_and_crashes_dirs_refused(self, tmp_path):
        """Instance dirs and their ``crashes`` dirs are themselves
        target-writable names: a symlinked directory component routes
        the whole enumeration at a foreign tree of REAL files, which
        the per-entry symlink check cannot see."""
        foreign = tmp_path / "foreign"
        (foreign / "crashes").mkdir(parents=True)
        (foreign / "crashes" / "id:000001").write_bytes(b"host data")

        out = tmp_path / "out"
        out.mkdir()
        (out / "evilinst").symlink_to(foreign)
        real_inst = out / "real"
        real_inst.mkdir()
        (real_inst / "crashes").symlink_to(foreign / "crashes")

        runner = self._make_runner(out)
        assert runner._collect_all_crash_files() == []

    def test_symlinked_source_refused_at_merge_leg(self, tmp_path, caplog):
        """TOCTOU leg: an entry swapped to a symlink AFTER enumeration
        must be refused by the merge's fd-honest open, never read
        through by name."""
        secret = tmp_path / "host-secret"
        secret.write_bytes(b"PRIVATE KEY MATERIAL")
        real = self._plant_crash(
            tmp_path, "secondary1",
            "id:000001,sig:06,src:000002,op:havoc,rep:2", b"b")
        planted = tmp_path / "secondary2" / "crashes"
        planted.mkdir(parents=True)
        link = planted / "id:000042,sig:11,src:000000,op:havoc,rep:1"
        link.symlink_to(secret)

        runner = self._make_runner(tmp_path)
        with caplog.at_level("WARNING", logger="raptor"):
            # Simulates the post-enumeration swap by handing the merge
            # the symlink directly.
            merged = runner._merge_crash_files([real, link])

        assert merged == tmp_path / "merged_crashes"
        contents = [f.read_bytes() for f in merged.iterdir()]
        assert contents == [b"b"]
        assert b"PRIVATE KEY MATERIAL" not in b"".join(contents)
        assert any("non-regular crash source" in r.getMessage()
                   for r in caplog.records)

    def test_fifo_source_skipped_without_blocking(self, tmp_path):
        """A planted FIFO at an ``id:`` name must not wedge the
        unsandboxed merge (a by-name open blocks until a writer
        appears); the non-blocking fd-honest open refuses it."""
        real = self._plant_crash(
            tmp_path, "secondary1",
            "id:000001,sig:06,src:000002,op:havoc,rep:2", b"b")
        fifo_dir = tmp_path / "secondary2" / "crashes"
        fifo_dir.mkdir(parents=True)
        fifo = fifo_dir / "id:000042,sig:11,src:000000,op:havoc,rep:1"
        os.mkfifo(fifo)

        runner = self._make_runner(tmp_path)
        merged = runner._merge_crash_files([real, fifo])

        assert [f.read_bytes() for f in merged.iterdir()] == [b"b"]

    def test_merge_is_idempotent(self, tmp_path):
        runner = self._make_runner(tmp_path)
        self._plant_crash(tmp_path, "main",
                          "id:000000,sig:11,src:000000,op:havoc,rep:1", b"a")
        self._plant_crash(tmp_path, "secondary1",
                          "id:000001,sig:06,src:000002,op:havoc,rep:2", b"b")

        crash_files = runner._collect_all_crash_files()
        first = runner._merge_crash_files(crash_files)
        second = runner._merge_crash_files(crash_files)

        assert first == second
        assert len(list(second.iterdir())) == 2


# ---------------------------------------------------------------------------
# run_fuzzing() — sandboxed campaign
# ---------------------------------------------------------------------------

class TestSandboxedCampaign:
    """The afl-fuzz campaign executes the untrusted target, so it must
    run under ``core.sandbox.run`` (network deny, Landlock writes
    confined to the output dir) — never a plain ``subprocess.Popen``.

    Regression: the campaign historically ran unsandboxed while
    afl-showmap and the libFuzzer runner were already sandboxed.
    """

    @staticmethod
    def _make_runner(tmp_path: Path) -> AFLRunner:
        binary = tmp_path / "target"
        binary.write_bytes(b"\x7fELF-not-really")
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        (corpus / "seed0").write_bytes(b"A")

        runner = AFLRunner.__new__(AFLRunner)
        runner.binary = binary
        runner.corpus_dir = corpus
        runner.output_dir = tmp_path / "afl_out"
        runner.dict_path = None
        runner.input_mode = "stdin"
        runner.check_sanitizers = False
        runner.recompile_guide = False
        runner.use_showmap = False
        runner.extra_afl_flags = []
        runner.cmplog_binary = None
        runner.power_schedule = "fast"
        runner.use_laf_intel = True
        runner.deterministic = False
        runner.custom_mutator = None
        runner.seed_profile = "default"
        runner.telemetry = None
        runner.afl_fuzz = "/usr/bin/afl-fuzz"
        runner.sandbox_rootfs = None
        runner.binary_in_rootfs = None
        runner.cmplog_in_rootfs = None
        runner._resolved_binary_mode = None
        return runner

    @staticmethod
    def _instrumented(monkeypatch):
        from core.binary.inspect import InspectResult
        from packages.fuzzing import afl_runner as mod

        def fake_inspect(tool, args, binary, **kwargs):
            return InspectResult(returncode=0, stdout="__AFL_SHM_ID")

        monkeypatch.setattr(mod, "_inspect_binary", fake_inspect)

    def test_campaign_routed_through_sandbox(self, tmp_path, monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod

        self._instrumented(monkeypatch)
        calls = []

        def fake_sandbox_run(cmd, **kwargs):
            calls.append((list(cmd), dict(kwargs)))
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)

        def popen_tripwire(*args, **kwargs):
            raise AssertionError(
                "afl-fuzz must not run via plain subprocess.Popen"
            )

        patch_module_attribute(monkeypatch, mod, 'subprocess', "Popen", popen_tripwire)

        runner = self._make_runner(tmp_path)
        crashes, _crashes_dir = runner.run_fuzzing(duration=0, parallel_jobs=2)

        assert crashes == 0
        assert len(calls) == 2
        for cmd, kwargs in calls:
            # AFL's own settings are bound in argv ahead of the tool.
            assert cmd[:2] == ["/bin/sh", "-c"]
            assert Path(cmd[cmd.index("--") + 1]).name == "afl-fuzz"
            assert "AFL_NO_AFFINITY=1" in cmd[:cmd.index("--")]
            assert kwargs["private_sysv_shm"] is (sys.platform == "linux")
            assert kwargs["block_network"] is True
            assert kwargs["target"] == str(runner.output_dir)
            assert kwargs["output"] == str(runner.output_dir)
            assert str(runner.binary.parent) in kwargs["readable_paths"]
            assert str(runner.corpus_dir) in kwargs["readable_paths"]
            # afl-fuzz must be self-terminating: the sandbox call blocks.
            v_idx = cmd.index("-V")
            assert cmd[v_idx + 1] == "0"
            assert kwargs["timeout"] >= 300

        # Instances start on supervising threads, so the mock's append
        # order is nondeterministic — identify each command by its role
        # flag instead of by position.
        main_cmds = [c for c, _ in calls if "-M" in c]
        secondary_cmds = [c for c, _ in calls if "-S" in c]
        assert len(main_cmds) == 1 and "main" in main_cmds[0]
        assert len(secondary_cmds) == 1 and "secondary1" in secondary_cmds[0]

    def test_secondaries_read_corpus_not_resume_stdin(self, tmp_path,
                                                      monkeypatch):
        # AFL++ '-i -' is in-place RESUME of an existing -o dir and
        # FATALs on a fresh campaign ("Resume attempted but old output
        # directory not found"), so secondaries launched with '-i -'
        # died at startup and every --parallel N>1 run silently
        # degraded to the single main instance. Every instance must
        # read the real corpus dir.
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod

        self._instrumented(monkeypatch)
        calls = []

        def fake_sandbox_run(cmd, **kwargs):
            calls.append(list(cmd))
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)

        runner = self._make_runner(tmp_path)
        runner.run_fuzzing(duration=0, parallel_jobs=3)

        assert len(calls) == 3
        secondary_cmds = [c for c in calls if "-S" in c]
        main_cmds = [c for c in calls if "-M" in c]
        assert len(secondary_cmds) == 2 and len(main_cmds) == 1
        for cmd in calls:
            i_idx = cmd.index("-i")
            # Negative direction: never the startup-aborting resume arg.
            assert cmd[i_idx + 1] != "-"
            # Positive direction: the actual corpus dir.
            assert cmd[i_idx + 1] == str(runner.corpus_dir)

    def test_sandbox_setup_error_fails_loud(self, tmp_path, monkeypatch):
        from core.sandbox import SandboxSetupError
        from packages.fuzzing import afl_runner as mod

        self._instrumented(monkeypatch)

        def raising_run(cmd, **kwargs):
            raise SandboxSetupError("isolation unavailable")

        monkeypatch.setattr(mod, "_sandbox_run", raising_run)

        runner = self._make_runner(tmp_path)
        with pytest.raises(SandboxSetupError):
            runner.run_fuzzing(duration=0, parallel_jobs=1)


if __name__ == "__main__":
    unittest.main()


class TestUntrustedOutputHygiene:
    """Instance log tails and fuzzer_stats live in target-writable
    space and are relayed to the operator's terminal — escape
    sequences must be stripped at the read boundary."""

    def test_tail_file_strips_escapes(self, tmp_path):
        log = tmp_path / "stderr.log"
        log.write_bytes(b"\x1b]0;owned\x07PROGRAM ABORT\x1b[2Jhidden")
        tail = AFLRunner._tail_file(log)
        assert "\x1b" not in tail
        assert "PROGRAM ABORT" in tail

    def test_get_stats_strips_escapes(self, tmp_path):
        runner = AFLRunner.__new__(AFLRunner)
        runner.output_dir = tmp_path
        stats_dir = tmp_path / "main"
        stats_dir.mkdir(parents=True)
        (stats_dir / "fuzzer_stats").write_text(
            "execs_done   : 123\nbanner : \x1b[31mowned\x1b[0m\n",
            encoding="utf-8",
        )
        stats = runner.get_stats()
        # Numeric consumers unaffected...
        assert stats["execs_done"] == "123"
        # ...and no escape bytes survive to the log sinks.
        assert "\x1b" not in stats["banner"]


class TestRootfsMode:
    """S5.5 env-built campaigns: afl-fuzz and the target come from the
    exported AFL++ image rootfs; the sandbox call gains rootfs=."""

    @staticmethod
    def _rootfs(tmp_path: Path) -> Path:
        rootfs = tmp_path / "afl-rootfs"
        (rootfs / "usr/local/bin").mkdir(parents=True)
        (rootfs / "usr/local/bin/afl-fuzz").write_bytes(b"\x7fELF")
        (rootfs / "src").mkdir(parents=True)
        binary = rootfs / "src/app"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 12)
        binary.chmod(0o755)
        return rootfs

    def _make(self, tmp_path: Path, monkeypatch) -> AFLRunner:
        from packages.fuzzing import afl_runner as mod
        rootfs = self._rootfs(tmp_path)
        # Prove the host toolchain is NOT consulted in rootfs mode.
        patch_module_attribute(monkeypatch, mod, "shutil", "which", lambda *_a, **_k: None)
        return AFLRunner(
            binary_path=rootfs / "src/app",
            corpus_dir=tmp_path / "corpus",
            output_dir=tmp_path / "out",
            sandbox_rootfs=rootfs,
            binary_in_rootfs="/src/app",
            afl_fuzz_path="/usr/local/bin/afl-fuzz",
        )

    def test_constructor_skips_host_afl(self, tmp_path, monkeypatch):
        (tmp_path / "corpus").mkdir()
        runner = self._make(tmp_path, monkeypatch)
        assert runner.afl_fuzz == "/usr/local/bin/afl-fuzz"
        assert runner.sandbox_rootfs == tmp_path / "afl-rootfs"

    def test_command_targets_in_rootfs_binary(self, tmp_path, monkeypatch):
        (tmp_path / "corpus").mkdir()
        runner = self._make(tmp_path, monkeypatch)
        cmd = runner._build_afl_command(
            instance_name="main", is_main=True, timeout_ms=1000)
        assert cmd[-1] == "/src/app"
        assert not any(str(tmp_path) in c for c in cmd[cmd.index("--"):])

    def test_missing_rootfs_dir_refuses(self, tmp_path):
        rootfs = self._rootfs(tmp_path)
        import pytest as _pytest
        with _pytest.raises(FileNotFoundError, match="rootfs"):
            AFLRunner(
                binary_path=rootfs / "src/app",
                corpus_dir=tmp_path,
                output_dir=tmp_path / "out",
                sandbox_rootfs=tmp_path / "nope",
                binary_in_rootfs="/src/app",
            )

    def test_instance_passes_rootfs_to_sandbox(self, tmp_path, monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        seen = {}

        def fake_run(cmd, **kwargs):
            seen.update(kwargs)
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_run)
        inst = mod._SandboxedAFLInstance(
            name="main", cmd=["afl-fuzz"], env={},
            stdout_path=tmp_path / "o.log", stderr_path=tmp_path / "e.log",
            output_dir=tmp_path, readable_paths=[], timeout_s=5,
            rootfs=tmp_path / "afl-rootfs",
        )
        inst._run()
        assert seen["rootfs"] == str(tmp_path / "afl-rootfs")
        assert seen["block_network"] is True

    def test_host_mode_instance_omits_rootfs(self, tmp_path, monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        seen = {}

        def fake_run(cmd, **kwargs):
            seen.update(kwargs)
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_run)
        inst = mod._SandboxedAFLInstance(
            name="main", cmd=["afl-fuzz"], env={},
            stdout_path=tmp_path / "o.log", stderr_path=tmp_path / "e.log",
            output_dir=tmp_path, readable_paths=[], timeout_s=5,
        )
        inst._run()
        assert "rootfs" not in seen


class TestRootfsCorpusStaging:
    """Rootfs-mode campaigns can only see the output bind — corpus and
    dictionary at arbitrary host paths must be staged under output_dir
    (regression: afl-fuzz died with 'Unable to open <corpus>')."""

    def _runner(self, tmp_path, monkeypatch, **kw):
        from packages.fuzzing import afl_runner as mod
        rootfs = TestRootfsMode._rootfs(tmp_path)
        patch_module_attribute(monkeypatch, mod, "shutil", "which", lambda *_a, **_k: None)
        return AFLRunner(
            binary_path=rootfs / "src/app",
            output_dir=tmp_path / "out",
            sandbox_rootfs=rootfs,
            binary_in_rootfs="/src/app",
            **kw,
        )

    def test_external_corpus_is_staged(self, tmp_path, monkeypatch):
        ext = tmp_path / "elsewhere" / "corpus"
        ext.mkdir(parents=True)
        (ext / "seed0").write_bytes(b"A")
        runner = self._runner(tmp_path, monkeypatch, corpus_dir=ext)
        assert runner.corpus_dir == tmp_path / "out" / "corpus-staged"
        assert (runner.corpus_dir / "seed0").read_bytes() == b"A"

    def test_corpus_already_under_output_not_copied(self, tmp_path,
                                                    monkeypatch):
        inside = tmp_path / "out" / "seeds"
        inside.mkdir(parents=True)
        (inside / "seed0").write_bytes(b"A")
        runner = self._runner(tmp_path, monkeypatch, corpus_dir=inside)
        assert runner.corpus_dir == inside

    def test_external_dict_is_staged(self, tmp_path, monkeypatch):
        ext = tmp_path / "elsewhere" / "corpus"
        ext.mkdir(parents=True)
        (ext / "seed0").write_bytes(b"A")
        d = tmp_path / "elsewhere" / "fuzz.dict"
        d.write_text('kw="RAP"\n')
        runner = self._runner(tmp_path, monkeypatch,
                              corpus_dir=ext, dict_path=d)
        assert runner.dict_path == (
            tmp_path / "out" / "dict-staged" / "fuzz.dict")
        assert runner.dict_path.read_text() == 'kw="RAP"\n'

    def test_host_mode_never_stages(self, tmp_path, monkeypatch):
        from packages.fuzzing import afl_runner as mod
        binary = tmp_path / "target"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        ext = tmp_path / "elsewhere" / "corpus"
        ext.mkdir(parents=True)
        patch_module_attribute(monkeypatch, mod, "shutil", "which", lambda *_a, **_k: "/usr/bin/afl-fuzz")
        monkeypatch.setattr(AFLRunner, "_validate_afl_command",
                            lambda self: None)
        runner = AFLRunner(binary_path=binary, corpus_dir=ext,
                           output_dir=tmp_path / "out")
        assert runner.corpus_dir == ext


class TestRootfsStagingHardening:
    """Adversarial-review fixes: hostile symlink seeds, stale staging
    dirs, and unsupported host-path params in rootfs mode."""

    def test_symlink_seeds_are_skipped_not_dereferenced(self, tmp_path,
                                                        monkeypatch):
        secret = tmp_path / "host-secret"
        secret.write_text("HOSTSECRET")
        ext = tmp_path / "corpus"
        ext.mkdir()
        (ext / "seed0").write_bytes(b"A")
        (ext / "evil").symlink_to(secret)
        runner = TestRootfsCorpusStaging()._runner(
            tmp_path, monkeypatch, corpus_dir=ext)
        staged = sorted(p.name for p in runner.corpus_dir.iterdir())
        assert staged == ["seed0"]

    def test_subdirectories_are_skipped(self, tmp_path, monkeypatch):
        ext = tmp_path / "corpus"
        (ext / "sub").mkdir(parents=True)
        (ext / "sub" / "nested").write_bytes(b"B")
        (ext / "seed0").write_bytes(b"A")
        runner = TestRootfsCorpusStaging()._runner(
            tmp_path, monkeypatch, corpus_dir=ext)
        assert [p.name for p in runner.corpus_dir.iterdir()] == ["seed0"]

    def test_stale_staged_seeds_cleared_between_runs(self, tmp_path,
                                                     monkeypatch):
        stale = tmp_path / "out" / "corpus-staged"
        stale.mkdir(parents=True)
        (stale / "old-seed").write_bytes(b"STALE")
        ext = tmp_path / "corpus"
        ext.mkdir()
        (ext / "seed0").write_bytes(b"A")
        runner = TestRootfsCorpusStaging()._runner(
            tmp_path, monkeypatch, corpus_dir=ext)
        assert [p.name for p in runner.corpus_dir.iterdir()] == ["seed0"]

    def test_ancestor_corpus_does_not_recurse(self, tmp_path, monkeypatch):
        # corpus dir is an ancestor of output_dir: the flat copy takes
        # only its top-level regular files, no self-recursion.
        ext = tmp_path  # output_dir tmp_path/out is inside it
        (ext / "seed0").write_bytes(b"A")
        runner = TestRootfsCorpusStaging()._runner(
            tmp_path, monkeypatch, corpus_dir=ext)
        names = [p.name for p in runner.corpus_dir.iterdir()]
        assert "seed0" in names
        assert "corpus-staged" not in names

    def test_cmplog_refused_in_rootfs_mode(self, tmp_path, monkeypatch):
        from packages.fuzzing import afl_runner as mod
        rootfs = TestRootfsMode._rootfs(tmp_path)
        cmplog = tmp_path / "cmplog-bin"
        cmplog.write_bytes(b"\x7fELF")
        patch_module_attribute(monkeypatch, mod, "shutil", "which", lambda *_a, **_k: None)
        import pytest as _pytest
        with _pytest.raises(ValueError, match="cmplog"):
            AFLRunner(
                binary_path=rootfs / "src/app",
                output_dir=tmp_path / "out",
                sandbox_rootfs=rootfs,
                binary_in_rootfs="/src/app",
                cmplog_binary=cmplog,
            )


class TestCampaignFailureVerdict:
    """A campaign whose every instance died without a clean exit and
    found nothing must not read as a clean no-findings result."""

    def _run(self, tmp_path, monkeypatch, returncode, plant_crash=False):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        TestSandboxedCampaign._instrumented(monkeypatch)

        def fake_sandbox_run(cmd, **kwargs):
            return sp.CompletedProcess(cmd, returncode,
                                       stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)
        runner = TestSandboxedCampaign._make_runner(tmp_path)
        runner.campaign_failed = False
        if plant_crash:
            crashes = runner.output_dir / "main" / "crashes"
            crashes.mkdir(parents=True)
            (crashes / "id:000000,sig:11").write_bytes(b"x")
        runner.run_fuzzing(duration=0, parallel_jobs=1)
        return runner

    def test_all_instances_dead_no_crashes_is_failed(self, tmp_path,
                                                     monkeypatch):
        runner = self._run(tmp_path, monkeypatch, returncode=1)
        assert runner.campaign_failed is True

    def test_clean_exit_is_not_failed(self, tmp_path, monkeypatch):
        runner = self._run(tmp_path, monkeypatch, returncode=0)
        assert runner.campaign_failed is False

    def test_crashes_override_dirty_exits(self, tmp_path, monkeypatch):
        runner = self._run(tmp_path, monkeypatch, returncode=1,
                           plant_crash=True)
        assert runner.campaign_failed is False


class TestCampaignEnvHygiene:
    def test_identity_vars_stripped_from_campaign_env(self, tmp_path,
                                                      monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        TestSandboxedCampaign._instrumented(monkeypatch)
        seen_envs = []

        def fake_sandbox_run(cmd, **kwargs):
            seen_envs.append(dict(kwargs.get("env") or {}))
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)
        for var in ("USER", "HOSTNAME", "LOGNAME", "PWD"):
            monkeypatch.setenv(var, "leak-probe")
        runner = TestSandboxedCampaign._make_runner(tmp_path)
        runner.campaign_failed = False
        runner.run_fuzzing(duration=0, parallel_jobs=1)
        assert seen_envs
        for env in seen_envs:
            for var in ("USER", "LOGNAME", "HOSTNAME", "PWD", "OLDPWD",
                        "RAPTOR_DIR", "RAPTOR_OUT_DIR",
                        "_RAPTOR_TRUSTED", "CLAUDECODE"):
                assert var not in env
            assert env.get("AFL_SKIP_CPUFREQ") == "1"


class TestCampaignEnvHygieneCompletion:
    """Follow-up leak closure: XDG_* dropped, HOME neutralised, PATH
    scrubbed of /home components, persona overlay on the campaign."""

    def _campaign_kwargs(self, tmp_path, monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        TestSandboxedCampaign._instrumented(monkeypatch)
        seen = {}

        def fake_sandbox_run(cmd, **kwargs):
            seen.update(kwargs)
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)
        monkeypatch.setenv("XDG_CACHE_HOME", "/home/someone/.cache")
        monkeypatch.setenv("HOME", "/home/someone")
        monkeypatch.setenv(
            "PATH", "/home/someone/bin:/usr/local/bin:/usr/bin")
        runner = TestSandboxedCampaign._make_runner(tmp_path)
        runner.campaign_failed = False
        runner.run_fuzzing(duration=0, parallel_jobs=1)
        return seen

    def test_username_bearing_vars_neutralised(self, tmp_path, monkeypatch):
        kwargs = self._campaign_kwargs(tmp_path, monkeypatch)
        env = kwargs["env"]
        assert not any(k.startswith("XDG_") for k in env)
        assert env["HOME"] == "/tmp"
        if "PATH" in env:
            assert "/home/someone/bin" not in env["PATH"]
            assert "/usr/local/bin" in env["PATH"]

    def test_campaign_gets_persona_overlay(self, tmp_path, monkeypatch):
        kwargs = self._campaign_kwargs(tmp_path, monkeypatch)
        assert kwargs["sanitise_host_fingerprint"] is True


class TestScrubIdentityEnv:
    def test_scrub_function_contract(self, monkeypatch):
        from packages.fuzzing.afl_runner import scrub_identity_env
        env = {
            "USER": "someone", "LOGNAME": "someone", "HOSTNAME": "h",
            "PWD": "/home/someone/x", "XDG_CACHE_HOME": "/home/someone/.c",
            "HOME": "/home/someone", "TERM": "xterm",
            "PATH": "/home/someone/bin:/usr/bin",
            "RAPTOR_DIR": "/r", "CLAUDECODE": "1",
        }
        out = scrub_identity_env(env)
        assert out is env  # in-place contract
        assert "someone" not in " ".join(f"{k}={v}" for k, v in env.items())
        assert env["HOME"] == "/tmp"
        assert env["PATH"] == "/usr/bin"
        assert env["TERM"] == "xterm"  # non-identity vars untouched

    def test_showmap_env_is_scrubbed(self, tmp_path, monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        seen = {}

        def fake_sandbox_run(cmd, **kwargs):
            seen.update(kwargs)
            return sp.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)
        monkeypatch.setenv("USER", "someone")
        runner = TestSandboxedCampaign._make_runner(tmp_path)
        runner.use_showmap = True
        runner.run_showmap()
        assert seen, "showmap did not reach the sandbox"
        assert "USER" not in seen["env"]
        assert seen["env"]["HOME"] == "/tmp"


class TestNoAffinity:
    def test_campaign_skips_afl_core_binding(self, tmp_path, monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        TestSandboxedCampaign._instrumented(monkeypatch)
        seen = {}

        def fake_sandbox_run(cmd, **kwargs):
            seen.update(kwargs)
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)
        runner = TestSandboxedCampaign._make_runner(tmp_path)
        runner.campaign_failed = False
        runner.run_fuzzing(duration=0, parallel_jobs=1)
        # Private PID namespaces make AFL's free-core scan blind, so
        # every parallel instance would bind the same lowest CPU; the
        # scheduler spreads them instead.
        assert seen["env"]["AFL_NO_AFFINITY"] == "1"


class TestCmplogInRootfs:
    def test_main_instance_gets_in_rootfs_cmplog(self, tmp_path,
                                                 monkeypatch):
        from packages.fuzzing import afl_runner as mod
        rootfs = TestRootfsMode._rootfs(tmp_path)
        patch_module_attribute(monkeypatch, mod, "shutil", "which", lambda *_a, **_k: None)
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        (corpus / "seed0").write_bytes(b"A")
        runner = AFLRunner(
            binary_path=rootfs / "src/app",
            corpus_dir=corpus,
            output_dir=tmp_path / "out",
            sandbox_rootfs=rootfs,
            binary_in_rootfs="/src/app",
            cmplog_in_rootfs="/src-cmplog/app",
        )
        main_cmd = runner._build_afl_command(
            instance_name="main", is_main=True, timeout_ms=1000)
        sec_cmd = runner._build_afl_command(
            instance_name="secondary1", is_main=False, timeout_ms=1000)
        assert main_cmd[main_cmd.index("-c") + 1] == "/src-cmplog/app"
        assert "-c" not in sec_cmd

    def test_host_mode_ignores_cmplog_in_rootfs(self, tmp_path,
                                                monkeypatch):
        from packages.fuzzing import afl_runner as mod
        binary = tmp_path / "target"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        (tmp_path / "corpus").mkdir()
        patch_module_attribute(monkeypatch, mod, "shutil", "which", lambda *_a, **_k: "/usr/bin/afl-fuzz")
        monkeypatch.setattr(AFLRunner, "_validate_afl_command",
                            lambda self: None)
        runner = AFLRunner(binary_path=binary,
                           corpus_dir=tmp_path / "corpus",
                           output_dir=tmp_path / "out",
                           cmplog_in_rootfs="/src-cmplog/app")
        assert runner.cmplog_in_rootfs is None


# ---------------------------------------------------------------------------
# run_showmap() — batch-mode coverage
# ---------------------------------------------------------------------------

class TestShowmapCoverage:
    """afl-showmap only supports ``@@`` substitution in ``-i`` batch
    mode (single-run mode hard-aborts on it), reads no env var naming
    an input file, and prints its coverage summary as a banner — the
    runner must build a batch-mode command and parse what the tool
    actually emits."""

    _BANNER = ("[+] A coverage of 123 edges were achieved out of "
               "65536 existing (0.19%) with 42 input files.")

    def _runner(self, tmp_path: Path, input_mode: str = "file") -> AFLRunner:
        # Bypass __init__: no AFL toolchain needed to exercise command
        # construction and output parsing.
        runner = AFLRunner.__new__(AFLRunner)
        runner.output_dir = tmp_path / "out"
        runner.output_dir.mkdir(parents=True, exist_ok=True)
        runner.corpus_dir = tmp_path / "corpus"
        runner.corpus_dir.mkdir(parents=True, exist_ok=True)
        (runner.corpus_dir / "seed0").write_bytes(b"A")
        runner.binary = tmp_path / "bin" / "app"
        runner.binary.parent.mkdir(parents=True, exist_ok=True)
        runner.binary.write_bytes(b"\x7fELF")
        runner.afl_fuzz = "afl-fuzz"
        runner.sandbox_rootfs = None
        runner.binary_in_rootfs = None
        runner.input_mode = input_mode
        runner._resolved_binary_mode = None
        return runner

    def _capture_cmd(self, monkeypatch, stderr: str = "", rc: int = 0) -> dict:
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        seen: dict = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen.update(kwargs)
            # Console streams are file-redirected (bounded tail read),
            # not PIPE-captured — emit the banner like the tool would.
            err_fh = kwargs.get("stderr")
            if err_fh is not None and hasattr(err_fh, "write"):
                err_fh.write(stderr.encode())
            return sp.CompletedProcess(cmd, rc)

        monkeypatch.setattr(mod, "_sandbox_run", fake_run)
        return seen

    def test_file_mode_uses_batch_input_never_bare_at_file(
            self, tmp_path, monkeypatch):
        runner = self._runner(tmp_path, input_mode="file")
        seen = self._capture_cmd(monkeypatch, stderr=self._BANNER)
        coverage = runner.run_showmap()
        cmd = seen["cmd"]
        # Batch mode: -i <inputs> -C -o <map file>; @@ only AFTER --.
        assert "-i" in cmd and "-C" in cmd
        assert cmd[cmd.index("-i") + 1] == str(runner.corpus_dir)
        assert cmd[cmd.index("-o") + 1] != "/dev/null"
        assert cmd[-1] == "@@"
        assert cmd.index("--") < cmd.index("@@")
        assert coverage["edges_covered"] == "123"
        assert coverage["edges_total"] == "65536"
        assert coverage["coverage_percent"] == "0.19"
        assert coverage["inputs_processed"] == "42"

    def test_stdin_mode_omits_at_file(self, tmp_path, monkeypatch):
        runner = self._runner(tmp_path, input_mode="stdin")
        seen = self._capture_cmd(monkeypatch, stderr=self._BANNER)
        coverage = runner.run_showmap()
        assert "@@" not in seen["cmd"]
        assert "-i" in seen["cmd"]
        assert coverage["edges_covered"] == "123"

    def test_queue_preferred_over_seed_corpus(self, tmp_path, monkeypatch):
        runner = self._runner(tmp_path)
        queue = runner.output_dir / "main" / "queue"
        queue.mkdir(parents=True)
        (queue / "id:000000,orig:seed0").write_bytes(b"A")
        seen = self._capture_cmd(monkeypatch, stderr=self._BANNER)
        runner.run_showmap()
        assert seen["cmd"][seen["cmd"].index("-i") + 1] == str(queue)

    def test_binary_only_mode_mirrored(self, tmp_path, monkeypatch):
        runner = self._runner(tmp_path)
        runner._resolved_binary_mode = "qemu"
        seen = self._capture_cmd(monkeypatch, stderr=self._BANNER)
        runner.run_showmap()
        assert "-Q" in seen["cmd"]
        assert seen["cmd"].index("-Q") < seen["cmd"].index("--")

    def test_no_inputs_returns_empty(self, tmp_path, monkeypatch):
        runner = self._runner(tmp_path)
        for entry in runner.corpus_dir.iterdir():
            entry.unlink()
        seen = self._capture_cmd(monkeypatch)
        assert runner.run_showmap() == {}
        assert "cmd" not in seen  # never executed without inputs

    def test_failure_without_signal_returns_empty(self, tmp_path,
                                                  monkeypatch):
        runner = self._runner(tmp_path)
        self._capture_cmd(monkeypatch, stderr="PROGRAM ABORT", rc=1)
        assert runner.run_showmap() == {}

    def test_edge_map_fallback_when_banner_format_drifts(self, tmp_path):
        map_file = tmp_path / "map.txt"
        map_file.write_text("001234:1\n004567:25\n\nnot-an-edge\n")
        coverage = AFLRunner._parse_showmap_output(map_file, "no banner here")
        assert coverage == {"edges_covered": "2"}

    def test_banner_wins_over_edge_map(self, tmp_path):
        map_file = tmp_path / "map.txt"
        map_file.write_text("001234:1\n")
        coverage = AFLRunner._parse_showmap_output(map_file, self._BANNER)
        assert coverage["edges_covered"] == "123"

    def test_missing_map_and_banner_is_empty(self, tmp_path):
        coverage = AFLRunner._parse_showmap_output(
            tmp_path / "absent.txt", "PROGRAM ABORT")
        assert coverage == {}

    def test_stale_edge_map_from_prior_run_not_counted(self, tmp_path,
                                                       monkeypatch):
        # A reused output_dir holds a previous invocation's edge map;
        # a FAILED run must not fabricate coverage from it via the
        # edge-map fallback.
        runner = self._runner(tmp_path)
        stale = runner.output_dir / "showmap-edges.txt"
        stale.write_text("001234:1\n004567:2\n")
        self._capture_cmd(monkeypatch, stderr="PROGRAM ABORT", rc=1)
        assert runner.run_showmap() == {}
        assert not stale.exists()

    def test_fresh_edge_map_from_this_run_still_counted(self, tmp_path,
                                                        monkeypatch):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod
        runner = self._runner(tmp_path)
        # Stale map from a prior run must not leak into the count; the
        # map THIS run writes is what gets parsed (banner drifted away).
        (runner.output_dir / "showmap-edges.txt").write_text("000001:1\n")

        def fake_run(cmd, **kwargs):
            map_path = Path(cmd[cmd.index("-o") + 1])
            map_path.write_text("001234:1\n004567:2\n009999:3\n")
            return sp.CompletedProcess(cmd, 0, stdout="",
                                       stderr="unrecognised banner shape")

        monkeypatch.setattr(mod, "_sandbox_run", fake_run)
        assert runner.run_showmap() == {"edges_covered": "3"}


class TestStatusPathsFound:
    """The live status line must resolve the discovery count through
    the shared cross-version key list — modern AFL++ renamed
    ``paths_found`` to ``corpus_count``/``queued_paths``."""

    def test_modern_key_resolved_not_na(self):
        assert AFLRunner._status_paths_found({"corpus_count": "8"}) == 8
        assert AFLRunner._status_paths_found({"queued_paths": "5"}) == 5

    def test_legacy_key_still_resolved(self):
        assert AFLRunner._status_paths_found({"paths_found": "3"}) == 3

    def test_no_discovery_key_reads_na(self):
        assert AFLRunner._status_paths_found({"execs_done": "1"}) == "N/A"



def _run_afl_tail_memory_proof(tmp_path):
    """Measure the exact tail-reader source without consuming a caller trace."""
    from pathlib import Path
    import subprocess
    import sys

    from core.testing.standalone_cli import standalone_cli_env

    root = Path(__file__).resolve().parents[3]
    script = """\
import sys
import tracemalloc
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from pytest import MonkeyPatch
from core.testing.state_isolation import pin_user_state_dirs
from core.testing.tests._afl_tail_memory import load_memory_module
assert not tracemalloc.is_tracing()
owned = Path(sys.argv[2])
with MonkeyPatch.context() as patch:
    pin_user_state_dirs(patch, owned / "memory-child-state")
    native = load_memory_module()
    native.TestBoundedTargetWritableReads().test_tail_file_does_not_materialise_whole_file(owned)
assert not tracemalloc.is_tracing()
print("afl-tail-memory-proof-ok")
"""
    with standalone_cli_env() as env:
        result = _run_memory_process(
            [sys.executable, "-I", "-c", script, str(root), str(tmp_path)],
            timeout=30, env=env, cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "afl-tail-memory-proof-ok", result.stdout


class TestBoundedTargetWritableReads:
    """AFL output files live in target-writable space; every host-side
    reader must be byte-bounded (the libFuzzer runner's seek-tail and
    the coverage bridge's capture cap are the sibling idioms). A
    hostile target that floods its own stderr or plants a huge map /
    stats file must not OOM the analyser after the campaign."""

    def test_tail_file_does_not_materialise_whole_file(self, tmp_path):
        import tracemalloc

        if tracemalloc.is_tracing():
            _run_afl_tail_memory_proof(tmp_path)
            return

        log = tmp_path / "stderr.log"
        with log.open("wb") as f:
            f.write(b"A" * (8 * 1024 * 1024))
            f.write(b"TAIL-MARKER")
        try:
            tracemalloc.start()
            tail = AFLRunner._tail_file(log)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert tail.endswith("TAIL-MARKER")
        assert peak < 1024 * 1024, (
            f"whole file materialised for a 4 KiB tail (peak {peak} bytes)"
        )

    def test_parse_showmap_map_over_cap_skipped_with_warning(
        self, tmp_path, monkeypatch, caplog,
    ):
        import packages.fuzzing.afl_runner as ar

        monkeypatch.setattr(ar, "_MAX_SHOWMAP_MAP_BYTES", 1024)
        map_file = tmp_path / "showmap-edges.txt"
        map_file.write_text(
            "".join(f"{i:06d}:1\n" for i in range(1024)))
        # The module logs through the "raptor" logger (get_logger()
        # singleton), which configures itself from the environment
        # and may set propagate=False — caplog's root handler then
        # never sees the record and the assertion below goes
        # env-sensitive. Pin propagation for this test so capture is
        # hermetic regardless of host env.
        import logging as _logging
        monkeypatch.setattr(
            _logging.getLogger("raptor"), "propagate", True)
        with caplog.at_level("WARNING", logger="raptor"):
            coverage = AFLRunner._parse_showmap_output(map_file, "")
        assert coverage == {}
        assert any("cap" in r.getMessage() for r in caplog.records), (
            "over-cap map must be skipped loudly, not counted or read whole"
        )

    def test_parse_showmap_map_under_cap_still_counts(self, tmp_path):
        map_file = tmp_path / "showmap-edges.txt"
        map_file.write_text("000001:1\n000002:5\nnot-an-edge\n")
        coverage = AFLRunner._parse_showmap_output(map_file, "")
        assert coverage["edges_covered"] == "2"

    def test_get_stats_read_is_byte_capped(self, tmp_path, monkeypatch):
        import packages.fuzzing.afl_runner as ar

        monkeypatch.setattr(ar, "_MAX_STATS_BYTES", 1024)
        runner = AFLRunner.__new__(AFLRunner)
        runner.output_dir = tmp_path
        stats_dir = tmp_path / "main"
        stats_dir.mkdir(parents=True)
        with (stats_dir / "fuzzer_stats").open("w") as f:
            f.write("execs_done   : 123\n")
            f.write("banner : " + "x" * (4 * 1024 * 1024) + "\n")
        stats = runner.get_stats()
        assert stats["execs_done"] == "123"
        assert all(len(v) <= 1024 for v in stats.values()), (
            "a giant single line must not materialise past the cap"
        )

    def test_run_showmap_redirects_capture_to_files(
        self, tmp_path, monkeypatch,
    ):
        """The showmap subprocess inherits the (attacker-built)
        target's stderr — capture must go to files with a bounded
        tail read, never an unbounded in-memory PIPE buffer."""
        import subprocess as sp

        import packages.fuzzing.afl_runner as ar

        seen = {}

        def fake_sandbox_run(cmd, **kwargs):
            seen["kwargs"] = kwargs
            assert not kwargs.get("capture_output"), (
                "unbounded in-memory capture over target-inherited stderr"
            )
            stdout = kwargs.get("stdout")
            assert stdout is not None and hasattr(stdout, "write"), (
                "stdout must be redirected to a file"
            )
            stdout.write(
                b"A coverage of 7 edges were achieved out of 70 existing "
                b"(10.00%) with 3 input files.\n"
            )
            return sp.CompletedProcess(cmd, 0)

        monkeypatch.setattr(ar, "_sandbox_run", fake_sandbox_run)
        runner = AFLRunner.__new__(AFLRunner)
        runner.output_dir = tmp_path
        runner.corpus_dir = tmp_path / "corpus"
        runner.corpus_dir.mkdir()
        (runner.corpus_dir / "seed").write_bytes(b"s")
        runner.binary = tmp_path / "target"
        runner.binary.write_bytes(b"\x7fELF")
        runner.sandbox_rootfs = None
        runner.binary_in_rootfs = None
        runner.afl_fuzz = "afl-fuzz"
        runner.input_mode = "stdin"
        runner._resolved_binary_mode = None
        coverage = runner.run_showmap()
        assert coverage.get("edges_covered") == "7"


class TestMaxCrashExecsAllInstances:
    def test_secondary_instance_execs_reach_lower_bound(self, tmp_path):
        """Secondary crashes count in the campaign totals — their
        filename exec metadata must reach telemetry's lower bound too,
        not just main's."""
        for inst, execs in (("main", 100), ("secondary1", 56269)):
            d = tmp_path / inst / "crashes"
            d.mkdir(parents=True)
            (d / f"id:000000,sig:11,src:000000,time:1,execs:{execs},op:havoc,rep:1").write_bytes(b"a")
        assert AFLRunner._max_crash_execs_all(tmp_path) == 56269

    def test_no_crash_dirs_is_zero(self, tmp_path):
        assert AFLRunner._max_crash_execs_all(tmp_path) == 0


class TestMemoryCap:
    """Per-exec memory cap on the fuzzed target.

    Regression: campaigns ran with no ``-m`` at all while the sandbox
    rlimit default keeps RLIMIT_AS off (ASAN concession) — a buggy
    target's allocations were unbounded. The runner now defaults
    ``-m <mem_limit_mb>``; ASAN targets (which cannot take a
    virtual-address cap) get ``-m none`` plus an ASAN_OPTIONS
    hard_rss_limit_mb bound instead.

    Scope of every test here: they pin the PLUMBING — flag emission
    and env contents for the common, non-adversarial runaway-
    allocation case — not adversarial enforcement. A hostile target
    can steer the strings probe, and ASAN's hard_rss_limit_mb rides a
    runtime thread that does not survive the forkserver fork(); the
    detection-independent backstop is the sandbox (see
    _detect_target_asan's docstring).
    """

    # -- default pin, two directions -------------------------------

    def test_default_not_below_floor(self):
        """Too LOW: legitimately large targets (image/video decoders,
        template-heavy parsers) die as false OOM crashes at
        calibration."""
        assert AFLRunner.mem_limit_mb >= 2048

    def test_default_not_above_ceiling(self):
        """Too HIGH: the cap stops bounding confined-code memory and
        drifts from the libFuzzer-family runners' rss_limit_mb=2048
        (the deliberate cross-engine default)."""
        assert AFLRunner.mem_limit_mb <= 2048

    # -- command-line emission --------------------------------------

    @staticmethod
    def _runner(tmp_path: Path) -> AFLRunner:
        return TestSandboxedCampaign._make_runner(tmp_path)

    def _cmd(self, runner: AFLRunner) -> list[str]:
        return runner._build_afl_command(
            instance_name="main", is_main=True, timeout_ms=1000)

    def test_default_cap_on_command_line(self, tmp_path):
        runner = self._runner(tmp_path)
        cmd = self._cmd(runner)
        m_idx = cmd.index("-m")
        assert cmd[m_idx + 1] == "2048"
        assert m_idx < cmd.index("--")

    def test_asan_target_gets_m_none(self, tmp_path):
        runner = self._runner(tmp_path)
        runner._target_has_asan = True
        cmd = self._cmd(runner)
        assert cmd[cmd.index("-m") + 1] == "none"

    def test_operator_extra_flag_wins_last(self, tmp_path):
        """afl-fuzz getopt takes the LAST occurrence: an operator -m
        in extra_afl_flags must come after the default."""
        runner = self._runner(tmp_path)
        runner.extra_afl_flags = ["-m", "none"]
        cmd = self._cmd(runner)
        m_positions = [i for i, tok in enumerate(cmd) if tok == "-m"]
        assert len(m_positions) == 2
        assert cmd[m_positions[-1] + 1] == "none"

    def test_zero_disables_cap(self, tmp_path):
        runner = self._runner(tmp_path)
        runner.mem_limit_mb = 0
        assert "-m" not in self._cmd(runner)

    # -- ASAN probe and env plumbing --------------------------------

    @staticmethod
    def _fake_inspect(monkeypatch, stdout: str):
        from core.binary.inspect import InspectResult
        from packages.fuzzing import afl_runner as mod

        def fake(tool, args, binary, **kwargs):
            return InspectResult(returncode=0, stdout=stdout)

        monkeypatch.setattr(mod, "_inspect_binary", fake)

    def _campaign_env_and_cmds(self, tmp_path, monkeypatch, stdout):
        import subprocess as sp

        from packages.fuzzing import afl_runner as mod

        self._fake_inspect(monkeypatch, stdout)
        calls = []

        def fake_sandbox_run(cmd, **kwargs):
            calls.append((list(cmd), dict(kwargs)))
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)
        runner = self._runner(tmp_path)
        runner.run_fuzzing(duration=0, parallel_jobs=1)
        return calls

    def test_asan_campaign_env_carries_rss_cap(self, tmp_path,
                                               monkeypatch):
        """Plumbing pin: an ASAN-classified target's campaign env
        carries the exact ASAN_OPTIONS bound (enforcement under the
        forkserver is best-effort — see class docstring)."""
        calls = self._campaign_env_and_cmds(
            tmp_path, monkeypatch, "__AFL_SHM_ID __asan_init")
        assert len(calls) == 1
        cmd, kwargs = calls[0]
        assert cmd[cmd.index("-m") + 1] == "none"
        assert kwargs["env"]["ASAN_OPTIONS"] == (
            "abort_on_error=1:symbolize=0:detect_leaks=0:hard_rss_limit_mb=2048")

    def test_plain_campaign_gets_rlimit_cap_no_asan_options(
            self, tmp_path, monkeypatch):
        """Plumbing pin: the plain (non-ASAN) path takes the
        RLIMIT_AS -m with no ASAN_OPTIONS injection."""
        calls = self._campaign_env_and_cmds(
            tmp_path, monkeypatch, "__AFL_SHM_ID")
        assert len(calls) == 1
        cmd, kwargs = calls[0]
        assert cmd[cmd.index("-m") + 1] == "2048"
        assert "ASAN_OPTIONS" not in kwargs["env"]

    @pytest.mark.parametrize("returncode,stdout", [
        (None, ""),          # exec failure / timeout
        (1, "__asan_init"),  # nonzero rc: distrust partial output
        (0, ""),             # clean rc but empty output
    ])
    def test_probe_miss_matrix_keeps_cap_on(self, tmp_path, monkeypatch,
                                            caplog, returncode, stdout):
        """Failure direction: every probe miss (exec failure, nonzero
        rc — even with marker-bearing partial output — or empty
        stdout) is treated as UNsanitized, LOUDLY: the cap stays on
        (calibration death for a real ASAN target beats a silently
        unbounded campaign) and the warning names the `-m none`
        escape hatch."""
        import logging

        from core.binary.inspect import InspectResult
        from packages.fuzzing import afl_runner as mod

        monkeypatch.setattr(
            mod, "_inspect_binary",
            lambda tool, args, binary, **kw: InspectResult(
                returncode=returncode, stdout=stdout))
        runner = self._runner(tmp_path)
        with caplog.at_level(logging.WARNING, logger="raptor"):
            assert runner._detect_target_asan() is False
        assert any("-m none" in rec.getMessage()
                   for rec in caplog.records)

    def test_probe_failure_campaign_still_emits_default_cap(
            self, tmp_path, monkeypatch):
        """The emergent property, not just the probe's return value:
        when the ASAN probe fails mid-campaign, the built afl-fuzz
        argv still carries the default `-m 2048` — a probe failure
        must never degrade the campaign to uncapped.

        The fake is call-sequenced because run_fuzzing runs the SAME
        strings inspection twice: instrumentation check first, ASAN
        probe second — only the second may fail here or the run
        would detour into binary-only tracer resolution (host AFL++
        probing, not hermetic)."""
        import subprocess as sp

        from core.binary.inspect import InspectResult
        from packages.fuzzing import afl_runner as mod

        seen = {"n": 0}

        def sequenced_inspect(tool, args, binary, **kwargs):
            seen["n"] += 1
            if seen["n"] == 1:  # instrumentation check succeeds
                return InspectResult(returncode=0, stdout="__AFL_SHM_ID")
            return InspectResult(returncode=None, stdout="")

        monkeypatch.setattr(mod, "_inspect_binary", sequenced_inspect)

        calls = []

        def fake_sandbox_run(cmd, **kwargs):
            calls.append((list(cmd), dict(kwargs)))
            return sp.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setattr(mod, "_sandbox_run", fake_sandbox_run)
        runner = self._runner(tmp_path)
        runner.run_fuzzing(duration=0, parallel_jobs=1)

        # Guard the sequencing assumption: the ASAN probe (2nd
        # inspection) really ran and really failed.
        assert seen["n"] >= 2
        assert len(calls) == 1
        cmd, kwargs = calls[0]
        assert cmd[cmd.index("-m") + 1] == "2048"
        assert "ASAN_OPTIONS" not in kwargs["env"]

    def test_negative_limit_rejected(self, tmp_path):
        rootfs = tmp_path / "rootfs"
        (rootfs / "src").mkdir(parents=True)
        binary = rootfs / "src/app"
        binary.write_bytes(b"\x7fELF")
        binary.chmod(0o755)
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        (corpus / "seed0").write_bytes(b"A")
        with pytest.raises(ValueError, match="mem_limit_mb"):
            AFLRunner(
                binary_path=binary,
                corpus_dir=corpus,
                output_dir=tmp_path / "out",
                sandbox_rootfs=rootfs,
                binary_in_rootfs="/src/app",
                mem_limit_mb=-1,
            )


class TestAggregateScratchCeiling:
    """RLIMIT_FSIZE is per FILE: the aggregate ceiling is the only
    bound on many-file growth of the campaign output tree."""

    def _runner(self, output_dir: Path) -> AFLRunner:
        runner = AFLRunner.__new__(AFLRunner)
        runner.output_dir = output_dir
        runner.telemetry = None
        return runner

    def test_tree_size_sums_many_files(self, tmp_path):
        (tmp_path / "queue").mkdir()
        for i in range(4):
            (tmp_path / "queue" / f"id{i}").write_bytes(b"x" * 1024)
        (tmp_path / "fuzzer_stats").write_bytes(b"y" * 512)
        assert AFLRunner._tree_size_bytes(tmp_path) == 4 * 1024 + 512

    def test_tree_size_never_follows_symlinks(self, tmp_path):
        """The tree is writable by the attacker-built target: a planted
        symlink to a huge file outside it must not count (or recurse)."""
        outside = tmp_path / "outside"
        outside.mkdir()
        big = outside / "big"
        big.write_bytes(b"z" * (256 * 1024))
        scratch = tmp_path / "scratch"
        scratch.mkdir()
        (scratch / "small").write_bytes(b"a" * 10)
        (scratch / "link").symlink_to(big)
        (scratch / "dirlink").symlink_to(outside)
        measured = AFLRunner._tree_size_bytes(scratch)
        # The symlink counts as itself (its target-path bytes), never
        # as the 256 KiB target.
        assert measured < 10 + 4096

    def test_breach_verdict_at_and_below_the_cap(self, tmp_path):
        runner = self._runner(tmp_path)
        (tmp_path / "queue").mkdir()
        for i in range(2):
            (tmp_path / "queue" / f"id{i}").write_bytes(b"x" * (1024 * 1024))
        assert runner._scratch_cap_breached(1) is True
        assert runner._scratch_cap_breached(1024) is False

    def test_zero_cap_disables_the_check(self, tmp_path):
        runner = self._runner(tmp_path)
        (tmp_path / "f").write_bytes(b"x" * (2 * 1024 * 1024))
        assert runner._scratch_cap_breached(0) is False

    def test_cap_resolution_env_override(self, monkeypatch):
        from packages.fuzzing import afl_runner as afl_module
        monkeypatch.setenv("RAPTOR_FUZZ_SCRATCH_MAX_MB", "123")
        assert AFLRunner._scratch_cap_mb() == 123
        monkeypatch.setenv("RAPTOR_FUZZ_SCRATCH_MAX_MB", "0")
        assert AFLRunner._scratch_cap_mb() == 0
        for bad in ("ten", "-5", ""):
            monkeypatch.setenv("RAPTOR_FUZZ_SCRATCH_MAX_MB", bad)
            assert (AFLRunner._scratch_cap_mb()
                    == afl_module._DEFAULT_SCRATCH_MAX_MB)
        monkeypatch.delenv("RAPTOR_FUZZ_SCRATCH_MAX_MB")
        assert (AFLRunner._scratch_cap_mb()
                == afl_module._DEFAULT_SCRATCH_MAX_MB)
