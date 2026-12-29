"""Tests for the analyzeHeadless wrapper contracts."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from core.testing.bound_settings import split_settings


class TestCreateProjectFromBinary:
    """Raw-binary project creation: sandboxed invocation shape, the
    RAPTOR-chosen project name, and the same refusal gates as the
    other headless entry points."""

    _HEADLESS = "/opt/owned-ghidra/support/analyzeHeadless"

    @staticmethod
    def _program(cmd, kwargs):
        """The JVM's limits, home and scratch folder also stand in the command."""
        settings, cmd = split_settings(cmd)
        assert {"TMPDIR", "JAVA_TOOL_OPTIONS", "GHIDRA_HEADLESS_MAXMEM"} <= settings.keys()
        assert settings.items() <= kwargs["env"].items()
        return cmd

    def _stub(self, monkeypatch, calls, returncode=0):
        import packages.ghidra.headless as headless

        def fake_run(cmd, **kwargs):
            cmd = self._program(cmd, kwargs)
            calls.append((cmd, kwargs))
            if returncode == 0:
                project_dir = Path(cmd[1])
                (project_dir / "raptor.gpr").write_text("")
                (project_dir / "raptor.rep").mkdir()
            return SimpleNamespace(
                returncode=returncode, stdout="", stderr="boom")

        monkeypatch.setattr(
            headless, "_find_headless", lambda: self._HEADLESS)
        monkeypatch.setattr("core.sandbox.run", fake_run)
        return headless

    def test_create_invokes_headless_and_returns_gpr(
            self, tmp_path, monkeypatch):
        binary = tmp_path / "firmware.bin"
        binary.write_bytes(b"\x7fELF")
        project_dir = tmp_path / "out" / "ghidra-project" / "firmware"
        calls: list = []
        headless = self._stub(monkeypatch, calls)

        gpr = headless.create_project_from_binary(binary, project_dir)

        assert gpr == project_dir / "raptor.gpr"
        assert project_dir.is_dir()  # mkdir parents happened
        cmd, kwargs = calls[0]
        assert cmd == [
            self._HEADLESS, str(project_dir), "raptor",
            "-import", str(binary.resolve()),
        ]
        # The JVM parses an attacker-supplied binary — the sandboxed,
        # network-denied invocation is a hard requirement.
        assert kwargs["block_network"] is True
        assert kwargs["restrict_reads"] is True
        assert kwargs["output"] == str(project_dir)
        assert kwargs["timeout"] == 3600

    def test_timeout_override_reaches_the_subprocess(
            self, tmp_path, monkeypatch):
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        calls: list = []
        headless = self._stub(monkeypatch, calls)
        headless.create_project_from_binary(
            binary, tmp_path / "proj", timeout=123)
        assert calls[0][1]["timeout"] == 123

    def test_hidden_path_element_refused_before_launch(
            self, tmp_path, monkeypatch):
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        calls: list = []
        headless = self._stub(monkeypatch, calls)
        with pytest.raises(headless.GhidraError, match="hidden"):
            headless.create_project_from_binary(
                binary, tmp_path / ".cache" / "fw")
        assert calls == []

    def test_preplaced_project_refused(self, tmp_path, monkeypatch):
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        project_dir = tmp_path / "proj"
        project_dir.mkdir()
        (project_dir / "raptor.gpr").write_text("pre-placed")
        calls: list = []
        headless = self._stub(monkeypatch, calls)
        # The DISTINCT type is load-bearing: callers key terminal
        # (never degrade-to-fallback) handling on it.
        with pytest.raises(headless.GhidraProjectExistsError,
                           match="already exists"):
            headless.create_project_from_binary(binary, project_dir)
        assert calls == []
        # A refusal must never delete what it refused over — the
        # debris cleanup applies only to files this create made.
        assert (project_dir / "raptor.gpr").read_text() == "pre-placed"

    def test_nonzero_exit_raises(self, tmp_path, monkeypatch):
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        calls: list = []
        headless = self._stub(monkeypatch, calls, returncode=1)
        with pytest.raises(headless.GhidraError, match="exited 1"):
            headless.create_project_from_binary(
                binary, tmp_path / "proj")

    def test_failed_create_removes_own_debris(
            self, tmp_path, monkeypatch):
        """A nonzero create exit must not strand partial project
        files for the next run's occupied-destination refusal to
        blame on the operator."""
        import packages.ghidra.headless as headless
        calls: list = []

        def fake_run(cmd, **kwargs):
            cmd = self._program(cmd, kwargs)
            calls.append(cmd)
            project_dir = Path(cmd[1])
            (project_dir / "raptor.gpr").write_text("partial")
            (project_dir / "raptor.rep").mkdir()
            (project_dir / "raptor.lock").write_text("")
            return SimpleNamespace(
                returncode=1, stdout="", stderr="analysis crashed")

        monkeypatch.setattr(
            headless, "_find_headless", lambda: self._HEADLESS)
        monkeypatch.setattr("core.sandbox.run", fake_run)
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        project_dir = tmp_path / "proj"
        with pytest.raises(headless.GhidraError, match="exited 1"):
            headless.create_project_from_binary(binary, project_dir)
        assert not (project_dir / "raptor.gpr").exists()
        assert not (project_dir / "raptor.rep").exists()
        assert not (project_dir / "raptor.lock").exists()
        # And the cleaned destination does not trip the
        # occupied-destination refusal on the retry: the retry gets
        # back to the (still failing) headless run, not a pre-launch
        # "already exists".
        with pytest.raises(headless.GhidraError, match="exited 1"):
            headless.create_project_from_binary(binary, project_dir)
        assert len(calls) == 2

    def test_symlinked_leaf_refused(self, tmp_path, monkeypatch):
        """The sandbox realpath-resolves grants: a symlinked
        destination would hand the JVM's write scope to the symlink's
        target."""
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        victim = tmp_path / "victim"
        victim.mkdir()
        link = tmp_path / "proj"
        link.symlink_to(victim)
        calls: list = []
        headless = self._stub(monkeypatch, calls)
        with pytest.raises(headless.GhidraError, match="symlink"):
            headless.create_project_from_binary(binary, link)
        assert calls == []
        assert list(victim.iterdir()) == []

    def test_symlinked_intermediate_refused(
            self, tmp_path, monkeypatch):
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "mid"
        link.symlink_to(real)
        calls: list = []
        headless = self._stub(monkeypatch, calls)
        with pytest.raises(headless.GhidraError, match="symlink"):
            headless.create_project_from_binary(
                binary, link / "proj")
        assert calls == []
        assert list(real.iterdir()) == []

    def test_project_dir_argv_is_normalized_abspath(
            self, tmp_path, monkeypatch):
        """analyzeHeadless receives the textually normalized absolute
        destination — never a raw relative or ``..``-carrying form."""
        import os
        binary = tmp_path / "fw.bin"
        binary.write_bytes(b"\x7fELF")
        calls: list = []
        headless = self._stub(monkeypatch, calls)
        messy = tmp_path / "a" / ".." / "proj"
        gpr = headless.create_project_from_binary(binary, messy)
        cmd, _kwargs = calls[0]
        expected = os.path.abspath(str(tmp_path / "proj"))
        assert cmd[1] == expected
        assert gpr == Path(expected) / "raptor.gpr"


class TestCopyPreparedContract:
    def test_standalone_refuses_existing_destination(self, tmp_path):
        import pytest
        from packages.ghidra.headless import GhidraError, import_enrichments
        gpr = tmp_path / "p.gpr"
        gpr.write_text("x")
        dst = tmp_path / "out" / "p.gpr"
        dst.parent.mkdir()
        dst.write_text("pre-placed")
        with pytest.raises(GhidraError, match="already exists"):
            import_enrichments(gpr, tmp_path / "e.json", dst)

    def test_copy_prepared_requires_copy(self, tmp_path):
        import pytest
        from packages.ghidra.headless import GhidraError, import_enrichments
        gpr = tmp_path / "p.gpr"
        gpr.write_text("x")
        dst = tmp_path / "out" / "p.gpr"
        dst.parent.mkdir()
        with pytest.raises(GhidraError, match="no working copy"):
            import_enrichments(
                gpr, tmp_path / "e.json", dst, copy_prepared=True,
            )

    def test_name_mismatch_refused(self, tmp_path):
        import pytest
        from packages.ghidra.headless import GhidraError, import_enrichments
        gpr = tmp_path / "p.gpr"
        gpr.write_text("x")
        with pytest.raises(GhidraError, match="project name"):
            import_enrichments(
                gpr, tmp_path / "e.json", tmp_path / "renamed.gpr",
            )

    def test_preplaced_rep_only_refused(self, tmp_path):
        import pytest
        from packages.ghidra.headless import GhidraError, import_enrichments
        gpr = tmp_path / "p.gpr"
        gpr.write_text("x")
        dst = tmp_path / "out"
        dst.mkdir()
        (dst / "p.rep").mkdir()
        with pytest.raises(GhidraError, match="already exists"):
            import_enrichments(gpr, tmp_path / "e.json", dst / "p.gpr")


class TestCmdLogScrubbing:
    def test_both_running_log_sites_scrub_the_argv(self):
        # The argv embeds project/program names from the hostile
        # project database; both "running:" log sites must route
        # through the terminal sanitiser (drift guard).
        import inspect

        from packages.ghidra import headless
        src = inspect.getsource(headless)
        assert 'logger.info("running: %s", " ".join(cmd))' not in src
        assert src.count('sanitise_for_terminal(" ".join(cmd)') == 2


class TestCreateFailureDiagnostics:
    """Actual create API with hermetic sandbox transport; never launches Java."""

    @pytest.mark.parametrize("stdout,stderr", [
        ("ERROR: loader primary cause", "WARNING: JVM Unsafe"),
        ("ERROR: stdout only", ""),
        ("", "ERROR: stderr only"),
        (None, None),
        ("discard-stdout" + "x" * 2100 + "\x1b[31mPRIMARY\n",
         "discard-stderr" + "y" * 600 + "\x1b[32mWARNING\r"),
    ])
    def test_nonzero_retains_bounded_escaped_streams_and_cleans_owned_project(
            self, tmp_path, monkeypatch, stdout, stderr):
        import packages.ghidra.headless as headless
        from core.security.log_sanitisation import escape_nonprintable

        binary = tmp_path / "app/owned.bin"
        binary.parent.mkdir()
        binary.write_bytes(b"\x7fELF")
        project = tmp_path / "project"
        calls = []

        def transport(cmd, **kwargs):
            calls.append((cmd, kwargs))
            (project / "raptor.gpr").write_text("partial")
            (project / "raptor.rep").mkdir()
            return SimpleNamespace(returncode=23, stdout=stdout, stderr=stderr)

        monkeypatch.setattr(headless, "_find_headless", lambda: "/opt/owned-ghidra/support/analyzeHeadless")
        monkeypatch.setattr("core.sandbox.run", transport)
        with pytest.raises(headless.GhidraError) as caught:
            headless.create_project_from_binary(binary, project, timeout=123)
        message = str(caught.value)
        assert type(caught.value) is headless.GhidraError
        assert message.startswith("analyzeHeadless -import exited 23:")
        assert "--- stderr ---\n" + (escape_nonprintable((stderr or "")[-500:]) or "(no stderr)") in message
        assert "--- stdout ---\n" + (escape_nonprintable((stdout or "")[-2000:]) or "(no stdout)") in message
        assert "discard-stdout" not in message and "discard-stderr" not in message
        assert "\x1b" not in message and "\r" not in message
        assert len(message) <= 26000
        assert not (project / "raptor.gpr").exists()
        assert not (project / "raptor.rep").exists()
        assert len(calls) == 1
        cmd, kwargs = calls[0]
        cmd = split_settings(cmd)[1]
        assert cmd == ["/opt/owned-ghidra/support/analyzeHeadless", str(project.resolve()),
                       "raptor", "-import", str(binary.resolve())]
        assert kwargs["timeout"] == 123
        assert kwargs["block_network"] is True and kwargs["restrict_reads"] is True
        assert kwargs["capture_output"] is True and kwargs["text"] is True
        assert kwargs["env_caller_filtered"] is True
        assert kwargs["target"] == str(binary.parent.resolve())
        assert kwargs["output"] == str(project.resolve())

    @pytest.mark.parametrize("failure_kind", ["timeout", "os-error", "protected"])
    def test_transport_exception_precedence_and_cleanup_unchanged(
            self, tmp_path, monkeypatch, failure_kind):
        import subprocess
        import packages.ghidra.headless as headless

        binary = tmp_path / "owned.bin"
        binary.write_bytes(b"\x7fELF")
        project = tmp_path / "project"
        failure = (subprocess.TimeoutExpired("owned-headless", 123) if failure_kind == "timeout"
                   else OSError("original launch refused") if failure_kind == "os-error"
                   else KeyboardInterrupt("original protected stop"))
        calls = []

        def transport(cmd, **kwargs):
            calls.append(cmd)
            (project / "raptor.gpr").write_text("partial")
            (project / "raptor.rep").mkdir()
            raise failure

        monkeypatch.setattr(headless, "_find_headless", lambda: "/opt/owned-ghidra/support/analyzeHeadless")
        monkeypatch.setattr("core.sandbox.run", transport)
        if failure_kind == "protected":
            with pytest.raises(KeyboardInterrupt) as caught:
                headless.create_project_from_binary(binary, project, timeout=123)
            assert caught.value is failure
        else:
            with pytest.raises(headless.GhidraError) as caught:
                headless.create_project_from_binary(binary, project, timeout=123)
            assert caught.value.__context__ is failure
            assert ("timed out after 123s" if failure_kind == "timeout" else
                    "failed to run analyzeHeadless: original launch refused") in str(caught.value)
        assert len(calls) == 1
        assert not (project / "raptor.gpr").exists()
        assert not (project / "raptor.rep").exists()


class TestJvmRootExceptionDiagnostics:
    """Pure stream formatting and hermetic failure transport; no JVM is launched."""

    def test_root_and_nested_cause_survive_a_long_taskrunner_stack(self):
        import packages.ghidra.headless as headless
        from core.security.log_sanitisation import escape_nonprintable

        root = "java.lang.Error: owned root\x1b[31m"
        cause = "Caused by: java.lang.IllegalStateException: owned cause\r"
        stdout = root + "\n" + cause + "\n" + "\tat ghidra.util.task.TaskRunner.run(TaskRunner.java:53)\n" * 200
        assert root not in stdout[-2000:] and cause not in stdout[-2000:]
        summary = headless._jvm_exception_context(stdout, "")
        assert escape_nonprintable(root) in summary
        assert escape_nonprintable(cause.rstrip("\r")) in summary
        assert "\x1b" not in summary and "\r" not in summary
        assert len(summary) <= 4140

    def test_hostile_long_lines_and_repeated_causes_stay_bounded(self):
        import packages.ghidra.headless as headless

        hostile = "java.lang.Error: " + "\x1b" * 200000
        summary = headless._jvm_exception_context(hostile, "Caused by: owned\n" * 10000)
        assert "java.lang.Error:" in summary and "\x1b" not in summary
        assert len(summary) <= 4140
        assert summary.count("Caused by: owned") <= 1
        assert headless._jvm_exception_context(None, None) == ""
        assert headless._jvm_exception_context("ordinary output", "ordinary warning") == ""

    def test_real_create_error_retains_root_and_keeps_cleanup(self, tmp_path, monkeypatch):
        import packages.ghidra.headless as headless
        from core.security.log_sanitisation import escape_nonprintable

        binary = tmp_path / "owned.bin"
        binary.write_bytes(b"\x7fELF")
        project = tmp_path / "project"
        root = "java.lang.Error: owned root\x1b[31m"
        stdout = root + "\n" + "\tat ghidra.util.task.TaskRunner.run(TaskRunner.java:53)\n" * 200
        calls = []

        def transport(cmd, **kwargs):
            calls.append((cmd, kwargs))
            (project / "raptor.gpr").write_text("partial")
            return SimpleNamespace(returncode=23, stdout=stdout, stderr="")

        monkeypatch.setattr(headless, "_find_headless", lambda: "/opt/owned-ghidra/support/analyzeHeadless")
        monkeypatch.setattr("core.sandbox.run", transport)
        # Exercise the total cap without trusting or opening a tool-supplied path.
        monkeypatch.setattr(headless, "_jvm_crash_context", lambda *args: "x" * 30000)
        with pytest.raises(headless.GhidraError) as caught:
            headless.create_project_from_binary(binary, project)
        message = str(caught.value)
        assert message.startswith("analyzeHeadless -import exited 23:")
        assert escape_nonprintable(root) in message
        assert escape_nonprintable(stdout[-2000:]) in message
        assert "\x1b" not in message
        assert len(message) <= 24576
        assert message.endswith("[analyzeHeadless diagnostics truncated at 24576 characters]")
        assert not (project / "raptor.gpr").exists()
        assert len(calls) == 1
        assert calls[0][1]["block_network"] is True
        assert calls[0][1]["restrict_reads"] is True
        assert calls[0][1]["env_caller_filtered"] is True


class TestBoundedJvmResourceDefaults:
    """Pure environment derivation: no JVM, compiler, sandbox child or target runs."""

    @pytest.mark.parametrize("gib,cpus,heap_k,cpu", [(8, 12, 2097152, 4), (4, 12, 1048576, 2), (16, 12, 4194304, 8), (8, 1, 2097152, 1)])
    def test_finite_budget_derives_heap_and_cpu(self, gib, cpus, heap_k, cpu):
        import packages.ghidra.headless as headless
        original = {'PATH': '/owned/bin'}
        result = headless._bounded_jvm_env(original, gib * 1024**3, cpus)
        assert result['GHIDRA_HEADLESS_MAXMEM'] == f'{heap_k}K'
        assert result['JAVA_TOOL_OPTIONS'] == f'-XX:ActiveProcessorCount={cpu}'
        assert original == {'PATH': '/owned/bin'}

    def test_valid_trusted_overrides_are_preserved(self):
        import packages.ghidra.headless as headless
        env = {'GHIDRA_HEADLESS_MAXMEM': '1G', 'JAVA_TOOL_OPTIONS': '-Xmx1G -XX:ActiveProcessorCount=2'}
        assert headless._bounded_jvm_env(env, 8 * 1024**3, 12) == env
        explicit = {'GHIDRA_HEADLESS_MAXMEM': '1G', 'JAVA_TOOL_OPTIONS': '-XX:ActiveProcessorCount=8'}
        assert headless._bounded_jvm_env(explicit, 8 * 1024**3, 12) == explicit
        result = headless._bounded_jvm_env({'JAVA_TOOL_OPTIONS': '-Xmx768m'}, 8 * 1024**3, 12)
        assert result['GHIDRA_HEADLESS_MAXMEM'] == '786432K'
        assert result['JAVA_TOOL_OPTIONS'].startswith('-Xmx768m ')

    @pytest.mark.parametrize("env", [
        {'GHIDRA_HEADLESS_MAXMEM': '99G'}, {'GHIDRA_HEADLESS_MAXMEM': '1G -javaagent:bad'},
        {'JAVA_TOOL_OPTIONS': '-Xmx1G -Xmx1G'}, {'GHIDRA_HEADLESS_MAXMEM': '1G', 'JAVA_TOOL_OPTIONS': '-Xmx2G'},
        {'JAVA_TOOL_OPTIONS': '-XX:ActiveProcessorCount=0'}, {'JAVA_TOOL_OPTIONS': '-XX:ActiveProcessorCount=-1'},
        {'JAVA_TOOL_OPTIONS': '-XX:ActiveProcessorCount=99'}, {'JAVA_TOOL_OPTIONS': '-XX:ActiveProcessorCount=2 -XX:ActiveProcessorCount=2'},
        {'JAVA_TOOL_OPTIONS': '-Xms3G'}, {'JAVA_TOOL_OPTIONS': "'-Xmx1G"},
        {'GHIDRA_HEADLESS_MAXMEM': '3000000'},
    ])
    def test_invalid_or_overbudget_trusted_settings_refused(self, env):
        import packages.ghidra.headless as headless
        with pytest.raises(headless.GhidraError):
            headless._bounded_jvm_env(env, 8 * 1024**3, 12)

    @pytest.mark.parametrize("budget", [0, 512 * 1024**2])
    def test_small_budget_is_not_silently_raised(self, budget):
        import packages.ghidra.headless as headless
        with pytest.raises(headless.GhidraError):
            headless._bounded_jvm_env({}, budget, 12)

    def test_ambient_injection_still_filtered_before_derivation(self, monkeypatch):
        import packages.ghidra.headless as headless
        monkeypatch.setenv('JAVA_TOOL_OPTIONS', '-javaagent:/untrusted.jar')
        monkeypatch.setenv('GHIDRA_HEADLESS_MAXMEM', '99G')
        monkeypatch.setattr(headless, '_jvm_resource_budget', lambda: (8 * 1024**3, 12))
        env = headless._safe_env()
        assert 'untrusted.jar' not in env['JAVA_TOOL_OPTIONS']
        assert env['GHIDRA_HEADLESS_MAXMEM'] == '2097152K'
        assert env['JAVA_TOOL_OPTIONS'] == '-XX:ActiveProcessorCount=4'

    def test_unlimited_memory_keeps_previous_heap_ceiling(self):
        import packages.ghidra.headless as headless
        result = headless._bounded_jvm_env({}, None, 12)
        assert result['GHIDRA_HEADLESS_MAXMEM'] == '4194304K'
        assert result['JAVA_TOOL_OPTIONS'] == '-XX:ActiveProcessorCount=12'


    def test_small_valid_initial_heap_is_preserved(self):
        import packages.ghidra.headless as headless
        result = headless._bounded_jvm_env({'JAVA_TOOL_OPTIONS': '-Xms2M'}, 8 * 1024**3, 12)
        assert result['JAVA_TOOL_OPTIONS'].startswith('-Xms2M ')

    def test_cgroup_ancestry_takes_finite_minimum_and_quota_floor(self, monkeypatch):
        import packages.ghidra.headless as headless
        values = {
            '/proc/self/cgroup': '0::/parent/child',
            '/sys/fs/cgroup/parent/child/memory.max': 'max',
            '/sys/fs/cgroup/parent/memory.max': str(2 * 1024**3),
            '/sys/fs/cgroup/memory.max': str(8 * 1024**3),
            '/sys/fs/cgroup/parent/child/cpu.max': '150000 100000',
            '/sys/fs/cgroup/parent/cpu.max': '400000 100000',
            '/sys/fs/cgroup/cpu.max': 'max 100000',
        }
        def read(path, **kwargs):
            if str(path) not in values:
                raise FileNotFoundError
            return values[str(path)]
        monkeypatch.setattr(Path, 'read_text', read)
        assert headless._inherited_jvm_cgroup_limits() == (2 * 1024**3, 1)
        values['/sys/fs/cgroup/parent/memory.max'] = 'malformed'
        values['/sys/fs/cgroup/parent/child/cpu.max'] = 'malformed'
        assert headless._inherited_jvm_cgroup_limits() == (8 * 1024**3, 4)
        values.clear()
        assert headless._inherited_jvm_cgroup_limits() == (None, None)

    def test_inherited_and_declared_limits_are_both_consumed(self, monkeypatch):
        import resource
        import packages.ghidra.headless as headless
        import core.sandbox.preexec as preexec
        import core.sandbox.job_budget as job_budget
        import core.tuning as tuning
        monkeypatch.setattr(resource, 'getrlimit', lambda which: (8 * 1024**3, 8 * 1024**3))
        monkeypatch.setattr(preexec, '_load_user_limits', lambda: {'memory_mb': 4096})
        monkeypatch.setattr(job_budget, 'load_budget', lambda raw: SimpleNamespace(controls=(('memory.max', str(2 * 1024**3)), ('cpu.max', '150000 100000'))))
        monkeypatch.setattr(tuning, '_detect_available_cpus', lambda: 12)
        monkeypatch.setattr(headless, '_inherited_jvm_cgroup_limits', lambda: (None, None))
        assert headless._jvm_resource_budget() == (2 * 1024**3, 1)
        monkeypatch.setattr(job_budget, 'load_budget', lambda raw: None)
        monkeypatch.setattr(headless, '_inherited_jvm_cgroup_limits', lambda: (1024**3, 2))
        assert headless._jvm_resource_budget() == (1024**3, 2)
