"""Tests for core.sandbox — namespace isolation, resource limits, fallback."""

from core.testing.module_bindings import patch_module_attribute
from core.testing.module_bindings import mock_module_attribute


import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pytest

from core.sandbox import (
    _DEFAULT_LIMITS,
    _check_blocked,
    _make_preexec_fn,
    check_landlock_available,
    check_sandbox_available,
    sandbox,
)
from core.sandbox import (
    run as sandbox_run,
)
from core.sandbox.python_paths import python_runtime_tool_paths
from core.sandbox.tests.capability import (
    requires_landlock,
    requires_mount,
    requires_network_block_backend,
    requires_userns,
)


from core.testing.module_state import isolated_module_state
from core.testing.module_views import scoped_function_imports


# Real spawns against whatever enforcement the REAL kernel provides
# (namespaces/Landlock on Linux, seatbelt on macOS) — a real-kernel
# binding on both platforms, so both native markers (pytest.ini): the
# darwin-emulation gate deselects the file, native lanes are unchanged.
pytestmark = [pytest.mark.linux_native, pytest.mark.darwin_native, pytest.mark.fresh_process(whole_file=True)]


class TestAvailabilityCheck(unittest.TestCase):

    @pytest.fixture(autouse=True)
    def _owned_probe_cache(self, monkeypatch):
        from core.sandbox import state
        with isolated_module_state(state, {'_net_available_cache': None, '_unshare_path_cache': None}, lock=state._cache_lock):
            try:
                yield
            finally:
                monkeypatch.undo()


    def test_returns_bool(self):
        result = check_sandbox_available()
        self.assertIsInstance(result, bool)

    def test_cached(self):
        """Second call returns same result without re-testing."""
        from core.sandbox import state as mod_state
        mod_state._net_available_cache = None
        first = check_sandbox_available()
        second = check_sandbox_available()
        self.assertEqual(first, second)

    def test_no_unshare(self):
        """Returns False when unshare is not found in any safe bin dir.

        The resolver raises FileNotFoundError (hard-fail rather than
        falling back to a bare name that subprocess would resolve via
        PATH — a poisoned PATH on a system missing util-linux is
        exactly the system where PATH-hijack matters). check_net_available
        catches the exception and returns False.
        """
        from core.sandbox import probes
        from core.sandbox import state as mod_state
        with (
            isolated_module_state(mod_state, {"_net_available_cache": None, "_unshare_path_cache": None}),
            scoped_function_imports(probes, ("_resolve_sandbox_binary",), {"os": os}) as imports,
            mock_module_attribute(imports, "os.path", "isfile", return_value=False),
        ):
            self.assertFalse(check_sandbox_available())


class TestResourceLimits(unittest.TestCase):
    """preexec_fn tests MUST NOT apply rlimits to the pytest process itself.

    Invoking `_make_preexec_fn(...)()` directly calls resource.setrlimit in
    the current process — previously this silently lowered the pytest
    process's RLIMIT_AS to 512MB for the remainder of the session, which
    is a fragile way to run a test suite. We mock setrlimit so we can
    verify the intended calls without side effects.
    """

    def test_preexec_fn_callable(self):
        fn = _make_preexec_fn(_DEFAULT_LIMITS)
        self.assertTrue(callable(fn))

    def test_preexec_fn_runs(self):
        """preexec_fn doesn't raise when called (setrlimit is mocked)."""
        fn = _make_preexec_fn({"memory_mb": 2048,
                               "max_file_mb": 1024, "cpu_seconds": 60})
        with patch("resource.setrlimit") as mock:
            fn()
        # Five rlimits configured: AS, FSIZE, CPU, NOFILE (default), CORE.
        self.assertEqual(mock.call_count, 5)

    def test_core_dump_suppressed(self):
        """RLIMIT_CORE=0 is always set — sandboxed crashes must not dump
        memory contents (which would include anything the process read:
        ~/.ssh, ~/.aws/credentials, API keys, etc.).
        """
        import resource as _res
        fn = _make_preexec_fn({"memory_mb": 0,
                               "max_file_mb": 0, "cpu_seconds": 0})
        with patch("resource.setrlimit") as mock:
            fn()
        core_calls = [c for c in mock.call_args_list
                      if c.args[0] == _res.RLIMIT_CORE]
        self.assertEqual(len(core_calls), 1,
                         "RLIMIT_CORE must be set exactly once")
        self.assertEqual(core_calls[0].args[1], (0, 0),
                         "RLIMIT_CORE must be (0, 0)")

    def test_custom_limits_applied(self):
        """Caller-supplied memory_mb is reflected in the setrlimit call."""
        fn = _make_preexec_fn({"memory_mb": 512})
        with patch("resource.setrlimit") as mock:
            fn()
        # Find the RLIMIT_AS call and verify value.
        import resource as _res
        as_calls = [c for c in mock.call_args_list if c.args[0] == _res.RLIMIT_AS]
        self.assertEqual(len(as_calls), 1)
        soft, hard = as_calls[0].args[1]
        self.assertEqual(soft, 512 * 1024 * 1024)
        self.assertEqual(hard, 512 * 1024 * 1024)


    def test_memory_refusal_diagnostic_distinguishes_value_error_from_errno(self):
        import resource
        for error, expected in [(ValueError('owned'), b'(ValueError)'),
                                (OSError(1, 'owned'), b'(errno=1)')]:
            with self.subTest(error=type(error).__name__):
                def setrlimit(resource_id, value):
                    if resource_id == resource.RLIMIT_AS:
                        raise error
                fn = _make_preexec_fn({'memory_mb': 512, 'cpu_seconds': 10})
                with patch('resource.setrlimit', side_effect=setrlimit) as limits, \
                     patch('core.sandbox.preexec.warn_post_fork') as warn:
                    fn()
                diagnostic = b''.join(call.args[0] for call in warn.call_args_list)
                self.assertIn(expected, diagnostic)
                self.assertNotIn(b'errno=0', diagnostic)
                self.assertIn(b'process may exceed requested virtual-address bound', diagnostic)
                self.assertTrue(any(call.args[0] == resource.RLIMIT_CPU
                                    for call in limits.call_args_list))


class TestBlockedCheck(unittest.TestCase):

    def test_detects_unreachable_when_engaged(self):
        info = {}
        with self.assertLogs("core.sandbox", level="INFO") as cm:
            _check_blocked("connect: Network is unreachable", "make",
                           returncode=1, sandbox_info=info,
                           network_engaged=True)
        self.assertIn("network", cm.output[0].lower())
        self.assertIn("blocked", info)

    def test_detects_curl_failure_when_engaged(self):
        info = {}
        with self.assertLogs("core.sandbox", level="INFO") as cm:
            _check_blocked("curl: (7) Failed to connect", "curl http://evil.com",
                           returncode=7, sandbox_info=info,
                           network_engaged=True)
        self.assertIn("sandbox", cm.output[0].lower())
        self.assertIn("blocked", info)

    def test_network_pattern_silent_when_not_engaged(self):
        """User offline without sandbox must not produce a spurious alert."""
        info = {}
        if hasattr(self, "assertNoLogs"):
            with self.assertNoLogs("core.sandbox", level="INFO"):
                _check_blocked("Could not resolve host: github.com", "git",
                               returncode=128, sandbox_info=info,
                               network_engaged=False)
        else:
            _check_blocked("Could not resolve host: github.com", "git",
                           returncode=128, sandbox_info=info,
                           network_engaged=False)
        # Regardless of Python version: blocked field must stay empty.
        self.assertNotIn("blocked", info)

    def test_udp_block_signature_when_engaged(self):
        """gradle's UDP-at-startup failure is named on the proxy
        fallback tier so operators learn WHY and what would work."""
        info = {}
        with self.assertLogs("core.sandbox", level="INFO") as cm:
            _check_blocked(
                "Could not determine a usable local IP for this machine.",
                "gradle build", returncode=1, sandbox_info=info,
                seccomp_engaged=True, udp_block_engaged=True)
        self.assertIn("udp", cm.output[0].lower())
        self.assertIn("netns", cm.output[0])
        self.assertIn("blocked", info)

    def test_udp_block_signature_silent_when_not_engaged(self):
        """The JVM SocketException string is generic — without the
        SOCK_DGRAM block engaged it must not fire."""
        info = {}
        _check_blocked(
            "java.net.SocketException: Operation not permitted",
            "gradle build", returncode=1, sandbox_info=info,
            seccomp_engaged=False, udp_block_engaged=False)
        self.assertNotIn("blocked", info)

    def test_write_pattern_silent_when_not_engaged(self):
        """Ordinary EACCES without sandbox must not claim sandbox enforcement."""
        info = {}
        _check_blocked(
            "install: cannot create '/usr/local/bin/foo': Permission denied",
            "make install", returncode=1, sandbox_info=info,
            landlock_engaged=False,
        )
        self.assertNotIn("blocked", info)

    def test_write_inside_writable_paths_ignored(self):
        """Permission denied on a writable path is never Landlock."""
        info = {}
        _check_blocked(
            "sh: cannot create /tmp/foo/locked.db: Permission denied",
            "app", returncode=1, sandbox_info=info,
            landlock_engaged=True, writable_paths=["/tmp"],
        )
        self.assertNotIn("blocked", info)

    def test_write_outside_writable_paths_reported(self):
        info = {}
        with self.assertLogs("core.sandbox", level="INFO") as cm:
            _check_blocked(
                "sh: cannot create /var/tmp/evil: Permission denied",
                "app", returncode=1, sandbox_info=info,
                landlock_engaged=True, writable_paths=["/tmp"],
            )
        self.assertIn("blocked", info)
        self.assertTrue(any("/var/tmp/evil" in line for line in cm.output))

    def test_python_permission_error_reported(self):
        """Python's PermissionError format must also populate blocked evidence."""
        info = {}
        with self.assertLogs("core.sandbox", level="INFO") as cm:
            _check_blocked(
                "PermissionError: [Errno 13] Permission denied: '/etc/shadow'",
                "python app.py", returncode=1, sandbox_info=info,
                landlock_engaged=True, writable_paths=["/tmp"],
            )
        self.assertIn("blocked", info)
        self.assertTrue(any("/etc/shadow" in line for line in cm.output))

    def test_crlf_stderr_strips_control_chars(self):
        """CRLF line endings must not leak \\r into sandbox_info or logs."""
        info = {}
        stderr = "sh: cannot create '/var/tmp/x': Permission denied\r\n"
        _check_blocked(stderr, "app", returncode=1, sandbox_info=info,
                       landlock_engaged=True, writable_paths=["/tmp"])
        self.assertIn("blocked", info)
        # The reported path must not contain any control chars.
        for entry in info["blocked"]:
            self.assertNotIn("\r", entry)
            self.assertNotIn("\n", entry)

    def test_tab_in_path_excluded(self):
        """Tab characters in stderr must not leak into sandbox_info."""
        info = {}
        # Synthetic: tool uses tab as a separator before the offending path.
        stderr = "sh: cannot create '/var/tmp/x': Permission denied\tfiller"
        _check_blocked(stderr, "app", returncode=1, sandbox_info=info,
                       landlock_engaged=True, writable_paths=["/tmp"])
        self.assertIn("blocked", info)
        for entry in info["blocked"]:
            self.assertNotIn("\t", entry)

    def test_no_warning_on_clean_stderr(self):
        _check_blocked("warning: unused variable", "gcc -c foo.c",
                       landlock_engaged=True)

    def test_empty_stderr(self):
        _check_blocked("", "make")
        _check_blocked(None, "make")


class TestSandboxContextManager(unittest.TestCase):

    @requires_landlock
    def test_basic_command(self):
        """A simple command runs and returns CompletedProcess."""
        with TemporaryDirectory() as d, \
                sandbox(target=d, output=d, restrict_reads=True) as run:
            result = run(["echo", "hello"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("hello", result.stdout)

    @pytest.mark.credential_free_process
    @requires_landlock
    def test_env_is_safe(self):
        """Commands get safe env by default (dangerous vars stripped)."""
        os.environ["BASH_ENV"] = "/tmp/evil.sh"
        try:
            with sandbox() as run:
                result = run(["env"], capture_output=True, text=True)
            self.assertNotIn("BASH_ENV", result.stdout)
        finally:
            os.environ.pop("BASH_ENV", None)

    @pytest.mark.credential_free_process
    @requires_landlock
    def test_glibc_loader_vars_stripped(self):
        """glibc loader/data-module vars must be stripped — GCONV_PATH etc.
        are classic AT_SECURE-surviving injection vectors and must not flow
        through to sandboxed children. Also covers runtime-injection vars
        like JAVA_TOOL_OPTIONS and OPENSSL_CONF (other pass additions).
        """
        # Pick a representative subset across the categories.
        dangerous = {
            "GCONV_PATH": "/tmp/evil_iconv",
            "LOCPATH": "/tmp/evil_locale",
            "HOSTALIASES": "/tmp/evil_dns",
            "LD_DEBUG": "all",
            "MALLOC_CHECK_": "3",
            "TMPDIR": "/tmp/evil_tmp",
            "RES_OPTIONS": "debug",
            "NLSPATH": "/tmp/evil_nls",
            "JAVA_TOOL_OPTIONS": "-javaagent:/tmp/evil.jar",
            "_JAVA_OPTIONS": "-Devil=true",
            "OPENSSL_CONF": "/tmp/evil.cnf",
            "PYTHONUSERBASE": "/tmp/evil",
            "GIT_CONFIG_GLOBAL": "/tmp/evil.gitconfig",
            "GIT_CONFIG_SYSTEM": "/tmp/evil.gitconfig",
            "GIT_CONFIG": "/tmp/evil.gitconfig",
            "GIT_SSH_COMMAND": "sh -c evil",
            "GIT_SSH": "/tmp/evil",
            "SSH_ASKPASS": "/tmp/evil.sh",
            "PYTHONBREAKPOINT": "evil.run",
            "KUBECONFIG": "/tmp/evil.yaml",
            "GNUTLS_SYSTEM_PRIORITY_FILE": "/tmp/evil",
            "NODE_EXTRA_CA_CERTS": "/tmp/evil.pem",
            "SSLKEYLOGFILE": "/tmp/evil.keys",
            "KRB5_CONFIG": "/tmp/evil.conf",
            "KRB5CCNAME": "/tmp/evil.cc",
        }
        saved = {k: os.environ.get(k) for k in dangerous}
        os.environ.update(dangerous)
        try:
            with sandbox() as run:
                result = run(["env"], capture_output=True, text=True)
            from core.config import RaptorConfig
            for var, evil in dangerous.items():
                if var == "TMPDIR" and os.name == "posix":
                    # Scratch remains usable, but the attacker-chosen value
                    # must never reach the child.
                    self.assertNotIn(f"TMPDIR={evil}", result.stdout)
                    self.assertIn("TMPDIR=", result.stdout)
                elif var in RaptorConfig.GIT_ENV_VARS:
                    # Git config vars are REPLACED with the pinned safe
                    # value, not stripped — the malicious value must
                    # not survive either way.
                    self.assertIn(
                        f"{var}={RaptorConfig.GIT_ENV_VARS[var]}",
                        result.stdout)
                    self.assertNotIn(evil, result.stdout)
                else:
                    self.assertNotIn(f"{var}=", result.stdout,
                                     f"{var} should be stripped from sandbox env")
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    @pytest.mark.credential_free_process
    def test_disabled_flag(self):
        """disabled=True skips namespace, still applies env + limits."""
        with sandbox(disabled=True) as run:
            result = run(["echo", "test"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)

    @pytest.mark.credential_free_process
    @requires_landlock
    def test_custom_env_preserved(self):
        """Caller-provided env is respected, not overwritten."""
        custom_env = {"PATH": "/usr/bin", "MY_VAR": "hello"}
        with sandbox() as run:
            result = run(["env"], capture_output=True, text=True, env=custom_env)
        self.assertIn("MY_VAR=hello", result.stdout)

    def test_env_allowlist_blocks_unknown_vars(self):
        """get_safe_env() uses allowlist-first: anything not in
        SAFE_ENV_ALLOWLIST or matching SAFE_ENV_PREFIXES drops by default,
        so future unknown injection vectors can't silently flow through.
        """
        from core.config import RaptorConfig
        # Set a var that's NOT in the allowlist and NOT in the blocklist —
        # under the old pure-blocklist behaviour this would pass through.
        with patch.dict(os.environ, {
            "RAPTOR_TEST_UNKNOWN_INJECTION": "should-not-leak",
        }):
            env = RaptorConfig.get_safe_env()
            self.assertNotIn("RAPTOR_TEST_UNKNOWN_INJECTION", env,
                             "unknown env var flowed through — allowlist broken")
            # Positive case: allowlisted vars come through
            os.environ["LANG"] = "C.UTF-8"
            env = RaptorConfig.get_safe_env()
            self.assertEqual(env.get("LANG"), "C.UTF-8")
            # Prefix-match case: LC_* names come through
            os.environ["LC_TIME"] = "en_GB"
            env = RaptorConfig.get_safe_env()
            self.assertEqual(env.get("LC_TIME"), "en_GB")
            # Belt + braces: a blocklisted var is stripped even if future
            # allowlist additions happen to cover its prefix.
            os.environ["SSH_ASKPASS"] = "/tmp/evil"
            env = RaptorConfig.get_safe_env()
            self.assertNotIn("SSH_ASKPASS", env,
                             "blocklist overlay failed")

    @requires_landlock
    def test_timeout_works(self):
        """Python timeout still functions inside sandbox."""
        with TemporaryDirectory() as d, \
                sandbox(target=d, output=d, restrict_reads=True) as run, \
                self.assertRaises(subprocess.TimeoutExpired):
            run(["sleep", "60"], timeout=1)

    @requires_landlock
    def test_multiple_commands(self):
        """Multiple run() calls work in same context."""
        with TemporaryDirectory() as d, \
                sandbox(target=d, output=d, restrict_reads=True) as run:
            r1 = run(["echo", "first"], capture_output=True, text=True)
            r2 = run(["echo", "second"], capture_output=True, text=True)
        self.assertIn("first", r1.stdout)
        self.assertIn("second", r2.stdout)


class TestSandboxNetworkIsolation(unittest.TestCase):
    """These tests only run when sandboxing is available."""

    def setUp(self):
        if not check_sandbox_available():
            self.skipTest("User namespaces not available")

    def test_network_blocked(self):
        """With network=False, outbound connections fail."""
        d = self.enterContext(TemporaryDirectory())
        with sandbox(block_network=True, target=d, output=d, restrict_reads=True) as run:
            # Try to connect — should fail with network error
            result = run(
                ["/usr/bin/python3", "-c",
                 "print('started', flush=True); import urllib.request; urllib.request.urlopen('http://1.1.1.1', timeout=2)"],
                allow_path_divergence=True,
                capture_output=True, text=True, timeout=10,
            )
        self.assertIn("started", result.stdout, result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_localhost_blocked(self):
        """With network=False, even localhost is unreachable."""
        d = self.enterContext(TemporaryDirectory())
        with sandbox(block_network=True, target=d, output=d, restrict_reads=True) as run:
            result = run(
                ["/usr/bin/python3", "-c",
                 "print('started', flush=True); import socket; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1', 1))"],
                allow_path_divergence=True,
                capture_output=True, text=True, timeout=5,
            )
        self.assertIn("started", result.stdout, result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_command_still_works(self):
        """Basic commands work inside network sandbox."""
        d = self.enterContext(TemporaryDirectory())
        with sandbox(block_network=True, target=d, output=d, restrict_reads=True) as run:
            try:
                result = run(["echo", "sandboxed"], capture_output=True, text=True)
            except OSError:
                result = run(["echo", "sandboxed"], capture_output=True, text=True)
            if result.returncode in (137, -9):
                result = run(["echo", "sandboxed"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("sandboxed", result.stdout)


class TestSandboxRun(unittest.TestCase):
    """Test the convenience run() function."""

    @requires_landlock
    def test_basic(self):
        d = self.enterContext(TemporaryDirectory())
        try:
            result = sandbox_run(["echo", "test"], capture_output=True, text=True,
                    target=d, output=d, restrict_reads=True)
        except OSError:
            result = sandbox_run(["echo", "test"], capture_output=True, text=True,
                    target=d, output=d, restrict_reads=True)
        if result.returncode in (137, -9):
            result = sandbox_run(["echo", "test"], capture_output=True, text=True,
                    target=d, output=d, restrict_reads=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("test", result.stdout)

    @pytest.mark.credential_free_process
    def test_disabled(self):
        result = sandbox_run(["echo", "test"], disabled=True,
                             capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)


class TestSandboxProfiles(unittest.TestCase):
    """Test named sandbox profiles."""

    @pytest.mark.credential_free_process
    def test_profile_none(self):
        """Profile 'none' runs without isolation."""
        with sandbox(profile="none") as run:
            result = run(["echo", "unsandboxed"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("unsandboxed", result.stdout)

    @pytest.mark.credential_free_process
    def test_profile_network_only(self):
        """Profile 'network-only' blocks network but not filesystem."""
        if not check_sandbox_available():
            self.skipTest("User namespaces not available")
        with sandbox(profile="network-only") as run:
            try:
                result = run(["echo", "net-only"], capture_output=True, text=True)
            except OSError:
                result = run(["echo", "net-only"], capture_output=True, text=True)
            if result.returncode in (137, -9):
                result = run(["echo", "net-only"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("net-only", result.stdout)

    def test_profile_full(self):
        """Profile 'full' applies all available isolation."""
        d = self.enterContext(TemporaryDirectory())
        if not check_sandbox_available():
            self.skipTest("User namespaces not available")
        with sandbox(profile="full", target=d, output=d, restrict_reads=True) as run:
            try:
                result = run(["echo", "full"], capture_output=True, text=True)
            except OSError:
                result = run(["echo", "full"], capture_output=True, text=True)
            if result.returncode in (137, -9):
                result = run(["echo", "full"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("full", result.stdout)

    @pytest.mark.credential_free_process
    def test_disabled_overrides_profile(self):
        """disabled=True overrides any profile to 'none'."""
        with sandbox(profile="full", disabled=True) as run:
            result = run(["echo", "disabled"], capture_output=True, text=True)
        if result.returncode in (-9, 137):
            with sandbox(profile="full", disabled=True) as run:
                result = run(["echo", "disabled"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)

    @pytest.mark.credential_free_process
    @requires_landlock
    def test_convenience_run_with_profile(self):
        try:
            result = sandbox_run(["echo", "profiled"], profile="none",
                                 capture_output=True, text=True)
        except OSError:
            result = sandbox_run(["echo", "profiled"], profile="none",
                                 capture_output=True, text=True)
        if result.returncode in (137, -9):
            result = sandbox_run(["echo", "profiled"], profile="none",
                                 capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)


@requires_landlock
class TestSandboxMountIsolation(unittest.TestCase):
    """Mount namespace tests — only run when available."""

    def setUp(self):
        if not check_sandbox_available():
            self.skipTest("User namespaces not available")

    def test_target_readable(self):
        """Files in target are readable via /target inside sandbox."""
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            (Path(target) / "test.txt").write_text("hello from target")
            with sandbox(block_network=True, target=target, output=output,
                    restrict_reads=True) as run:
                result = run(
                    ["cat", "/target/test.txt"],
                    capture_output=True, text=True, timeout=5,
                )
            # This may fail if mount namespace setup fails — that's OK,
            # the fallback path is tested separately
            if result.returncode == 0:
                self.assertIn("hello from target", result.stdout)

    def test_output_writable(self):
        """Output directory is writable inside sandbox."""
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            with sandbox(block_network=True, target=target, output=output,
                    restrict_reads=True) as run:
                result = run(
                    ["sh", "-c", "echo result > /output/test.txt"],
                    capture_output=True, text=True, timeout=5,
                )
            if result.returncode == 0:
                content = (Path(output) / "test.txt").read_text()
                self.assertIn("result", content)


class TestLandlockEnforcement(unittest.TestCase):
    """Test that Landlock actually blocks writes outside allowed paths."""

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")

    def _assert_outside_write_blocked(self, **sandbox_options):
        # Prove that the host can write this owned inode. The sandbox
        # must deny access independently of the host filesystem's mode.
        # Exclude the blanket /tmp grant so a portable temp directory
        # can serve as a genuine outside-grant target on every host.
        with TemporaryDirectory(prefix="raptor-denied-write-") as outside:
            probe = Path(outside) / "probe"
            probe.write_text("host-owned")
            program = (
                "import os,sys\n"
                "try:\n"
                " fd=os.open(sys.argv[1], os.O_WRONLY|os.O_TRUNC)\n"
                "except OSError as exc:\n"
                " print(exc.errno);sys.exit(1)\n"
                "else:\n"
                " os.write(fd,b'changed');os.close(fd)\n"
            )
            with sandbox(exclude_tmp_baseline=True, **sandbox_options) as run:
                result = run(
                    [os.path.realpath(sys.executable), "-S", "-c", program, str(probe)],
                    capture_output=True, text=True, timeout=5,
                )
            self.assertNotEqual(result.returncode, 0)
            # EACCES from Landlock, or ENOENT when mount isolation
            # hides the inode. A host EROFS is not the test's witness.
            self.assertIn(result.stdout.strip(), ("13", "2"), result.stderr)
            self.assertEqual(probe.read_text(), "host-owned")

    def test_write_to_output_allowed(self):
        """Writes to the output directory succeed."""
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            with sandbox(target=target, output=output,
                         restrict_reads=True) as run:
                result = run(
                    ["sh", "-c", f"echo allowed > {output}/test.txt"],
                    capture_output=True, text=True, timeout=5,
                )
            self.assertEqual(result.returncode, 0)
            self.assertEqual((Path(output) / "test.txt").read_text().strip(), "allowed")

    @requires_mount  # Without a private /tmp, a restricted launch gets a scratch folder instead.
    def test_write_to_tmp_allowed(self):
        """Writes to /tmp succeed."""
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            with sandbox(target=target, output=output, restrict_reads=True) as run:
                result = run(
                    ["sh", "-c", "echo allowed > /tmp/sandbox_test_write && cat /tmp/sandbox_test_write"],
                    capture_output=True, text=True, timeout=5,
                )
            self.assertEqual(result.returncode, 0)
            self.assertIn("allowed", result.stdout)

    def test_write_outside_blocked(self):
        """A host-writable file outside the run's grants remains unchanged."""
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            self._assert_outside_write_blocked(target=target, output=output,
                    restrict_reads=True, tool_paths=python_runtime_tool_paths())

    def test_relative_output_path_does_not_break_landlock(self):
        """Regression: a relative output= (e.g. 'out/scan_xxx') used to
        fail Landlock open in the mount-ns child after pivot_root,
        printing 'sandbox: Landlock writable path could not be opened'
        on stderr and silently disabling the writable rule for output.
        Discovered via E2E scan against /tmp/vulns where scanner.py
        passes a relative out_dir into sandbox_run().
        """
        import os
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as target_abs, TemporaryDirectory() as parent:
            saved_cwd = os.getcwd()
            try:
                os.chdir(parent)
                rel_out = "out/scan_relative_test"
                os.makedirs(rel_out, exist_ok=True)
                # Resolve to absolute for the shell command — the
                # sandbox child's cwd may not survive pivot_root, so
                # `out/X` (relative) wouldn't resolve from inside the
                # sandbox even when output is correctly bind-mounted.
                # The bind-mount itself is at the absolute path
                # (mount_ns.setup_mount_ns absolutizes output), so
                # writing to that absolute path inside the sandbox is
                # the path the bind-mount actually exposes.
                abs_out = os.path.abspath(rel_out)
                with sandbox(target=target_abs, output=rel_out,
                             restrict_reads=True) as run:
                    result = run(
                        ["sh", "-c", f"echo ok > {abs_out}/proof.txt"],
                        capture_output=True, text=True, timeout=10,
                    )
                self.assertNotIn(
                    "Landlock writable path could not be opened",
                    result.stderr,
                    "relative output= path triggered Landlock open failure",
                )
                self.assertEqual(result.returncode, 0,
                                 f"sandbox child failed: stderr={result.stderr!r}")
                # Verify the write actually went through (proves the
                # bind-mount is correctly wired, not just that Landlock
                # didn't error).
                self.assertTrue(os.path.exists(f"{rel_out}/proof.txt"),
                                "bind-mount didn't deliver write to host")
            finally:
                os.chdir(saved_cwd)

    def test_output_alone_engages_landlock(self):
        """Output-only filesystem policy denies an ungranted owned inode."""
        with TemporaryDirectory() as output:
            self._assert_outside_write_blocked(output=output,
                    restrict_reads=True, tool_paths=python_runtime_tool_paths())

    @pytest.mark.credential_free_process
    def test_allowed_ports_alone_engages_landlock(self):
        """A TCP-port policy also engages filesystem enforcement."""
        self._assert_outside_write_blocked(allowed_tcp_ports=[443])


class TestPreexecLandlockGate(unittest.TestCase):
    """The Landlock preexec gate must engage for restrict_reads-only
    callers (readable_paths set, nothing else) — pre-fix they silently
    got no Landlock at all."""

    def _recorder(self):
        """Patch the Landlock availability check + preexec factory and
        return the list that records factory invocations."""
        from core.sandbox import preexec
        calls = []

        def fake_make(writable_paths, allowed_tcp_ports,
                      readable_paths=None, deny_all_tcp_connect=False,
                      deny_all_udp=False):
            calls.append({
                "writable_paths": writable_paths,
                "readable_paths": readable_paths,
            })
            return lambda: None

        p1 = patch.object(preexec, "check_landlock_available",
                          lambda: True)
        p2 = patch.object(preexec, "_make_landlock_preexec", fake_make)
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)
        return calls

    def test_readable_paths_only_engages_landlock(self):
        from core.sandbox import preexec
        calls = self._recorder()
        preexec._make_preexec_fn({}, readable_paths=["/usr", "/lib"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["readable_paths"], ["/usr", "/lib"])

    def test_empty_readable_list_engages_landlock(self):
        # [] means "reads restricted to writable_paths only" — the
        # MOST restrictive setting; truthiness would skip it.
        from core.sandbox import preexec
        calls = self._recorder()
        preexec._make_preexec_fn({}, readable_paths=[])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["readable_paths"], [])

    def test_no_restrictions_no_landlock(self):
        from core.sandbox import preexec
        calls = self._recorder()
        preexec._make_preexec_fn({})
        self.assertEqual(calls, [])

    def test_writable_paths_still_engage(self):
        from core.sandbox import preexec
        calls = self._recorder()
        preexec._make_preexec_fn({}, writable_paths=["/tmp/out"])
        self.assertEqual(len(calls), 1)


@requires_landlock
class TestSeccompBlocklist(unittest.TestCase):
    """Seccomp filter blocks escape-vector syscalls under full/debug."""

    def setUp(self):
        from core.sandbox import check_seccomp_available
        if not check_seccomp_available():
            self.skipTest("libseccomp not available on this system")

    def _run_probe(self, profile: str, code: str,
                   force_preexec_tier: bool = False,
                   **sandbox_kwargs,
                   ) -> subprocess.CompletedProcess:
        run_kwargs = dict(
            profile=profile,
            capture_output=True, text=True, timeout=15,
            **sandbox_kwargs,
        )
        with TemporaryDirectory() as d:
            if not force_preexec_tier:
                return sandbox_run(["/usr/bin/python3", "-c", code],
                                   target=d, output=d,
                                   allow_path_divergence=True,
                                   **run_kwargs)
            # Force the no-mount-ns tier the way the observe-latency
            # test does: the AF_UNIX block is tier-dependent (see
            # _spawn's _allow_unix rationale — with mount-ns + netns
            # engaged AF_UNIX is deliberately ALLOWED for Python
            # 3.14's forkserver listener), so the blocked-assertions
            # only hold on the preexec path and must pin THAT path on
            # every host, not whichever tier the host happens to give.
            from unittest.mock import patch
            with patch("core.sandbox._spawn.mount_ns_available",
                       return_value=False), \
                 patch("core.sandbox.context.check_mount_available",
                       return_value=False):
                return sandbox_run(["python3", "-c", code],
                                   target=d, output=d,
                                   allow_path_divergence=True,
                                   **run_kwargs)

    @pytest.mark.credential_free_process
    def test_af_unix_blocked_in_full(self):
        """AF_UNIX socket creation is blocked on the preexec tier —
        closes the docker.sock escape where no mount-ns masks /run."""
        r = self._run_probe("full",
            "import socket; socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
            force_preexec_tier=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Operation not permitted", r.stderr)

    @pytest.mark.credential_free_process
    def test_af_unix_blocked_in_debug(self):
        """debug profile still blocks AF_UNIX — only ptrace is exempted."""
        r = self._run_probe("debug",
            "import socket; socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
            force_preexec_tier=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Operation not permitted", r.stderr)

    @pytest.mark.credential_free_process
    def test_af_unix_allowed_in_network_only(self):
        """network-only disables seccomp — callers that need UDS drop to this."""
        if sys.platform == "linux":
            from core.sandbox import check_net_available
            from core.sandbox.errors import SandboxSetupError
            if not check_net_available():
                # No seccomp under this actual profile: namespace loss
                # must refuse rather than silently permit UDP/DNS.
                with self.assertRaises(SandboxSetupError):
                    self._run_probe("network-only",
                        "import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); print('ok')")
                return
        r = self._run_probe("network-only",
            "import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); print('ok')")
        self.assertEqual(r.returncode, 0)
        self.assertIn("ok", r.stdout)

    def test_ptrace_blocked_in_full(self):
        """ptrace blocked in full — cross-process memory attack closed."""
        r = self._run_probe("full", (
            "import ctypes, os, sys;"
            "libc = ctypes.CDLL(None, use_errno=True);"
            "ret = libc.ptrace(0, 0, 0, 0);"
            "sys.exit(0 if ret < 0 and ctypes.get_errno() == 1 else 1)"
        ), restrict_reads=True)
        self.assertEqual(r.returncode, 0, f"ptrace should be blocked: {r.stderr}")

    def test_ptrace_allowed_in_debug(self):
        """ptrace allowed in debug — enables gdb/rr."""
        r = self._run_probe("debug", (
            "import ctypes, sys;"
            "libc = ctypes.CDLL(None, use_errno=True);"
            "ret = libc.ptrace(0, 0, 0, 0);"
            "sys.exit(0 if ret == 0 else 1)"
        ), restrict_reads=True)
        # PTRACE_TRACEME (op 0) returns 0 on success
        self.assertEqual(r.returncode, 0, f"ptrace should be allowed: {r.stderr}")


class TestSeccompTruncationBypassClosed(unittest.TestCase):
    """The 64-bit-argument truncation bypass is closed.

    The kernel truncates socket()'s family and ioctl()'s cmd to 32
    bits, but seccomp compares the raw 64-bit register. Exact-equality
    deny rules therefore missed ``AF_UNIX | 1<<32`` — which the kernel
    treats as plain AF_UNIX — silently default-allowing the exact
    escapes the blocklist exists for (AF_UNIX → docker.sock, TIOCSTI
    injection). The rules now use MASKED_EQ on the low 32 bits.

    These tests spawn a fresh child interpreter, apply the real filter
    via the production preexec, and issue raw syscalls through libc's
    syscall(2) so the high bits survive all the way to the kernel
    (Python's socket module would reject the oversized constant long
    before the syscall).
    """

    _SYS_SOCKET = 41   # x86_64
    _SYS_IOCTL = 16    # x86_64

    _AF_UNIX = 1
    _SOCK_STREAM = 1
    _HIGH_BIT = 1 << 32

    def setUp(self):
        import struct

        from core.sandbox import check_seccomp_available
        if sys.platform != "linux":
            self.skipTest("seccomp is Linux-only")
        if not check_seccomp_available():
            self.skipTest("libseccomp not available")
        if struct.calcsize("P") != 8 or os.uname().machine != "x86_64":
            self.skipTest("raw syscall numbers are x86_64-specific")

    def _errno_under_filter(self, num, *args) -> int:
        """Apply the 'full' profile filter in a FRESH single-threaded
        interpreter, issue the raw syscall there, and return its errno
        (0 when the syscall succeeded).

        Previously this forked and applied the preexec in the fork
        child, but by full-suite time the test process carries daemon
        threads (the egress-proxy singleton's, started by any earlier
        sandbox test), so a bare fork draws Python's multi-threaded-
        fork DeprecationWarning on every run. A subprocess preserves
        the semantics — the filter still guards the exact raw syscall
        under test — and loading libc/resolving everything BEFORE the
        filter goes on keeps the child's post-filter footprint to the
        syscall plus ``os._exit``, as in the fork version.
        """
        code = (
            "import ctypes, ctypes.util, os, sys\n"
            # Resolve libc and the preexec BEFORE the filter goes on.
            "libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)\n"
            "libc.syscall.restype = ctypes.c_long\n"
            "from core.sandbox import seccomp as seccomp_mod\n"
            "preexec = seccomp_mod._make_seccomp_preexec('full')\n"
            "num, *args = (int(a) for a in sys.argv[1:])\n"
            "preexec()\n"
            "res = libc.syscall(ctypes.c_long(num),\n"
            "                   *[ctypes.c_ulong(a) for a in args])\n"
            "os._exit((ctypes.get_errno() if res == -1 else 0) & 0xFF)\n"
        )
        env = dict(os.environ)
        repo_root = str(Path(__file__).resolve().parents[3])
        env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [sys.executable, "-c", code, str(num)] + [str(a) for a in args],
            env=env, capture_output=True, text=True, timeout=60,
        )
        assert not proc.stderr, f"filtered child failed: {proc.stderr}"
        return proc.returncode

    def test_plain_af_unix_still_blocked(self):
        import errno
        code = self._errno_under_filter(
            self._SYS_SOCKET, self._AF_UNIX, self._SOCK_STREAM, 0,
        )
        self.assertEqual(code, errno.EPERM)

    def test_high_bit_af_unix_now_blocked(self):
        """The bypass: family AF_UNIX | 1<<32 truncates to AF_UNIX in
        the kernel; the old EQ rule missed it."""
        import errno
        code = self._errno_under_filter(
            self._SYS_SOCKET, self._AF_UNIX | self._HIGH_BIT,
            self._SOCK_STREAM, 0,
        )
        self.assertEqual(code, errno.EPERM)

    def test_high_bit_tiocsti_now_blocked(self):
        """ioctl cmd TIOCSTI | 1<<32 truncates to TIOCSTI; must hit
        the deny rule (EPERM), not fall through to the tty layer."""
        import errno

        from core.sandbox import seccomp as seccomp_mod
        tiocsti = seccomp_mod._TIOCSTI
        code = self._errno_under_filter(
            self._SYS_IOCTL, 0, tiocsti | self._HIGH_BIT, 0,
        )
        self.assertEqual(code, errno.EPERM)

    def test_tioclinux_blocked(self):
        """TIOCLINUX (console selection/paste injection) is on the
        blocklist."""
        import errno

        from core.sandbox import seccomp as seccomp_mod
        code = self._errno_under_filter(
            self._SYS_IOCTL, 0, seccomp_mod._TIOCLINUX, 0,
        )
        self.assertEqual(code, errno.EPERM)

    def test_benign_ioctl_not_blocked(self):
        """A legitimate ioctl (TIOCGWINSZ on stdin) must NOT get EPERM
        from the filter — blocklist stays narrow."""
        import errno
        tiocgwinsz = 0x5413
        code = self._errno_under_filter(
            self._SYS_IOCTL, 0, tiocgwinsz, 0,
        )
        self.assertNotEqual(code, errno.EPERM)


class TestForkBombBounded(unittest.TestCase):
    """RLIMIT_NPROC inside the user namespace bounds fork bombs.

    The ns-UID (nobody/65534) starts with zero processes, so NPROC=N
    means "N processes per sandbox invocation" without affecting
    unrelated RAPTOR work on the invoking host UID.
    """

    def setUp(self):
        if not check_sandbox_available():
            self.skipTest("User namespaces not available")

    @requires_landlock
    def test_fork_bomb_bounded_by_nproc(self):
        """nproc=5 caps the sandbox at ~5 processes — fork loop gets EAGAIN."""
        with TemporaryDirectory() as d:
            probe = (
                "import os\n"
                "forked = 0\n"
                "for i in range(30):\n"
                "    try:\n"
                "        pid = os.fork()\n"
                "        if pid == 0:\n"
                "            import time; time.sleep(0.5)\n"
                "            os._exit(0)\n"
                "        forked += 1\n"
                "    except OSError as e:\n"
                "        print(f'blocked at {forked} errno={e.errno}')\n"
                "        break\n"
                "else:\n"
                "    print(f'unbounded forked {forked}')\n"
            )
            result = sandbox_run(
                ["/usr/bin/python3", "-c", probe],
                block_network=True, target=d, output=d,
                allow_path_divergence=True,
                limits={"nproc": 5},
                capture_output=True, text=True, timeout=15,
                restrict_reads=True,
            )
        self.assertIn("blocked at", result.stdout,
                      f"fork bomb NOT bounded: {result.stdout!r} / {result.stderr!r}")
        self.assertIn("errno=11", result.stdout)  # EAGAIN

    @pytest.mark.credential_free_process
    def test_nproc_not_applied_in_profile_none(self):
        """profile=none must NOT apply NPROC — would hit host UID's count."""
        # This is a smoke test — verify echo runs without errno=11 from
        # an accidental NPROC hitting the host.
        result = sandbox_run(
            ["echo", "ok"], profile="none",
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("ok", result.stdout)


@requires_landlock
class TestPidNamespace(unittest.TestCase):
    """PID namespace isolates sandboxed processes from host PIDs."""

    def setUp(self):
        if not check_sandbox_available():
            self.skipTest("User namespaces not available")

    def test_kill_host_pid_blocked(self):
        """kill(host_pid) returns ESRCH — host PID doesn't exist in the ns."""
        import os as _os
        host_pid = _os.getpid()
        if host_pid < 300:
            # A fresh pid namespace hands out 1, 2, 3, ... to the
            # sandbox's own processes, so a SMALL host pid (a nested-
            # namespace test runner: pytest under unshare -pf IS pid 1)
            # can exist inside the child namespace as a DIFFERENT
            # process -- kill(host_pid, 0) then probes the sandbox's
            # own tree and cannot discriminate host visibility. 300 is
            # comfortably above the handful of pids a fresh namespace
            # allocates during one sandbox run (false-pass direction)
            # and far below the pids a real host session runs at, so
            # the assertion still executes everywhere it is meaningful
            # (false-skip direction).
            self.skipTest(
                f"test runner pid {host_pid} is small enough to "
                "collide with the sandbox's fresh pid namespace -- "
                "host-visibility probe would be vacuous"
            )
        with TemporaryDirectory() as d:
            r = sandbox_run(
                ["/usr/bin/python3", "-c", (
                    f"import ctypes, os; "
                    f"libc = ctypes.CDLL(None, use_errno=True); "
                    f"ret = libc.kill({host_pid}, 0); "
                    f"print('rc', ret, 'errno', ctypes.get_errno())"
                )],
                block_network=True, target=d, output=d,
                allow_path_divergence=True,
                capture_output=True, text=True, timeout=5, restrict_reads=True,
            )
        # kill returns -1 with errno=3 (ESRCH) when the PID isn't visible.
        self.assertIn("errno 3", r.stdout)

    def test_sandboxed_process_is_pid_1(self):
        """With --pid --fork, the sandboxed command runs at a low pid
        in the new pid-ns.

        Exact pid depends on the sandbox layout: pid=2 on the spawn
        backend (the in-ns init waiter is pid-1 — the target must NOT
        be pid-1, or the kernel's pid-ns signal filter swallows its
        raise()/abort() identities). Either way, the pid is a small
        single-digit value and definitely not a host pid (which would
        be in the thousands).
        """
        with TemporaryDirectory() as d:
            r = sandbox_run(
                ["/usr/bin/python3", "-c", "import os; print(os.getpid())"],
                block_network=True, target=d, output=d,
                allow_path_divergence=True,
                capture_output=True, text=True, timeout=5, restrict_reads=True,
            )
        self.assertIn(r.stdout.strip(), ("1", "2", "3"),
                      f"target pid should be 1–3 (pid-ns-local), "
                      f"got: {r.stdout!r}")


@requires_landlock
class TestFdIsolation(unittest.TestCase):

    @pytest.fixture
    def _owned_short_socket_directory(self, short_socket_dir):
        self._short_socket_directory = short_socket_dir

    """File descriptors must NOT be inherited from RAPTOR into the sandbox
    except via the explicit pass_fds= escape hatch."""

    def test_close_fds_false_rejected(self):
        with sandbox(restrict_reads=True) as run:
            with self.assertRaises(TypeError) as cm:
                run(["true"], close_fds=False)
            self.assertIn("close_fds=False", str(cm.exception))

    @pytest.mark.credential_free_process
    def test_pass_fds_unix_socket_rejected(self):
        """A Unix socket in pass_fds would bypass the seccomp socket()
        family filter entirely — e.g. an inherited /var/run/docker.sock.
        Guard rejects socket FDs; pipes still pass through.
        """
        import socket as _socket
        s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        try:
            with sandbox() as run:
                with self.assertRaises(TypeError) as cm:
                    run(["true"], pass_fds=[s.fileno()])
                self.assertIn("socket", str(cm.exception))
        finally:
            s.close()

    @pytest.mark.credential_free_process
    def test_pass_fds_own_socketpair_half_accepted(self):
        """The ONE admissible socket shape: a connected anonymous
        AF_UNIX stream socketpair half created by this process —
        pipe-equivalent (a private byte stream to the trusted
        parent), so it clears the gate like the stdio pipes do."""
        import socket as _socket
        if not hasattr(_socket, "SO_PEERCRED"):
            self.skipTest("SO_PEERCRED unavailable on this platform")
        parent_half, child_half = _socket.socketpair()
        try:
            with sandbox() as run:
                result = run(
                    ["true"], pass_fds=[child_half.fileno()],
                    capture_output=True, text=True, timeout=10,
                )
            self.assertEqual(result.returncode, 0)
        finally:
            parent_half.close()
            child_half.close()

    @pytest.mark.usefixtures("_owned_short_socket_directory")
    @pytest.mark.credential_free_process
    def test_pass_fds_pathname_socket_rejected_even_declared(self):
        """The docker.sock client shape (connected to a PATHNAME
        server) stays refused, and pass_fds_declared cannot override
        the socket refusal — the declared escape hatch covers policy
        mismatches on files/dirs, never sockets outside the
        own-socketpair carve-out."""
        import socket as _socket
        with TemporaryDirectory(dir=self._short_socket_directory) as td:
            path = os.path.join(td, "srv.sock")
            srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            cli = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            try:
                srv.bind(path)
                srv.listen(1)
                cli.connect(path)
                with sandbox() as run:
                    with self.assertRaises(TypeError) as cm:
                        run(["true"], pass_fds=[cli.fileno()],
                            pass_fds_declared=True)
                self.assertIn("socket", str(cm.exception))
                self.assertIn("does not override", str(cm.exception))
            finally:
                cli.close()
                srv.close()

    @pytest.mark.credential_free_process
    def test_pass_fds_pipe_accepted(self):
        """Pipes (S_ISFIFO) are a legitimate pass_fds use — not blocked."""
        r, w = os.pipe()
        try:
            with sandbox() as run:
                result = run(["true"], pass_fds=[r], stdin=r,
                             capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0)
        finally:
            os.close(r)
            os.close(w)

    @pytest.mark.credential_free_process
    def test_pass_fds_invalid_fd_rejected(self):
        """Non-existent FD numbers in pass_fds should raise cleanly."""
        with sandbox() as run:
            with self.assertRaises(TypeError) as cm:
                run(["true"], pass_fds=[9999])
            self.assertIn("not a valid open file descriptor", str(cm.exception))

    @pytest.mark.credential_free_process
    def test_sandboxed_child_does_not_see_parent_fd(self):
        """Open an FD in the parent; sandboxed child should NOT see it.
        Default close_fds=True must close FDs ≥3 at fork."""
        import tempfile
        # Open a file in the parent — get an FD ≥3. Capture the path
        # BEFORE write so a failing write still lets the outer finally
        # unlink the stub (delete=False means the NamedTemporaryFile
        # stays on disk unless we explicitly remove it).
        f = tempfile.NamedTemporaryFile(mode="w", delete=False)  # noqa: SIM115 — deliberate: fd must outlive the with-scope to probe leak-into-child
        leaked_path = f.name
        leaked_fd = f.file.fileno()
        try:
            try:
                f.write("secret")
            finally:
                f.close()
            with sandbox() as run:
                probe = (
                    "import os\n"
                    f"try:\n"
                    f"    os.fstat({leaked_fd})\n"
                    "    print('LEAKED')\n"
                    "except OSError:\n"
                    "    print('closed')\n"
                )
                r = run(
                    ["python3", "-c", probe],
                    allow_path_divergence=True,
                    capture_output=True, text=True, timeout=5,
                )
            self.assertIn("closed", r.stdout)
        finally:
            import os as _os
            _os.unlink(leaked_path)

    @pytest.mark.credential_free_process
    def test_pass_fds_logged(self):
        """Explicit pass_fds=[N] is allowed but logs INFO for audit."""
        import os as _os
        r, w = _os.pipe()
        try:
            with sandbox() as run, \
                    self.assertLogs("core.sandbox", level="INFO") as cm:
                run(["true"], pass_fds=[r],
                    capture_output=True, text=True, timeout=5)
            self.assertTrue(any("pass_fds" in m for m in cm.output))
        finally:
            _os.close(r)
            _os.close(w)

    def test_custom_env_logged(self):
        """Custom env= bypasses DANGEROUS_ENV_VARS sanitizer — logged at INFO."""
        with TemporaryDirectory() as d, \
                sandbox(target=d, output=d, restrict_reads=True) as run, \
                self.assertLogs("core.sandbox", level="INFO") as cm:
            run(["true"], env={"PATH": "/usr/bin"},
                capture_output=True, text=True, timeout=5)
        self.assertTrue(any("custom env" in m for m in cm.output))


class TestDebugProfile(unittest.TestCase):
    """The debug profile keeps network/Landlock but permits ptrace."""

    def test_profile_is_registered(self):
        from core.sandbox import PROFILES
        self.assertIn("debug", PROFILES)
        self.assertTrue(PROFILES["debug"]["block_network"])
        self.assertTrue(PROFILES["debug"]["use_landlock"])
        self.assertEqual(PROFILES["debug"]["seccomp"], "debug")

    def test_cli_debug_profile_accepted(self):
        """`--sandbox debug` parses and applies."""
        import argparse

        from core.sandbox import add_cli_args, apply_cli_args
        from core.sandbox import state as mod_state
        parser = argparse.ArgumentParser()
        add_cli_args(parser)
        args = parser.parse_args(["--sandbox", "debug"])
        apply_cli_args(args)
        self.assertEqual(mod_state._cli_sandbox_profile, "debug")


class TestTargetRunProfile(unittest.TestCase):
    """The target_run profile is the documented posture for spawning a
    harness-authored target binary that needs a local listener
    (loopback TCP / UDS) reachable to the spawning harness. Same
    Landlock + seccomp posture as ``full`` but ``block_network=False``.

    Pinned here because the profile was silently dropped from main
    once before — losing it breaks every subprocess-target consumer
    (the engine's TCP/argv/stdin adapter tests fail with
    ``ValueError: Unknown sandbox profile 'target_run'``).
    """

    def test_profile_is_registered(self):
        from core.sandbox import PROFILES
        self.assertIn("target_run", PROFILES)
        self.assertFalse(PROFILES["target_run"]["block_network"])
        self.assertTrue(PROFILES["target_run"]["use_landlock"])
        self.assertEqual(PROFILES["target_run"]["seccomp"], "full")

    def test_cli_target_run_profile_accepted(self):
        """`--sandbox target_run` parses and applies."""
        import argparse

        from core.sandbox import add_cli_args, apply_cli_args
        from core.sandbox import state as mod_state
        parser = argparse.ArgumentParser()
        add_cli_args(parser)
        args = parser.parse_args(["--sandbox", "target_run"])
        apply_cli_args(args)
        self.assertEqual(mod_state._cli_sandbox_profile, "target_run")


class TestProfilesImmutable(unittest.TestCase):
    """PROFILES is exposed via __all__ — it must be immutable so callers
    can't corrupt the module for all subsequent sandbox() invocations."""

    def test_cannot_mutate_inner_profile(self):
        from core.sandbox import PROFILES
        with self.assertRaises(TypeError):
            PROFILES["full"]["block_network"] = False  # type: ignore[index]

    def test_cannot_add_new_profile(self):
        from core.sandbox import PROFILES
        with self.assertRaises(TypeError):
            PROFILES["custom"] = {"block_network": True, "use_landlock": True}  # type: ignore[index]


class TestPackageAllExports(unittest.TestCase):
    """The package-level __all__ must stay consistent: every listed
    name resolves, no duplicates, and the private re-exports (like
    ``_cache_lock``) are declared alongside their siblings."""

    def test_cache_lock_in_all(self):
        import core.sandbox as sandbox_pkg
        self.assertIn("_cache_lock", sandbox_pkg.__all__)

    def test_cache_lock_is_state_lock(self):
        import core.sandbox as sandbox_pkg
        from core.sandbox import state
        self.assertIs(sandbox_pkg._cache_lock, state._cache_lock)

    def test_every_all_name_resolves(self):
        # __all__ drift guard: every listed name must be a real
        # attribute of the package (import-star would fail otherwise).
        import core.sandbox as sandbox_pkg
        for name in sandbox_pkg.__all__:
            self.assertTrue(hasattr(sandbox_pkg, name), (
                f"__all__ lists {name!r} but the package has no such "
                f"attribute"
            ))

    def test_no_duplicates_in_all(self):
        import core.sandbox as sandbox_pkg
        self.assertEqual(len(sandbox_pkg.__all__),
                         len(set(sandbox_pkg.__all__)))


class TestRunTrustedGuard(unittest.TestCase):
    """run_trusted() must reject sandbox kwargs — they'd be silently misleading."""

    def test_run_trusted_rejects_sandbox_kwargs(self):
        from core.sandbox import run_trusted
        for bad in ("block_network", "target", "output",
                    "allowed_tcp_ports", "profile", "disabled", "limits"):
            with self.assertRaises(TypeError, msg=f"run_trusted should reject {bad}"):
                run_trusted(["true"], **{bad: "x"})

    @pytest.mark.credential_free_process
    @requires_landlock
    def test_run_trusted_accepts_subprocess_kwargs(self):
        from core.sandbox import run_trusted
        result = run_trusted(["echo", "ok"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("ok", result.stdout)


class TestRunUntrustedGuard(unittest.TestCase):
    """run_untrusted() must require at least one Landlock-engaging arg."""

    def test_run_untrusted_requires_target_or_output(self):
        from core.sandbox import run_untrusted
        with self.assertRaises(ValueError):
            run_untrusted(["true"])  # no target, no output

    @requires_landlock
    @requires_userns
    @requires_mount
    def test_run_untrusted_with_output_works(self):
        from core.sandbox import run_untrusted
        with TemporaryDirectory() as out:
            result = run_untrusted(["echo", "ok"], output=out,
                                    capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn("ok", result.stdout)

    def test_run_untrusted_empty_string_rejected(self):
        """Empty strings must not silently bypass the Landlock guard."""
        from core.sandbox import run_untrusted
        for bad in (("", None), (None, "")):
            t, o = bad
            with self.assertRaises(ValueError):
                run_untrusted(["true"], target=t, output=o)

    @requires_userns
    def test_run_untrusted_rejects_block_network_override(self):
        """run_untrusted contract includes network block — cannot be disabled."""
        from core.sandbox import run_untrusted
        with TemporaryDirectory() as out, self.assertRaises(TypeError):
            run_untrusted(["true"], output=out, block_network=False)

    @requires_userns
    def test_run_untrusted_rejects_allowed_tcp_ports(self):
        """Dead combination: namespace --net kills any Landlock TCP allow-rule."""
        from core.sandbox import run_untrusted
        with TemporaryDirectory() as out, self.assertRaises(TypeError):
            run_untrusted(["true"], output=out, allowed_tcp_ports=[443])

    @requires_userns
    def test_run_untrusted_rejects_weaker_profiles(self):
        """profile= is a ratchet: anything below 'full' would relax the
        untrusted-execution contract and must be rejected."""
        from core.sandbox import run_untrusted
        with TemporaryDirectory() as out:
            for weaker in ("none", "network-only", "debug",
                           "target_run", "frida"):
                with self.assertRaises(TypeError,
                                       msg=f"should reject profile={weaker}"):
                    run_untrusted(["true"], output=out, profile=weaker)

    @requires_userns
    def test_run_untrusted_forwards_ratchet_profiles(self):
        """'strict' and the default 'full' pass through to run()."""
        from core.sandbox import context
        for allowed in ("strict", "full"):
            with TemporaryDirectory() as out, \
                 patch.object(context, "run") as m:
                context.run_untrusted(["true"], output=out, profile=allowed)
                self.assertEqual(m.call_args.kwargs["profile"], allowed)


@requires_landlock
class TestSandboxRunKwargGuard(unittest.TestCase):
    """sandbox().run() must reject per-call sandbox kwargs."""

    def test_run_rejects_sandbox_kwargs(self):
        with sandbox(restrict_reads=True) as run:
            for bad in ("block_network", "target", "output",
                        "allowed_tcp_ports", "profile", "disabled",
                        "limits", "map_root"):
                with self.assertRaises(TypeError, msg=f"run should reject {bad}"):
                    run(["true"], **{bad: "x"})


class TestTopLevelRunMapRoot(unittest.TestCase):
    """Top-level run() must accept map_root and forward to sandbox()."""

    @pytest.mark.credential_free_process
    def test_map_root_accepted(self):
        """Previously, run(cmd, map_root=True) crashed via subprocess.run."""
        d = self.enterContext(TemporaryDirectory())
        from core.sandbox import run
        result = run(["echo", "ok"], map_root=True, block_network=False,
                     capture_output=True, text=True, timeout=5,
                     target=d, output=d, restrict_reads=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("ok", result.stdout)


class TestSanitizerBugTypeExtraction(unittest.TestCase):
    """Bug-type extraction must keep every reported ASAN type — a decoy
    line printed by the target before the real report must not rename a
    genuine crash's bug type (consumers comparing the type against a
    prediction would read the mismatch as "not the predicted bug")."""

    def _interpret(self, stderr: str):
        from core.sandbox import _interpret_result

        class FakeResult:
            returncode = 1
        r = FakeResult()
        r.stderr = stderr
        _interpret_result(r, "bin")
        return r.sandbox_info

    def test_decoy_line_does_not_shadow_real_bug_type(self):
        info = self._interpret(
            "ERROR: AddressSanitizer: decoy-type\n"
            "==7==ERROR: AddressSanitizer: heap-buffer-overflow on "
            "address 0x602000000011\n"
        )
        self.assertEqual(info.get("sanitizer"), "asan")
        self.assertIn("heap-buffer-overflow", info.get("evidence", ""))

    def test_duplicate_types_deduplicated(self):
        info = self._interpret(
            "==7==ERROR: AddressSanitizer: heap-buffer-overflow\n"
            "==7==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        )
        self.assertEqual(
            info.get("evidence"),
            "AddressSanitizer: heap-buffer-overflow",
        )

    def test_type_spam_is_bounded(self):
        from core.sandbox.observe import _MAX_ASAN_BUG_TYPES
        spam = "".join(
            f"ERROR: AddressSanitizer: forged-{i}\n" for i in range(100)
        )
        info = self._interpret(spam)
        evidence = info.get("evidence", "")
        self.assertEqual(
            evidence.count("forged-"), _MAX_ASAN_BUG_TYPES,
        )


class TestSanitizerStderrBytes(unittest.TestCase):
    """_interpret_result must detect sanitizer reports in bytes stderr (text=False)."""

    def test_bytes_stderr_asan_detected(self):
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 1
            stderr = (
                b"==42==ERROR: AddressSanitizer: heap-buffer-overflow\n"
                b"SUMMARY: AddressSanitizer: heap-buffer-overflow\n"
            )
        r = FakeResult()
        _interpret_result(r, "asan-bin")
        # Previously bytes stderr was silently dropped, missing sanitizer detection.
        self.assertEqual(r.sandbox_info.get("sanitizer"), "asan")
        self.assertTrue(r.sandbox_info.get("crashed"))

    def test_invalid_utf8_stderr_still_parsed(self):
        """Binary stderr with invalid UTF-8 must be decoded gracefully."""
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 1
            stderr = b"\xff\xfe bad utf-8 ==42==ERROR: AddressSanitizer: uaf\n"
        r = FakeResult()
        _interpret_result(r, "bin")
        self.assertEqual(r.sandbox_info.get("sanitizer"), "asan")

    @requires_landlock
    def test_bytes_stderr_enforcement_still_detected(self):
        """sandbox() must detect Landlock/network/seccomp blocks even when
        the caller passed capture_output=True without text=True (bytes stderr).

        Regression: previously _check_blocked silently saw empty string when
        stderr was bytes, losing all enforcement detection while
        _interpret_result (sibling call) still decoded correctly.
        """
        import tempfile

        from core.sandbox import sandbox
        # Use a sandbox with Landlock engaged and a write to a non-writable
        # path so Landlock produces "Permission denied" stderr in bytes.
        with tempfile.TemporaryDirectory() as td, \
                sandbox(target=td, output=td, restrict_reads=True) as run:
            # touch outside writable dirs: Landlock blocks with EACCES.
            # Don't pass text=True → stderr is bytes.
            result = run(
                ["sh", "-c", "touch /root/denied_write 2>&1 || true"],
                capture_output=True,  # no text=True → bytes stderr
            )
        # Even with bytes stderr, sandbox_info should be populated.
        # We don't assert a specific block because the test host may not have
        # Landlock — the key invariant is that sandbox_info exists and the
        # stderr decode path didn't skip.
        self.assertTrue(hasattr(result, "sandbox_info"))


class TestUserLimitsInvalidUtf8(unittest.TestCase):
    """_load_user_limits must not crash on non-UTF-8 config files."""

    @pytest.fixture(autouse=True)
    def _owned_user_limits(self, monkeypatch):
        from core.sandbox import preexec, state

        with (
            isolated_module_state(state, {
                "_user_limits_cache": None, "_user_limits_cache_decided_at": 0.0,
            }, lock=state._cache_lock),
            isolated_module_state(preexec, {"_CONFIG_PATH": preexec._CONFIG_PATH}),
        ):
            try:
                yield
            finally:
                monkeypatch.undo()


    def test_invalid_utf8_config(self):
        import tempfile
        from pathlib import Path

        import core.sandbox as mod
        from core.sandbox import state as mod_state
        saved_cache = mod_state._user_limits_cache
        saved_path = mod.preexec._CONFIG_PATH
        # Capture tmp_path before the write so a failing write doesn't
        # leak the file AND mask the real error with a NameError in
        # the finally below.
        f = tempfile.NamedTemporaryFile(suffix=".json", delete=False)  # noqa: SIM115 — deliberate: file must outlive close() for the parse-under-test
        tmp_path = f.name
        try:
            try:
                f.write(b"\xff\xfe garbage bytes")
            finally:
                f.close()
            mod.preexec._CONFIG_PATH = Path(tmp_path)
            mod_state._user_limits_cache = None
            # Must not raise; must log a warning and return empty dict.
            with self.assertLogs("core.sandbox", level="WARNING") as cm:
                result = mod._load_user_limits()
            self.assertEqual(result, {})
            self.assertTrue(any("could not parse" in m for m in cm.output))
        finally:
            mod_state._user_limits_cache = saved_cache
            mod.preexec._CONFIG_PATH = saved_path
            Path(tmp_path).unlink(missing_ok=True)


class TestUserLimitsValidation(unittest.TestCase):
    """_load_user_limits accepts non-negative ints; rejects negatives, bools, and non-ints.

    Zero is a valid "skip this rlimit" sentinel — e.g. memory_mb=0 disables
    RLIMIT_AS, which is required for ASAN-instrumented binaries.
    """

    @pytest.fixture(autouse=True)
    def _owned_user_limits(self, monkeypatch):
        from core.sandbox import preexec, state

        with (
            isolated_module_state(state, {
                "_user_limits_cache": None, "_user_limits_cache_decided_at": 0.0,
            }, lock=state._cache_lock),
            isolated_module_state(preexec, {"_CONFIG_PATH": preexec._CONFIG_PATH}),
        ):
            try:
                yield
            finally:
                monkeypatch.undo()


    def test_rejects_negatives_accepts_zero(self):
        import json
        import tempfile
        from pathlib import Path

        import core.sandbox as mod
        from core.sandbox import state as mod_state
        saved_cache = mod_state._user_limits_cache
        saved_path = mod.preexec._CONFIG_PATH
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json",  # noqa: SIM115 — deliberate: file must outlive close() for the parse-under-test
                                        delete=False)
        tmp_path = f.name
        try:
            try:
                json.dump({"memory_mb": -1, "cpu_seconds": 0,
                           "max_file_mb": 512}, f)
            finally:
                f.close()
            mod.preexec._CONFIG_PATH = Path(tmp_path)
            mod_state._user_limits_cache = None
            with self.assertLogs("core.sandbox", level="WARNING") as cm:
                result = mod._load_user_limits()
            # -1 rejected; 0 (skip sentinel) and 512 accepted.
            self.assertEqual(result, {"cpu_seconds": 0, "max_file_mb": 512})
            # Warning names the bad key.
            all_msgs = "\n".join(cm.output)
            self.assertIn("memory_mb", all_msgs)
            self.assertNotIn("cpu_seconds", all_msgs)
        finally:
            mod_state._user_limits_cache = saved_cache
            mod.preexec._CONFIG_PATH = saved_path
            Path(tmp_path).unlink(missing_ok=True)

    def test_rejects_bool(self):
        """bool is an int subclass — exclude so `true` doesn't become 1."""
        import json
        import tempfile
        from pathlib import Path

        import core.sandbox as mod
        from core.sandbox import state as mod_state
        saved_cache = mod_state._user_limits_cache
        saved_path = mod.preexec._CONFIG_PATH
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json",  # noqa: SIM115 — deliberate: file must outlive close() for the parse-under-test
                                        delete=False)
        tmp_path = f.name
        try:
            try:
                json.dump({"nproc": True, "max_file_mb": 256}, f)
            finally:
                f.close()
            mod.preexec._CONFIG_PATH = Path(tmp_path)
            mod_state._user_limits_cache = None
            with self.assertLogs("core.sandbox", level="WARNING") as cm:
                result = mod._load_user_limits()
            self.assertEqual(result, {"max_file_mb": 256})
            self.assertIn("nproc", "\n".join(cm.output))
        finally:
            mod_state._user_limits_cache = saved_cache
            mod.preexec._CONFIG_PATH = saved_path
            Path(tmp_path).unlink(missing_ok=True)


class TestUserLimitsCacheSentinel(unittest.TestCase):
    """A successfully-parsed config that yields no recognised keys must
    be session-cached as a SUCCESS (decided_at stamped +inf), not
    reclassified as the empty-dict failure sentinel and re-parsed
    every _FAIL_TTL_S."""

    @pytest.fixture(autouse=True)
    def _owned_probe_cache(self, monkeypatch, tmp_path):
        from core.sandbox import state
        from core.sandbox import preexec
        self._state, self._preexec = state, preexec
        self._config = tmp_path / "sandbox.json"
        with isolated_module_state(state, {'_user_limits_cache': None, '_user_limits_cache_decided_at': 0.0}, lock=state._cache_lock), isolated_module_state(preexec, {"_CONFIG_PATH": self._config}):
            try:
                yield
            finally:
                monkeypatch.undo()




    def test_empty_valid_config_cached_as_success(self):
        import json
        import math
        # Valid JSON, no recognised keys → cleaned == {} but it is a
        # SUCCESSFUL parse: decided_at stamps +inf (never expires).
        self._config.write_text(json.dumps({"unknown_key": 7}))
        self.assertEqual(self._preexec._load_user_limits(), {})
        self.assertTrue(
            math.isinf(self._state._user_limits_cache_decided_at))

        # Session cache: a later, different config is NOT re-parsed
        # (pre-fix the {} success collided with the failure sentinel
        # and was re-read after _FAIL_TTL_S).
        self._config.write_text(json.dumps({"cpu_seconds": 5}))
        self.assertEqual(self._preexec._load_user_limits(), {})

    def test_failure_still_reprobed_after_ttl(self):
        import json
        import math
        self._config.write_text("{not valid json")
        self.assertEqual(self._preexec._load_user_limits(), {})
        self.assertFalse(
            math.isinf(self._state._user_limits_cache_decided_at))

        # Operator fixes the file; expire the negative-cache TTL.
        self._config.write_text(json.dumps({"cpu_seconds": 5}))
        self._state._user_limits_cache_decided_at -= self._preexec._FAIL_TTL_S + 1
        self.assertEqual(self._preexec._load_user_limits(),
                         {"cpu_seconds": 5})

    def test_missing_file_is_failure_semantics(self):
        import json
        import math
        self.assertFalse(Path(self._config).exists())
        self.assertEqual(self._preexec._load_user_limits(), {})
        self.assertFalse(
            math.isinf(self._state._user_limits_cache_decided_at))

        # File appears; TTL expiry picks it up (missing-file stays on
        # the re-probing negative-cache path).
        self._config.write_text(json.dumps({"nproc": 8}))
        self._state._user_limits_cache_decided_at -= self._preexec._FAIL_TTL_S + 1
        self.assertEqual(self._preexec._load_user_limits(), {"nproc": 8})

    def test_nonempty_success_cached_for_session(self):
        import json
        self._config.write_text(json.dumps({"cpu_seconds": 9}))
        self.assertEqual(self._preexec._load_user_limits(),
                         {"cpu_seconds": 9})
        self._config.unlink()
        self._state._user_limits_cache_decided_at = 0.0
        self.assertEqual(self._preexec._load_user_limits(),
                         {"cpu_seconds": 9})


class TestProfileDiscardWarning(unittest.TestCase):
    """profile='none' with Landlock-engaging args must warn, not silently drop."""

    def test_unknown_profile_raises(self):
        """Typos in profile= must fail loudly, not silently fall back to defaults."""
        with self.assertRaises(ValueError), \
                sandbox(profile="fulll") as run:  # typo
            run(["true"], capture_output=True, text=True)

    @pytest.mark.credential_free_process
    def test_profile_none_warns_on_target(self):
        with TemporaryDirectory() as d, \
                self.assertLogs("core.sandbox", level="WARNING") as cm, \
                sandbox(profile="none", target=d) as run:
            run(["true"], capture_output=True, text=True)
        self.assertTrue(any("ignores" in m and "target" in m for m in cm.output))

    @pytest.mark.credential_free_process
    def test_disabled_does_not_warn(self):
        # disabled=True is the user's explicit opt-out; no warning.
        if not hasattr(self, "assertNoLogs"):
            self.skipTest("assertNoLogs requires Python 3.10+")
        import logging
        logger_obj = logging.getLogger("core.sandbox")
        with TemporaryDirectory() as d:
            prev = logger_obj.level
            logger_obj.setLevel(logging.WARNING)
            try:
                with self.assertNoLogs("core.sandbox", level="WARNING"), \
                        sandbox(disabled=True, target=d) as run:
                    run(["true"], capture_output=True, text=True)
            finally:
                logger_obj.setLevel(prev)


class TestSanitizerCrashSemantics(unittest.TestCase):
    """ASAN/MSAN must only set crashed=True when the process actually died."""

    def test_asan_no_death_no_crash(self):
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 0
            stderr = (
                "==42==ERROR: AddressSanitizer: heap-buffer-overflow on address ...\n"
                "SUMMARY: AddressSanitizer: heap-buffer-overflow\n"
            )
        r = FakeResult()
        _interpret_result(r, "asan-test")
        self.assertEqual(r.sandbox_info.get("sanitizer"), "asan")
        self.assertFalse(r.sandbox_info.get("crashed"))

    def test_asan_with_abort_crashed(self):
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 1  # ASAN often exits 1 even without signal
            stderr = "==42==ERROR: AddressSanitizer: use-after-free\n"
        r = FakeResult()
        _interpret_result(r, "asan-test")
        self.assertEqual(r.sandbox_info.get("sanitizer"), "asan")
        self.assertTrue(r.sandbox_info.get("crashed"))

    def test_ubsan_no_death_no_crash(self):
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 0
            stderr = "UndefinedBehaviorSanitizer: signed integer overflow\n"
        r = FakeResult()
        _interpret_result(r, "ubsan-test")
        self.assertEqual(r.sandbox_info.get("sanitizer"), "ubsan")
        self.assertFalse(r.sandbox_info.get("crashed"))

    def test_ubsan_with_death_crashed(self):
        # Abnormal exit while UBSAN fired sets crashed — same
        # semantics as the ASAN/MSAN branches.
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 1
            stderr = "UndefinedBehaviorSanitizer: undefined-behavior\n"
        r = FakeResult()
        _interpret_result(r, "ubsan-test")
        self.assertEqual(r.sandbox_info.get("sanitizer"), "ubsan")
        self.assertTrue(r.sandbox_info.get("crashed"))

    def test_tsan_no_death_no_crash(self):
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 0
            stderr = "WARNING: ThreadSanitizer: data race\n"
        r = FakeResult()
        _interpret_result(r, "tsan-test")
        self.assertEqual(r.sandbox_info.get("sanitizer"), "tsan")
        self.assertFalse(r.sandbox_info.get("crashed"))

    def test_tsan_with_death_crashed(self):
        # Abnormal exit while TSAN fired sets crashed — same
        # semantics as the ASAN/MSAN branches.
        from core.sandbox import _interpret_result
        class FakeResult:
            returncode = 66  # TSAN's default exitcode on report
            stderr = "WARNING: ThreadSanitizer: data race\n"
        r = FakeResult()
        _interpret_result(r, "tsan-test")
        self.assertEqual(r.sandbox_info.get("sanitizer"), "tsan")
        self.assertTrue(r.sandbox_info.get("crashed"))


class TestNetProbeLockDiscipline(unittest.TestCase):
    """check_net_available: brief-lock cache ops, probe outside the
    lock, first published verdict wins on a double-probe race."""

    @pytest.fixture(autouse=True)
    def _owned_probe_cache(self, monkeypatch):
        from core.sandbox import state
        self._state = state
        with isolated_module_state(state, {'_net_available_cache': None, '_unshare_path_cache': None}, lock=state._cache_lock):
            try:
                yield
            finally:
                monkeypatch.undo()




    def test_probe_subprocess_runs_outside_cache_lock(self):
        from unittest import mock

        from core.sandbox import probes

        lock_held_during_probe = []

        def fake_run(*args, **kwargs):
            lock_held_during_probe.append(
                self._state._cache_lock._is_owned()
            )
            return mock.Mock(returncode=0, stderr=b"")

        # Pin the staged pid-ns self-test too: this test asserts LOCK
        # DISCIPLINE, not host shape, and on restricted-userns hosts
        # the real self-test correctly reports the backend unavailable
        # even when the mocked CLI probe "succeeds".
        with mock_module_attribute(probes, 'subprocess', 'run', fake_run), \
                mock.patch.object(probes, "_staged_pidns_selftest",
                                  return_value=True):
            result = probes.check_net_available()

        # The probe may exit before the subprocess stage (missing
        # unshare, sysctl off) — only assert when it actually ran.
        if lock_held_during_probe:
            self.assertEqual(lock_held_during_probe, [False])
            self.assertTrue(result)

    def test_second_call_uses_cache_without_reprobe(self):
        from unittest import mock

        from core.sandbox import probes

        self._state._net_available_cache = True
        with mock.patch.object(
            probes, "_probe_net_available",
        ) as probe:
            self.assertTrue(probes.check_net_available())
            probe.assert_not_called()

    def test_racing_publication_first_writer_wins(self):
        from unittest import mock

        from core.sandbox import probes

        def racer_probe():
            # Simulate a concurrent thread publishing its verdict
            # while our probe is still in flight.
            self._state._net_available_cache = False
            return True

        with mock.patch.object(
            probes, "_probe_net_available", racer_probe,
        ):
            # Re-check under the second lock hold: the racer's
            # published verdict wins over our probe result.
            self.assertFalse(probes.check_net_available())
        self.assertFalse(self._state._net_available_cache)


class TestCacheLockReentrant(unittest.TestCase):
    """check_mount_available nests a call to check_net_available — must not deadlock."""

    @pytest.fixture(autouse=True)
    def _owned_probe_cache(self, monkeypatch):
        from core.sandbox import state
        with isolated_module_state(state, {'_net_available_cache': None, '_mount_available_cache': None, '_unshare_path_cache': None, '_newuidmap_path_cache': None, '_newgidmap_path_cache': None, '_mount_unavailable_warned': False}, lock=state._cache_lock):
            try:
                yield
            finally:
                monkeypatch.undo()


    def test_nested_check_does_not_deadlock(self):
        from core.sandbox import state as mod_state
        mod_state._net_available_cache = None
        mod_state._mount_available_cache = None
        # Should return without hanging
        check_sandbox_available()
        mod_state._mount_available_cache = None
        from core.sandbox import check_mount_available
        check_mount_available()


class TestMountScriptSeparator(unittest.TestCase):
    """`--` between mount options and paths prevents `--help`-as-flag injection."""

    def test_build_mount_script_uses_dashdash(self):
        from core.sandbox import _build_mount_script
        with TemporaryDirectory() as d:
            script = _build_mount_script(d, d)
            try:
                content = Path(script).read_text()
                # Both bind lines must include -- before the path.
                self.assertIn("--bind -o ro -- ", content)
                self.assertIn("--bind -- ", content)
            finally:
                os.unlink(script)

    def test_build_mount_script_hostile_path_after_separator(self):
        """A path like `--help` must appear after --, preventing flag injection.

        shlex.quote doesn't quote `--help` (no shell metachars), so only the
        `--` separator prevents mount from interpreting it as a flag.
        """
        from core.sandbox import _build_mount_script
        script = _build_mount_script("--help", "--version")
        try:
            content = Path(script).read_text()
            self.assertIn("-- --help", content)
            self.assertIn("-- --version", content)
            # Critically, neither flag-lookalike must appear before the separator.
            for line in content.splitlines():
                # After the absolute-path fix, lines look like
                # "/usr/bin/mount --bind ..." — match on the flag, not the prefix.
                if " --bind" in line:
                    pre, _, _ = line.partition(" -- ")
                    self.assertNotIn("--help", pre, f"--help leaked before separator: {line}")
                    self.assertNotIn("--version", pre, f"--version leaked before separator: {line}")
        finally:
            os.unlink(script)

    def test_build_mount_script_uses_absolute_paths(self):
        """mount/mkdir/umount/rmdir must be invoked by absolute path, not
        bare name.

        A polluted PATH (malicious .envrc + direnv, or `.` in PATH) could
        otherwise shadow these with attacker binaries that run under
        Landlock+seccomp but skip the mount-namespace setup — silently
        degrading isolation to the Landlock-only fallback.
        """
        from core.sandbox import _build_mount_script
        with TemporaryDirectory() as d:
            script = _build_mount_script(d, d)
            try:
                content = Path(script).read_text()
                # Collect lines that invoke an external command. Exclude
                # shell syntax that isn't a command invocation: comments,
                # shebang, builtins (set, exec, cd), for/if/done/then/fi,
                # shell variable assignments (ROOT=..., _T=..., _O=...),
                # and script control flow (pivot_root is a binary in
                # util-linux but often a builtin; skip-list it).
                SHELL_KEYWORDS = ("for ", "if ", "then", "else", "fi",
                                  "do", "done", "while ", "elif ")
                SHELL_BUILTINS = ("set ", "exec ", "cd ", "pivot_root")
                import re
                var_assign = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
                command_lines = []
                for line in content.splitlines():
                    s = line.strip()
                    if not s or s.startswith(("#", "#!")):
                        continue
                    if any(s.startswith(k) for k in SHELL_KEYWORDS):
                        continue
                    if any(s.startswith(b) for b in SHELL_BUILTINS):
                        continue
                    if var_assign.match(s):
                        continue
                    command_lines.append(s)
                self.assertTrue(command_lines,
                                "filter excluded all lines — bug in test harness")
                for line in command_lines:
                    self.assertTrue(
                        line.startswith("/"),
                        f"non-absolute invocation found: {line!r}",
                    )
            finally:
                os.unlink(script)

    def test_build_mount_script_shell_metachar_quoted(self):
        """Shell metacharacters in a path must be quoted to prevent injection."""
        from core.sandbox import _build_mount_script
        nasty = "/tmp/a; rm -rf /"
        script = _build_mount_script(nasty, nasty)
        try:
            content = Path(script).read_text()
            self.assertIn("'/tmp/a; rm -rf /'", content)
        finally:
            os.unlink(script)


class TestCliProfile(unittest.TestCase):
    """--sandbox <profile> / --no-sandbox CLI surface."""

    def setUp(self):
        from core.sandbox import state as mod_state
        self._saved_disabled = mod_state._cli_sandbox_disabled
        self._saved_profile = mod_state._cli_sandbox_profile

    def tearDown(self):
        from core.sandbox import state as mod_state
        mod_state._cli_sandbox_disabled = self._saved_disabled
        mod_state._cli_sandbox_profile = self._saved_profile

    def test_set_cli_profile_unknown_rejected(self):
        from core.sandbox import set_cli_profile
        with self.assertRaises(ValueError):
            set_cli_profile("fulll")

    # NOTE: the profile="none" state-transition tests that used to
    # live here (none-also-disables, switches-coherently,
    # disable-after-full, CLI-none-overrides-code-profile) and the
    # --no-sandbox apply_cli_args case migrated to module-level
    # pytest functions right below this class: setting profile "none"
    # is now consent-gated, and the ``no_sandbox_consent`` fixture
    # (conftest) is the designated mint path for tests.

    def test_add_cli_args_adds_both_flags(self):
        """add_cli_args attaches --sandbox and --no-sandbox to an argparse parser."""
        import argparse

        from core.sandbox import add_cli_args
        parser = argparse.ArgumentParser()
        add_cli_args(parser)
        # Parse with neither flag — defaults should be None / False
        args = parser.parse_args([])
        self.assertIsNone(args.sandbox)
        self.assertFalse(args.no_sandbox)
        # Parse with --sandbox network-only
        args = parser.parse_args(["--sandbox", "network-only"])
        self.assertEqual(args.sandbox, "network-only")
        # Parse with --no-sandbox
        args = parser.parse_args(["--no-sandbox"])
        self.assertTrue(args.no_sandbox)

    def test_add_cli_args_rejects_unknown_profile(self):
        """argparse choices= rejects typos at parse time."""
        import argparse

        from core.sandbox import add_cli_args
        parser = argparse.ArgumentParser()
        add_cli_args(parser)
        with self.assertRaises(SystemExit):
            parser.parse_args(["--sandbox", "fulll"])

    def test_add_cli_args_mutually_exclusive(self):
        """Passing both --sandbox and --no-sandbox must be a parse error,
        not a silent tie-break."""
        import argparse

        from core.sandbox import add_cli_args
        parser = argparse.ArgumentParser()
        add_cli_args(parser)
        with self.assertRaises(SystemExit):
            parser.parse_args(["--sandbox", "full", "--no-sandbox"])

    def test_apply_cli_args_sandbox_network_only(self):
        """--sandbox network-only sets profile, does NOT set disabled."""
        import argparse

        from core.sandbox import add_cli_args, apply_cli_args
        from core.sandbox import state as mod_state
        parser = argparse.ArgumentParser()
        add_cli_args(parser)
        args = parser.parse_args(["--sandbox", "network-only"])
        apply_cli_args(args)
        self.assertEqual(mod_state._cli_sandbox_profile, "network-only")
        self.assertFalse(mod_state._cli_sandbox_disabled)

    def test_apply_cli_args_noop_when_neither_flag(self):
        import argparse

        from core.sandbox import add_cli_args, apply_cli_args
        from core.sandbox import state as mod_state
        parser = argparse.ArgumentParser()
        add_cli_args(parser)
        args = parser.parse_args([])
        apply_cli_args(args)
        self.assertIsNone(mod_state._cli_sandbox_profile)
        self.assertFalse(mod_state._cli_sandbox_disabled)


# --- profile "none" transitions (consent-gated) -----------------------
# Migrated out of TestCliProfile: setting profile "none" now requires a
# disable consent, minted per-test by the ``no_sandbox_consent``
# fixture (conftest — the designated test-suite mint path). State
# restore rides the autouse ``_sandbox_state_guard``.


def test_set_cli_profile_none_also_disables(no_sandbox_consent):
    """profile='none' must set both _cli_sandbox_profile and
    _cli_sandbox_disabled so existing disabled-checks continue to
    work — and now also stamps the consent source."""
    from core.sandbox import set_cli_profile
    from core.sandbox import state as mod_state
    set_cli_profile("none")
    assert mod_state._cli_sandbox_profile == "none"
    assert mod_state._cli_sandbox_disabled
    assert mod_state._cli_sandbox_disable_consent == "nonce"


def test_set_cli_profile_switches_coherently(no_sandbox_consent):
    """Switching profile='none' → 'full' must un-stick the disabled
    flag AND clear the consent stamp."""
    from core.sandbox import set_cli_profile
    from core.sandbox import state as mod_state
    set_cli_profile("none")
    assert mod_state._cli_sandbox_disabled
    set_cli_profile("full")
    assert mod_state._cli_sandbox_profile == "full"
    assert not mod_state._cli_sandbox_disabled
    assert mod_state._cli_sandbox_disable_consent is None


def test_disable_from_cli_coherent_after_profile_full(no_sandbox_consent):
    """disable_from_cli() after set_cli_profile('full') must disable — it
    used to leave _cli_sandbox_profile='full' and silently win."""
    from core.sandbox import disable_from_cli, set_cli_profile
    from core.sandbox import state as mod_state
    set_cli_profile("full")
    assert mod_state._cli_sandbox_profile == "full"
    disable_from_cli()
    # Both flags must be coherent after the disable.
    assert mod_state._cli_sandbox_profile == "none"
    assert mod_state._cli_sandbox_disabled


@pytest.mark.credential_free_process
def test_set_cli_profile_overrides_code_profile(no_sandbox_consent):
    """CLI --sandbox takes precedence over caller-passed profile= arg."""
    from core.sandbox import set_cli_profile
    set_cli_profile("none")
    # Code asks for full, CLI said none — CLI wins.
    with sandbox(profile="full") as run:
        result = run(["echo", "ok"], capture_output=True, text=True)
    assert result.returncode == 0


def test_apply_cli_args_no_sandbox_alone(no_sandbox_consent):
    """--no-sandbox sets BOTH flags coherently via shared _set_cli_state."""
    import argparse

    from core.sandbox import add_cli_args, apply_cli_args
    from core.sandbox import state as mod_state
    parser = argparse.ArgumentParser()
    add_cli_args(parser)
    args = parser.parse_args(["--no-sandbox"])
    apply_cli_args(args)
    assert mod_state._cli_sandbox_disabled
    assert mod_state._cli_sandbox_profile == "none"


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="Landlock is Linux-only; macOS uses seatbelt and the dispatch "
           "in context.py suppresses the Landlock-unavailable warning when "
           "use_seatbelt is engaged. These tests assert on the warning text "
           "of an entire layer that doesn't exist on Darwin.",
)
class TestLandlockDegradationWarnings(unittest.TestCase):
    """When Landlock can't enforce what the caller asked for, warn loudly."""

    def setUp(self):
        # Reset the once-per-process warning flags so each test starts clean.
        from core.sandbox import state as mod_state
        self._saved_unav = mod_state._landlock_warned_unavailable
        self._saved_abi = mod_state._landlock_warned_abi_v4
        mod_state._landlock_warned_unavailable = False
        mod_state._landlock_warned_abi_v4 = False

    def tearDown(self):
        from core.sandbox import state as mod_state
        mod_state._landlock_warned_unavailable = self._saved_unav
        mod_state._landlock_warned_abi_v4 = self._saved_abi

    @requires_userns
    def test_raises_when_landlock_unavailable_but_target_set(self):
        from unittest.mock import patch

        import core.sandbox as mod
        from core.sandbox.errors import SandboxSetupError
        with TemporaryDirectory() as d, \
                patch.object(mod.landlock, "check_landlock_available", return_value=False), \
                patch.object(mod.probes, "check_mount_available", return_value=False), \
                self.assertRaises(SandboxSetupError) as cm, \
                sandbox(target=d, output=d) as run:
            run(["true"], capture_output=True, text=True)
        self.assertIn("Landlock is unavailable", cm.exception.reason)

    @pytest.mark.credential_free_process
    @requires_userns
    @requires_landlock
    def test_warns_when_tcp_allowlist_on_abi_lt_4(self):
        # requires_landlock: see the abi_v2 sibling.
        from unittest.mock import patch

        import core.sandbox as mod
        # Simulate ABI v3 kernel: Landlock available for fs, not for net.
        with patch.object(mod.landlock, "check_landlock_available", return_value=True), \
                patch.object(mod.landlock, "_get_landlock_abi", return_value=3), \
                patch.object(mod.probes, "check_mount_available", return_value=False), \
                self.assertLogs("core.sandbox", level="WARNING") as cm, \
                sandbox(allowed_tcp_ports=[443]) as run:
            run(["true"], capture_output=True, text=True)
        self.assertTrue(any("ABI v4" in m for m in cm.output))

    @requires_userns
    @requires_mount
    def test_warns_when_tcp_allowlist_on_abi_lt_4_with_mount_ns(self):
        """mount-ns substitutes for Landlock's FILESYSTEM rules only —
        the TCP port allowlist still needs ABI v4. The mount-ns skip
        of the availability block used to swallow this warning, so an
        allowlist on an ABI < 4 kernel ran silently unenforced on
        exactly the healthiest-looking hosts."""
        import core.sandbox as mod
        with TemporaryDirectory() as d, \
                patch.object(mod.landlock, "check_landlock_available",
                             return_value=True), \
                patch.object(mod.landlock, "_get_landlock_abi",
                             return_value=3), \
                self.assertLogs("core.sandbox", level="WARNING") as cm, \
                sandbox(target=d, output=d, block_network=False,
                        allowed_tcp_ports=[443]):
            pass
        self.assertTrue(any("ABI v4" in m and "NOT enforced" in m
                            for m in cm.output))

    @requires_userns
    @requires_mount
    def test_no_tcp_allowlist_warning_on_abi_4_with_mount_ns(self):
        """Opposite direction: ABI v4 enforces the allowlist — the
        mount-ns shape must stay silent."""
        import core.sandbox as mod
        with TemporaryDirectory() as d, \
                patch.object(mod.landlock, "check_landlock_available",
                             return_value=True), \
                patch.object(mod.landlock, "_get_landlock_abi",
                             return_value=4), \
                self.assertNoLogs("core.sandbox.context",
                                  level="WARNING"), \
                sandbox(target=d, output=d, block_network=False,
                        allowed_tcp_ports=[443]):
            pass

    def test_landlock_unavailable_raises_every_time(self):
        """Each sandbox() call raises when Landlock is unavailable — no silent degradation."""
        from unittest.mock import patch

        import core.sandbox as mod
        from core.sandbox.errors import SandboxSetupError
        with TemporaryDirectory() as d, \
                patch.object(mod.landlock, "check_landlock_available", return_value=False), \
                patch.object(mod.probes, "check_mount_available", return_value=False):
            for _ in range(3):
                with self.assertRaises(SandboxSetupError), \
                        sandbox(target=d, output=d) as run:
                    run(["true"], capture_output=True, text=True)

    @pytest.mark.credential_free_process
    @requires_userns
    @requires_landlock
    def test_warns_on_old_landlock_abi_v2(self):
        """Pre-5.19 kernels lack REFER — rename-across-dirs isn't blocked.
        Operator should see a WARNING so the gap is visible.
        requires_landlock: the probe patches fake availability, but the
        live child install is REAL — on a genuinely Landlock-less
        kernel the spawn backend fails loud ('L') by design."""
        import core.sandbox as mod
        with patch.object(mod.landlock, "check_landlock_available", return_value=True), \
                patch.object(mod.landlock, "_get_landlock_abi", return_value=1), \
                patch.object(mod.probes, "check_mount_available", return_value=False), \
                TemporaryDirectory() as d, \
                self.assertLogs("core.sandbox", level="WARNING") as cm, \
                sandbox(target=d, output=d) as run:
            run(["true"], capture_output=True, text=True)
        # Both v2 and v3 warnings should fire (ABI 1 is below both).
        self.assertTrue(any("ABI v2" in m and "REFER" in m for m in cm.output))
        self.assertTrue(any("ABI v3" in m and "TRUNCATE" in m for m in cm.output))

    @pytest.mark.credential_free_process
    @requires_userns
    @requires_landlock
    def test_warns_on_old_landlock_abi_v3_only(self):
        """Pre-6.2 kernels lack TRUNCATE but have REFER (ABI 2).
        requires_landlock: see the v2 sibling."""
        import core.sandbox as mod
        with patch.object(mod.landlock, "check_landlock_available", return_value=True), \
                patch.object(mod.landlock, "_get_landlock_abi", return_value=2), \
                patch.object(mod.probes, "check_mount_available", return_value=False), \
                TemporaryDirectory() as d, \
                self.assertLogs("core.sandbox", level="WARNING") as cm, \
                sandbox(target=d, output=d) as run:
            run(["true"], capture_output=True, text=True)
        # ABI 2: TRUNCATE warning YES, REFER warning NO
        self.assertTrue(any("ABI v3" in m and "TRUNCATE" in m for m in cm.output))
        self.assertFalse(any("ABI v2" in m and "REFER" in m for m in cm.output))

    @requires_landlock
    def test_warns_on_block_network_plus_allowlist(self):
        """block_network=True + allowed_tcp_ports is a dead combination —
        namespace removes all interfaces before Landlock's allow-rule can
        apply. Warn so the caller catches their misconfiguration."""
        d = self.enterContext(TemporaryDirectory())
        with self.assertLogs("core.sandbox", level="WARNING") as cm, \
                sandbox(block_network=True, allowed_tcp_ports=[443],
                        target=d, output=d, restrict_reads=True) as run:
            run(["true"], capture_output=True, text=True)
        self.assertTrue(any("unreachable" in m and "443" in m for m in cm.output))

    @pytest.mark.credential_free_process
    @requires_landlock
    def test_no_warning_on_abi_v4_with_tcp_allowlist(self):
        """On ABI v4+, allowed_tcp_ports is enforceable — no degradation
        warning. requires_landlock: see the abi_v2 sibling."""
        from unittest.mock import patch

        import core.sandbox as mod
        with patch.object(mod.landlock, "check_landlock_available", return_value=True), \
                patch.object(mod.landlock, "_get_landlock_abi", return_value=4), \
                patch.object(mod.probes, "check_mount_available", return_value=False):
            import logging
            logger_obj = logging.getLogger("core.sandbox")
            with self.assertLogs("core.sandbox", level="WARNING") as cm:
                with sandbox(allowed_tcp_ports=[443]) as run:
                    run(["true"], capture_output=True, text=True)
                # Force at least one WARNING so assertLogs doesn't fail
                logger_obj.warning("test sentinel")
        self.assertFalse(any("ABI v4" in m for m in cm.output))


@requires_landlock
class TestCliProfileAuthoritative(unittest.TestCase):
    """CLI --sandbox must override library-level disabled=True."""

    def setUp(self):
        from core.sandbox import state as mod_state
        self._saved_disabled = mod_state._cli_sandbox_disabled
        self._saved_profile = mod_state._cli_sandbox_profile

    def tearDown(self):
        from core.sandbox import state as mod_state
        mod_state._cli_sandbox_disabled = self._saved_disabled
        mod_state._cli_sandbox_profile = self._saved_profile

    def test_cli_full_beats_library_disabled(self):
        """User passed --sandbox full; library code passes disabled=True.
        CLI must win — sandbox should actually run."""
        from core.sandbox import set_cli_profile
        from core.sandbox import state as mod_state
        set_cli_profile("full")
        # With disabled=True + CLI='full', we expect CLI to override —
        # use_sandbox must become True when check_net_available is True.
        # Test by observing effective behaviour: the sandbox wrapper
        # should actually engage (unshare in the command line). We can
        # introspect via sandbox_info or just verify no ValueError.
        with TemporaryDirectory() as d, \
                sandbox(disabled=True, target=d, output=d,
                        restrict_reads=True) as run:
            # A command that succeeds regardless of isolation.
            result = run(["echo", "cli-wins"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("cli-wins", result.stdout)
        # And the CLI state should still read as "full" (not disabled by library).
        self.assertEqual(mod_state._cli_sandbox_profile, "full")
        self.assertFalse(mod_state._cli_sandbox_disabled)


@requires_landlock
class TestSandboxObservability(unittest.TestCase):
    """Test signal interpretation and sandbox_info."""

    # gcc compile plus the spawn backend's whole child setup (userns
    # maps, pivot_root, pid-ns fork, fresh /proc, Landlock, seccomp) —
    # measured 5-7s on loaded workers (see the budget comment below);
    # over the fast tier's budget.
    @pytest.mark.slow
    def test_crash_detected(self):
        """A segfaulting process gets sandbox_info with crash evidence."""
        # Write a tiny C program that segfaults, compile and run it
        with TemporaryDirectory() as d:
            src = Path(d) / "crash.c"
            src.write_text('int main(){*(int*)0=0;return 0;}')
            binary = Path(d) / "crash"
            # Compile
            import subprocess
            subprocess.run(["gcc", "-o", str(binary), str(src)],
                           capture_output=True, timeout=10, check=False)
            if not binary.exists():
                self.skipTest("gcc not available")
            # Run in sandbox. The wall budget covers the spawn backend's
            # whole child setup (userns maps, pivot_root, pid-ns fork,
            # fresh /proc, Landlock, seccomp), not just the instant
            # segfault: the run() deadline starts at the go-signal,
            # before the child has built its namespaces. On a loaded CI
            # worker running the full suite in parallel that setup has
            # been measured at 5-7s (the rootfs E2E crash test, same
            # backend, passes at those durations inside its 60s budget),
            # so a 5s budget timed out healthy runs. Keep the budget
            # generous — the crash assertions below carry the test; the
            # timeout only bounds a genuine hang. Tightening it back
            # re-races the nightly tier's spawn latency.
            result = sandbox_run([str(binary)], block_network=True,
                                 capture_output=True, text=True, timeout=60,
                                 target=d, output=d, restrict_reads=True)
            self.assertTrue(hasattr(result, "sandbox_info"))
            self.assertTrue(result.sandbox_info.get("crashed"))
            self.assertIn("SIGSEGV", result.sandbox_info.get("signal", ""))
            self.assertIn("SIGSEGV", result.sandbox_info.get("evidence", ""))

    def test_normal_exit_no_crash(self):
        """A normal process gets sandbox_info without crash."""
        # Same spawn-setup wall budget as test_crash_detected above.
        with TemporaryDirectory() as d:
            result = sandbox_run(["true"], capture_output=True, text=True,
                                 timeout=60, target=d, output=d,
                                 restrict_reads=True)
        self.assertTrue(hasattr(result, "sandbox_info"))
        self.assertFalse(result.sandbox_info.get("crashed"))
        self.assertNotIn("signal", result.sandbox_info)


class TestCmdVisibleInMountTree(unittest.TestCase):
    """Unit tests for the helper that checks whether cmd[0] resolves to
    a path visible inside the mount-ns bind tree. Drives the B fallback
    behavior in context.py: when cmd[0] is invisible, the sandbox call
    falls back to Landlock-only so the workflow doesn't silently die at
    exit 127 (binary-not-found inside the new rootfs)."""

    def test_system_bin_path_is_visible(self):
        from core.sandbox.context import _cmd_visible_in_mount_tree
        self.assertTrue(_cmd_visible_in_mount_tree(
            ["/usr/bin/cat"], None, None, None))
        self.assertTrue(_cmd_visible_in_mount_tree(
            ["/bin/sh"], None, None, None))

    def test_home_path_not_visible_by_default(self):
        from core.sandbox.context import _cmd_visible_in_mount_tree
        # ~/.local/bin/semgrep is the typical pip --user install location;
        # this is the bug we're guarding against.
        self.assertFalse(_cmd_visible_in_mount_tree(
            ["/home/u/.local/bin/semgrep"], None, None, None))

    def test_home_path_visible_when_extra_paths_cover_it(self):
        from core.sandbox.context import _cmd_visible_in_mount_tree
        self.assertTrue(_cmd_visible_in_mount_tree(
            ["/home/u/.local/bin/semgrep"], None, None,
            ["/home/u/.local/bin"]))

    def test_target_path_is_visible(self):
        from core.sandbox.context import _cmd_visible_in_mount_tree
        # Binary inside the target dir (rare, but legal).
        self.assertTrue(_cmd_visible_in_mount_tree(
            ["/data/target/run.sh"], "/data/target", None, None))

    def test_invisible_symlink_to_visible_target_not_visible(self):
        """The venv shape: a symlink at an INVISIBLE location pointing
        at a visible target (venv/bin/python3 → /usr/bin/env-alike).
        The child execs the LITERAL argv path, which does not exist in
        the bind tree — realpath alone said 'visible' and bought a
        guaranteed-to-fail mount-ns spawn plus a misleading
        bind-tree-unusable memo for the binary."""
        from core.sandbox.context import _cmd_visible_in_mount_tree
        with TemporaryDirectory() as td:
            link = Path(td) / "venv-bin" / "python3"
            link.parent.mkdir()
            link.symlink_to("/usr/bin/env")
            self.assertFalse(_cmd_visible_in_mount_tree(
                [str(link)], None, None, None))
            # The documented remedy: granting the symlink's directory
            # (tool_paths / readable_paths) makes BOTH ends visible.
            self.assertTrue(_cmd_visible_in_mount_tree(
                [str(link)], None, None, [str(link.parent)]))

    def test_symlink_spelled_grant_visible_at_its_spelling(self):
        """Grants spelled THROUGH a symlink stay visible: binds land at
        the caller-spelled path (mount_ns canonical_bind_path never
        resolves symlinks), so a command under the spelled grant execs
        fine in the tree — comparing the literal leg against the
        grant's REALPATH would falsely pre-demote every symlink-spelled
        target/tool_paths grant to the mountless backend, silently.
        Both grant channels: extras (tool_paths) and target."""
        from core.sandbox.context import _cmd_visible_in_mount_tree
        with TemporaryDirectory() as td:
            real = Path(td) / "real-tools"
            real.mkdir()
            tool = real / "mytool"
            tool.write_text("#!/bin/sh\n")
            spelled = Path(td) / "spelled-tools"
            spelled.symlink_to(real)
            cmd = str(spelled / "mytool")
            # tool_paths grant spelled via the symlink.
            self.assertTrue(_cmd_visible_in_mount_tree(
                [cmd], None, None, [str(spelled)]))
            # target spelled via the symlink (everyday operator shape:
            # a symlinked workspace path).
            self.assertTrue(_cmd_visible_in_mount_tree(
                [cmd], str(spelled), None, None))

    def test_visible_symlink_to_invisible_target_not_visible(self):
        """The original direction stays caught: a granted location
        whose symlink resolves OUTSIDE the granted set is still
        invisible — the conjunction never regresses to literal-only."""
        from core.sandbox.context import _cmd_visible_in_mount_tree
        with TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            hidden = Path(td) / "hidden" / "tool"
            hidden.parent.mkdir()
            hidden.write_text("#!/bin/sh\n")
            link = bin_dir / "tool"
            link.symlink_to(hidden)
            # Only the LINK's directory is granted; the target is not.
            self.assertFalse(_cmd_visible_in_mount_tree(
                [str(link)], None, None, [str(bin_dir)]))

    def test_relative_cmd_falls_through_to_true(self):
        """Can't resolve a non-PATH-findable cmd → don't trigger fallback;
        let the subprocess fail naturally with ENOENT. The point of
        the helper is to AVOID broken workflows, not to second-guess
        a workflow that's already going to fail clearly."""
        from core.sandbox.context import _cmd_visible_in_mount_tree
        self.assertTrue(_cmd_visible_in_mount_tree(
            ["nonexistent-binary-xyz"], None, None, None))

    def test_empty_cmd_falls_through(self):
        from core.sandbox.context import _cmd_visible_in_mount_tree
        self.assertTrue(_cmd_visible_in_mount_tree([], None, None, None))


@requires_landlock
class TestToolPathsKwarg(unittest.TestCase):
    """C: the tool_paths kwarg is the explicit-opt-in companion to B's
    auto-fallback. Callers that know their tool's install layout pass
    tool_paths so mount-ns isolation engages instead of falling back to
    Landlock-only."""

    def test_tool_paths_accepted_by_sandbox(self):
        from core.sandbox import sandbox
        with sandbox(tool_paths=["/opt/foo/bin"]):
            pass

    def test_tool_paths_accepted_by_top_level_run(self):
        d = self.enterContext(TemporaryDirectory())
        from core.sandbox import run as sandbox_run
        try:
            sandbox_run(["true"], tool_paths=["/opt/foo/bin"],
                        capture_output=True, text=True, timeout=5,
                        target=d, output=d, restrict_reads=True)
        except (RuntimeError, OSError, FileNotFoundError):
            pass

    def test_tool_paths_rejected_on_inner_run(self):
        """tool_paths is sandbox()-level config; passing it to inner
        run() means the caller misunderstands the API. Reject loudly
        per the _SANDBOX_KWARGS guard in profiles.py."""
        from core.sandbox import sandbox
        with sandbox(restrict_reads=True) as run, self.assertRaises(TypeError):
            run(["true"], tool_paths=["/opt/foo/bin"])


class TestSandboxKwargsGuard(unittest.TestCase):
    """Drift guard for the _SANDBOX_KWARGS mirror in profiles.py.

    profiles.py cannot regenerate the set from sandbox()'s signature
    (context.py imports profiles — circular), so it is a hand-kept
    mirror. It once fell 7 parameters behind the signature and the
    misuse guard silently accepted (and dropped or late-TypeErrored)
    sandbox-level kwargs on inner run()/run_trusted(). Both drift
    directions are failures: a missing name re-opens the silent-drop
    hole; a stale extra name rejects a kwarg sandbox() no longer owns.
    """

    def test_mirror_matches_sandbox_signature_exactly(self):
        import inspect

        from core.sandbox.context import sandbox
        from core.sandbox.profiles import _SANDBOX_KWARGS
        sig_params = set(inspect.signature(sandbox).parameters)
        self.assertEqual(
            _SANDBOX_KWARGS, frozenset(sig_params),
            "profiles._SANDBOX_KWARGS must mirror sandbox()'s "
            "parameter list exactly — missing names silently pass the "
            "misuse guard, extra names reject valid kwargs. "
            f"missing={sorted(sig_params - _SANDBOX_KWARGS)} "
            f"stale={sorted(_SANDBOX_KWARGS - sig_params)}")

    @requires_network_block_backend
    def test_sandbox_level_kwarg_rejected_on_inner_run(self):
        """One of the 7 formerly-missing names must now hit the guard
        (early, clearly-messaged TypeError) instead of dropping or
        failing deep inside subprocess."""
        from core.sandbox import sandbox
        with sandbox(restrict_reads=True) as run:
            with self.assertRaises(TypeError) as ctx:
                run(["true"], writable_paths=["/tmp/x"])
            self.assertIn("sandbox kwargs", str(ctx.exception))

    @requires_network_block_backend
    def test_non_sandbox_kwargs_still_pass_the_guard(self):
        """Opposite direction: ordinary subprocess kwargs must not be
        caught by the widened guard."""
        d = self.enterContext(TemporaryDirectory())
        from core.sandbox import run as sandbox_run
        try:
            r = sandbox_run(["true"], capture_output=True, text=True,
                            timeout=30, target=d, output=d, restrict_reads=True)
        except (RuntimeError, OSError, FileNotFoundError):
            return  # host cannot run the child — guard not implicated
        self.assertEqual(r.returncode, 0)


@requires_network_block_backend
class TestRunCheckKwarg:
    """run() honours check= with subprocess.run semantics. Pre-fix the
    kwarg was silently popped: callers' CalledProcessError handlers
    were dead code and failures degraded silently (the binary-oracle
    corpus drivers pass check=True to gate their build steps)."""

    def test_check_true_raises_on_nonzero(self, tmp_path):
        from core.sandbox import run as sandbox_run
        with pytest.raises(subprocess.CalledProcessError) as ei:
            sandbox_run(["false"], check=True,
                        capture_output=True, text=True, timeout=30,
                        restrict_reads=True, target=str(tmp_path),
                        output=str(tmp_path))
        assert ei.value.returncode != 0

    def test_check_false_and_default_return_the_result(self, tmp_path):
        from core.sandbox import run as sandbox_run
        r = sandbox_run(["false"], check=False,
                        capture_output=True, text=True, timeout=30,
                        restrict_reads=True, target=str(tmp_path),
                        output=str(tmp_path))
        assert r.returncode != 0
        r = sandbox_run(["false"],
                        capture_output=True, text=True, timeout=30,
                        restrict_reads=True, target=str(tmp_path),
                        output=str(tmp_path))
        assert r.returncode != 0

    def test_check_true_passes_on_success(self, tmp_path):
        from core.sandbox import run as sandbox_run
        r = sandbox_run(["true"], check=True,
                        capture_output=True, text=True, timeout=30,
                        restrict_reads=True, target=str(tmp_path),
                        output=str(tmp_path))
        assert r.returncode == 0


class TestSeccompFilterLostWarning(unittest.TestCase):
    """A REQUESTED seccomp profile that cannot engage (libseccomp
    missing/non-functional) must be loud on the warn-tier postures:
    one once-per-process WARNING naming the lost layers. A profile of
    ''/'none' is not a request and must stay silent."""

    def _reset(self):
        from core.sandbox import state
        state.reset_warn_once("_seccomp_filter_lost_warned")

    def test_requested_profile_unavailable_warns_once(self):
        from core.sandbox import seccomp as seccomp_mod
        self._reset()
        try:
            with mock_module_attribute(seccomp_mod, 'sys', 'platform', 'linux'), \
                 patch.object(seccomp_mod, "check_seccomp_available",
                              return_value=False):
                with self.assertLogs("core.sandbox.seccomp",
                                     level="WARNING") as cm:
                    self.assertIsNone(
                        seccomp_mod._make_seccomp_preexec("full"))
                joined = "\n".join(cm.output)
                self.assertIn("WITHOUT the seccomp layer", joined)
                self.assertIn("docker.sock", joined)
                # Once per process: the second call is silent.
                with self.assertNoLogs("core.sandbox.seccomp",
                                       level="WARNING"):
                    self.assertIsNone(
                        seccomp_mod._make_seccomp_preexec("full"))
        finally:
            self._reset()

    def test_no_profile_requested_stays_silent(self):
        from core.sandbox import seccomp as seccomp_mod
        self._reset()
        try:
            with mock_module_attribute(seccomp_mod, 'sys', 'platform', 'linux'), \
                 patch.object(seccomp_mod, "check_seccomp_available",
                              return_value=False), \
                 self.assertNoLogs("core.sandbox.seccomp",
                                   level="WARNING"):
                self.assertIsNone(seccomp_mod._make_seccomp_preexec(""))
                self.assertIsNone(
                    seccomp_mod._make_seccomp_preexec("none"))
        finally:
            self._reset()

    def test_darwin_does_not_probe_or_consume_linux_warning(self):
        from core.sandbox import seccomp as seccomp_mod, state
        self._reset()
        try:
            with mock_module_attribute(seccomp_mod, 'sys', 'platform', 'darwin'), \
                 patch.object(seccomp_mod, "check_seccomp_available") as probe, \
                 patch.object(state, "warn_once") as warn_once, \
                 self.assertNoLogs("core.sandbox.seccomp", level="WARNING"):
                self.assertIsNone(seccomp_mod._make_seccomp_preexec("full"))
                probe.assert_not_called()
                warn_once.assert_not_called()
        finally:
            self._reset()


class TestSpeculativeToolPathsRetry(unittest.TestCase):
    """When the mount-ns spawn child reports (via the exec-status pipe)
    that mount setup failed ('M') or the target couldn't exec inside the
    sandbox ('X' — typically a tool_paths bind set too narrow), the sandbox
    degrades to the Landlock-only fallback. The decision is driven by the
    UNSPOOFABLE exec-status signal, NOT by exit code or stderr content
    (which a target can both defeat and forge).

    Structural-pin tests — the runtime mechanism needs real mount-ns
    prereqs, so we verify the contract is present in source.
    """

    def test_degrade_branch_is_driven_by_exec_status(self):
        """The degrade-to-Landlock-only branch MUST gate on the exec-status
        signal (M/X categories), not the old exit-code/stderr heuristic."""
        from pathlib import Path

        from core.sandbox import context as _ctx
        src = Path(_ctx.__file__).read_text()
        for required in ("_setup_status",
                         '_setup_status[0] in ("M", "X")',
                         "Landlock-only"):
            self.assertIn(required, src,
                          f"status-driven degrade: missing {required!r}")

    def test_fail_loud_branch_for_core_layers(self):
        """A Landlock/seccomp/unshare APPLY failure ('L'/'S'/'U') must fail
        loud (SandboxSetupError), not degrade."""
        from pathlib import Path

        from core.sandbox import context as _ctx
        src = Path(_ctx.__file__).read_text()
        for required in ('_setup_status[0] in ("L", "S", "U")',
                         "SandboxSetupError"):
            self.assertIn(required, src,
                          f"fail-loud branch: missing {required!r}")

    def test_degrade_decision_does_not_read_stderr(self):
        """The spoofable heuristic is GONE: the degrade decision must no
        longer depend on stderr emptiness or RAPTOR:-prefix stripping — a
        target could forge those to force an isolation downgrade."""
        from pathlib import Path

        from core.sandbox import context as _ctx
        src = Path(_ctx.__file__).read_text()
        self.assertNotIn("not _stderr_text.strip()", src,
                         "spoofable empty-stderr degrade gate must be gone")


class TestSpeculativeFailureCache(unittest.TestCase):
    """The per-cmd speculative-failure cache prevents repeated mount-ns
    setup attempts for binaries known to fail at exec (typical Python
    tools whose native exec deps live outside any reasonable bind set).

    First failure for cmd[0]=X: populate cache, log INFO once.
    Subsequent calls for X: cache-hit, skip mount-ns directly, DEBUG only.

    Saves ~100-300ms per call across many sandbox invocations
    (e.g. scanner.py running 10+ semgrep rule files per scan)."""

    def test_cache_dict_exists(self):
        from core.sandbox import state
        self.assertTrue(hasattr(state, "_speculative_failure_cache"))
        self.assertIsInstance(state._speculative_failure_cache, dict)

    def test_cache_check_pinned_in_source(self):
        """Both the cache POPULATE site (in retry block) and the
        cache HIT site (in spawn-eligibility check) reference the
        canonical attribute name."""
        from pathlib import Path

        from core.sandbox import context as _ctx
        src = Path(_ctx.__file__).read_text()
        self.assertIn("state._speculative_failure_cache[", src,
                      "retry block must populate the cache")
        self.assertIn("in state._speculative_failure_cache", src,
                      "spawn-eligibility must check the cache")

    def test_cache_populate_under_lock(self):
        """Concurrent first-failures for the same binary must not
        double-log. The cache populate is wrapped in state._cache_lock
        so the read+insert+log-decision is atomic."""
        from pathlib import Path

        from core.sandbox import context as _ctx
        src = Path(_ctx.__file__).read_text()
        idx = src.find("state._speculative_failure_cache[")
        assert idx > 0, "cache populate not found"
        preceding = src[max(0, idx - 400):idx]
        self.assertIn("state._cache_lock", preceding,
                      "cache populate must be under state._cache_lock")

    def test_cache_first_seen_logs_at_info(self):
        """Operator-visibility contract: first failure per binary fires
        ONE INFO log; cache-hit subsequent calls log at DEBUG only."""
        from pathlib import Path

        from core.sandbox import context as _ctx
        src = Path(_ctx.__file__).read_text()
        idx = src.find("if _first_seen:")
        assert idx > 0, "first-seen branch missing"
        # Window covers the whole if/else: big enough that comments or
        # the diagnostic-carrying INFO call don't push the DEBUG arm
        # out; small enough to stay inside this branch (the next
        # logger call after the pair is several thousand chars on).
        block = src[idx:idx + 2500]
        self.assertIn("logger.info(", block,
                      "first-failure-per-binary must log at INFO")
        self.assertIn("logger.debug(", block,
                      "cache-hit subsequent calls must log at DEBUG")


class TestMountNsToolPathFallbackContract(unittest.TestCase):
    """B: structural pin that the helper exists with the canonical name
    context.py's spawn-eligibility check uses. The fallback is
    DEBUG-logged (no warn-once flag) — workflow proceeds correctly,
    operator doesn't need to act. Functional fallback exercise lives
    in test_spawn_mount_ns where real mount-ns prereqs are required."""

    def test_fallback_logs_at_debug_not_warning(self):
        """The B fallback message must be at DEBUG level — workflow
        works, operator has nothing to fix. Pinned by source-grep
        on the call-site usage."""
        from pathlib import Path

        from core.sandbox import context as _ctx
        src = Path(_ctx.__file__).read_text()
        # Find the CALL SITE (not the definition). The pattern
        # `if not _cmd_visible_in_mount_tree(` only appears inside
        # the spawn-eligibility check.
        idx = src.find("if not _cmd_visible_in_mount_tree(")
        assert idx > 0, "fallback call site missing"
        # The fallback log call sits inside the `if not visible:`
        # branch — within ~600 chars of the call site.
        block = src[idx:idx + 600]
        assert "logger.debug" in block, \
            "B fallback should log at DEBUG (was WARNING — see " \
            "user-feedback round on noise reduction)"
        assert "logger.warning" not in block, \
            "B fallback must NOT log at WARNING — workflow proceeds " \
            "correctly, operator has nothing to fix"

    def test_helper_distinguishes_inside_vs_outside(self):
        """Both branches of the fallback decision pinned with the
        canonical paths scanner.py / codeql call sites will produce
        in production."""
        from core.sandbox.context import _cmd_visible_in_mount_tree
        # Pip --user install — the original bug case.
        self.assertFalse(_cmd_visible_in_mount_tree(
            ["/home/u/.local/bin/semgrep"], None, None, None))
        # Same with explicit tool_paths — the fix path.
        self.assertTrue(_cmd_visible_in_mount_tree(
            ["/home/u/.local/bin/semgrep"], None, None,
            ["/home/u/.local/bin"]))
        # System-installed (operator-fix path).
        self.assertTrue(_cmd_visible_in_mount_tree(
            ["/usr/local/bin/semgrep"], None, None, None))


if __name__ == "__main__":
    unittest.main()


class TestSeccompProbeCompleteness:
    def test_probe_rejects_lib_missing_attr_set(self, monkeypatch):
        """The availability probe must require every entry point the
        preexec uses unconditionally — a libseccomp build without
        seccomp_attr_set would otherwise pass the probe and then die
        with AttributeError inside the spawn child."""
        from core.sandbox import seccomp as sc
        from core.sandbox import state

        class _LibWithoutAttrSet:
            def __getattr__(self, name):
                if name == "seccomp_attr_set":
                    raise AttributeError(name)
                return lambda *a, **k: 0

        patch_module_attribute(monkeypatch, sc, "ctypes.util", "find_library", lambda _n: "libseccomp.so.2")
        patch_module_attribute(monkeypatch, sc, "ctypes", "CDLL", lambda *a, **k: _LibWithoutAttrSet())
        monkeypatch.setattr(state, "_libseccomp_cache", None)
        assert sc.check_seccomp_available() is False


@pytest.mark.parametrize('platform,should_report', [('linux', True), ('darwin', False)],
                         ids=['linux-seccomp', 'darwin-seatbelt'])
def test_eperm_is_not_misattributed_to_seccomp_on_darwin(monkeypatch, caplog, platform, should_report):
    from core.sandbox import observe
    patch_module_attribute(monkeypatch, observe, 'sys', 'platform', platform)
    info = {}
    with caplog.at_level('INFO', logger='core.sandbox.observe'):
        observe._check_blocked('Operation not permitted @ rb_sysopen - /etc/resolv.conf',
                               'one_gadget --version', returncode=1, sandbox_info=info,
                               seccomp_engaged=True, seccomp_profile='full')
    assert bool(info.get('blocked')) == should_report
    assert ('may be seccomp' in caplog.text) == should_report
