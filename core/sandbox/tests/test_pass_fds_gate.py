"""pass_fds capability gate.

An inherited fd is a kernel capability that bypasses every path-based
sandbox layer: Landlock attached its access rights when the PARENT
opened it (before restrictions), and the mount namespace never sees
it. The battery shape: a caller passes an O_RDONLY fd to a $HOME file
(or a $HOME dirfd) into a restrict_reads sandbox and the child reads
it (or getdents's the home directory) despite the read allowlist.

sandbox().run() now refuses out-of-policy fds unless the caller
explicitly declares the capability grant with pass_fds_declared=True.
In-policy shapes (pipes, ttys, fds under output/target/allowlisted
paths, read fds when reads are unrestricted) pass through unchanged.
"""

import os
import pty
import socket
import sys
import tempfile
import unittest

import pytest
from core.sandbox.tests.capability import requires_landlock, requires_userns

pytestmark = [pytest.mark.skipif(
    sys.platform != "linux", reason="sandbox pass_fds gate is Linux-only",
),
              pytest.mark.fresh_process(whole_file=True)]


@requires_landlock
class TestPassFdsGate(unittest.TestCase):
    def setUp(self):
        self._out = tempfile.TemporaryDirectory(prefix="raptor-fdgate-")
        self.addCleanup(self._out.cleanup)
        self.out = os.path.realpath(self._out.name)
        # The victim must live OUTSIDE the writable baseline (/tmp is
        # in it) — $HOME is the battery's shape and the canonical
        # out-of-policy location.
        home = os.path.expanduser("~")
        if not os.access(home, os.W_OK):
            self.skipTest("home directory not writable on this host")
        self._victim_dir = tempfile.TemporaryDirectory(
            dir=home, prefix=".raptor-fdgate-victim-")
        self.addCleanup(self._victim_dir.cleanup)
        self.victim = os.path.join(self._victim_dir.name, "secret.txt")
        with open(self.victim, "w") as f:
            f.write("victim\n")

    def _sandbox(self, **kw):
        from core.sandbox import sandbox
        kw.setdefault("output", self.out)
        return sandbox(**kw)

    def _open_victim(self, flags=os.O_RDONLY):
        fd = os.open(self.victim, flags)
        self.addCleanup(os.close, fd)
        return fd

    @pytest.mark.credential_free_process
    def test_out_of_allowlist_read_fd_refused_under_restrict_reads(self):
        fd = self._open_victim()
        with self._sandbox(restrict_reads=True) as run:
            with self.assertRaisesRegex(TypeError, "out-of-policy"):
                run(["/bin/true"], pass_fds=[fd])

    @pytest.mark.credential_free_process
    def test_out_of_allowlist_dirfd_refused_under_restrict_reads(self):
        fd = os.open(self._victim_dir.name, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with self._sandbox(restrict_reads=True) as run:
            with self.assertRaisesRegex(TypeError, "out-of-policy"):
                run(["/bin/true"], pass_fds=[fd])

    @pytest.mark.credential_free_process
    def test_write_capable_fd_outside_writable_paths_refused(self):
        """Write fds are gated even when reads are unrestricted."""
        fd = self._open_victim(os.O_WRONLY)
        with self._sandbox() as run:
            with self.assertRaisesRegex(TypeError, "write-capable"):
                run(["/bin/true"], pass_fds=[fd])

    @pytest.mark.credential_free_process
    def test_anonymous_memfd_refused(self):
        fd = os.memfd_create("raptor-fdgate-test")
        self.addCleanup(os.close, fd)
        with self._sandbox() as run:
            with self.assertRaisesRegex(TypeError, "anonymous"):
                run(["/bin/true"], pass_fds=[fd])

    @pytest.mark.credential_free_process
    def test_declared_grant_is_allowed_and_logged(self):
        fd = self._open_victim()
        with self._sandbox(restrict_reads=True) as run:
            r = run(["/bin/true"], pass_fds=[fd], pass_fds_declared=True,
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    @pytest.mark.credential_free_process
    def test_socket_refused_even_when_declared(self):
        """A socket with an ADDRESSABLE endpoint stays refused, and
        pass_fds_declared cannot override the refusal. (An own
        anonymous socketpair half is pipe-equivalent and admitted —
        covered in test_pass_fds_socketpair.py — so the refusal
        fixture here is the reachable shape the gate exists for: a
        client connected to a pathname AF_UNIX listener.)"""
        # Under /tmp, not self.out: a long TMPDIR overflows sun_path.
        sock_dir = tempfile.TemporaryDirectory(prefix="raptor-fdgate-", dir="/tmp")
        self.addCleanup(sock_dir.cleanup)
        peer_path = os.path.join(sock_dir.name, "peer.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(peer_path)
        listener.listen(1)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(client.close)
        client.connect(peer_path)
        with self._sandbox() as run:
            with self.assertRaisesRegex(TypeError, "socket"):
                run(["/bin/true"], pass_fds=[client.fileno()],
                    pass_fds_declared=True)

    @pytest.mark.credential_free_process
    def test_own_socketpair_half_admitted_at_gate(self):
        """The one admissible socket shape — an own anonymous AF_UNIX
        SOCK_STREAM socketpair half — passes the gate end-to-end (no
        declaration needed): pipe-equivalent capability."""
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        with self._sandbox() as run:
            r = run(["/bin/true"], pass_fds=[a.fileno()],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    @pytest.mark.credential_free_process
    def test_read_fd_allowed_when_reads_unrestricted(self):
        fd = self._open_victim()
        with self._sandbox() as run:
            r = run(["/bin/true"], pass_fds=[fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_pipe_allowed(self):
        r_fd, w_fd = os.pipe()
        self.addCleanup(os.close, r_fd)
        self.addCleanup(os.close, w_fd)
        os.set_inheritable(r_fd, True)
        with self._sandbox(restrict_reads=True) as run:
            r = run(["/bin/true"], pass_fds=[r_fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_fd_under_output_allowed(self):
        path = os.path.join(self.out, "artifact.bin")
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        self.addCleanup(os.close, fd)
        with self._sandbox(restrict_reads=True) as run:
            r = run(["/bin/true"], pass_fds=[fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    @pytest.mark.credential_free_process
    def test_write_capable_fd_refused_even_when_declared(self):
        """Descriptor write rights ride past Landlock and the mount
        namespace by construction — a declaration must not mint a
        durable write primitive outside writable_paths. The
        policy-visible route (writable_paths) is the only one."""
        fd = self._open_victim(os.O_WRONLY)
        with self._sandbox() as run:
            with self.assertRaisesRegex(
                    TypeError, "does not override"):
                run(["/bin/true"], pass_fds=[fd],
                    pass_fds_declared=True)

    @pytest.mark.credential_free_process
    def test_declared_ratchet_covers_only_listed_fds(self):
        """pass_fds_declared accepts an iterable of fd numbers: the
        waiver covers exactly those fds, so one declared grant cannot
        silently waive scrutiny of every other fd in the call."""
        fd = self._open_victim()
        with self._sandbox(restrict_reads=True) as run:
            with self.assertRaisesRegex(TypeError, "out-of-policy"):
                run(["/bin/true"], pass_fds=[fd],
                    pass_fds_declared=[fd + 1])
            r = run(["/bin/true"], pass_fds=[fd],
                    pass_fds_declared=[fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    @pytest.mark.credential_free_process
    def test_declared_grant_is_stamped_into_sandbox_info(self):
        fd = self._open_victim()
        with self._sandbox(restrict_reads=True) as run:
            r = run(["/bin/true"], pass_fds=[fd],
                    pass_fds_declared=[fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.sandbox_info.get("pass_fds_waived"), [fd])

    def test_in_policy_grant_leaves_no_waiver_stamp(self):
        r_fd, w_fd = os.pipe()
        self.addCleanup(os.close, r_fd)
        self.addCleanup(os.close, w_fd)
        with self._sandbox(restrict_reads=True) as run:
            r = run(["/bin/true"], pass_fds=[r_fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("pass_fds_waived", r.sandbox_info)

    def test_non_iterable_declaration_is_a_type_error(self):
        fd = self._open_victim()
        with self._sandbox(restrict_reads=True) as run:
            with self.assertRaisesRegex(TypeError, "pass_fds_declared"):
                run(["/bin/true"], pass_fds=[fd], pass_fds_declared=42)


@requires_landlock
class TestTerminalFdGate(unittest.TestCase):
    """Read-capable tty fds reopen the operator-keystroke channel.

    The untrusted contract closes the terminal read channel four ways
    (stdin=DEVNULL, setsid so /dev/tty -> ENXIO, write-only fd 1/2
    reopen, seccomp TIOCSTI block) — but a forwarded PTY-slave fd is
    opened O_RDWR and setsid() does not revoke descriptor rights, so
    the old unconditional S_ISCHR exemption handed sandboxed code a
    readable handle to the operator's terminal.
    """

    def setUp(self):
        self._out = tempfile.TemporaryDirectory(prefix="raptor-ttygate-")
        self.addCleanup(self._out.cleanup)
        self.out = os.path.realpath(self._out.name)
        self.master, self.slave = pty.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)

    def _sandbox(self, **kw):
        from core.sandbox import sandbox
        kw.setdefault("output", self.out)
        return sandbox(**kw)

    @pytest.mark.credential_free_process
    def test_rdwr_tty_fd_refused_undeclared(self):
        with self._sandbox() as run:
            with self.assertRaisesRegex(TypeError, "terminal"):
                run(["/bin/true"], pass_fds=[self.slave])

    @pytest.mark.credential_free_process
    def test_rdwr_tty_stdin_refused_undeclared(self):
        with self._sandbox() as run:
            with self.assertRaisesRegex(TypeError, "terminal"):
                run(["/bin/true"], stdin=self.slave)

    @pytest.mark.credential_free_process
    def test_rdwr_tty_fd_declarable_on_trusted_lane(self):
        """On a trusted (non-untrusted-contract) call the grant stays
        waivable like other out-of-policy capabilities — declared,
        logged, and stamped."""
        with self._sandbox() as run:
            r = run(["/bin/true"], pass_fds=[self.slave],
                    pass_fds_declared=[self.slave],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.sandbox_info.get("pass_fds_waived"),
                         [self.slave])

    @pytest.mark.credential_free_process
    @requires_userns
    def test_rdwr_tty_fd_refused_on_untrusted_even_declared(self):
        """Under the untrusted contract the child has NO other route
        to a readable tty — the fd grant is the whole capability, so
        the refusal mirrors the socket arm: no declaration overrides
        it."""
        with self._sandbox() as run:
            with self.assertRaisesRegex(
                    TypeError, "does not override"):
                run(["/bin/true"], pass_fds=[self.slave],
                    pass_fds_declared=True,
                    _untrusted_workload=True)

    @pytest.mark.credential_free_process
    def test_write_only_tty_fd_allowed(self):
        """A write-only tty fd is the stdio-plumbing shape — it grants
        no read channel and passes without declaration."""
        fd = os.open(os.ttyname(self.slave),
                     os.O_WRONLY | os.O_NOCTTY)
        self.addCleanup(os.close, fd)
        with self._sandbox() as run:
            r = run(["/bin/true"], pass_fds=[fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_non_tty_character_device_still_exempt(self):
        """/dev/null (read-capable, S_ISCHR, not a tty) keeps the
        exemption even under restrict_reads."""
        fd = os.open("/dev/null", os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with self._sandbox(restrict_reads=True) as run:
            r = run(["/bin/true"], pass_fds=[fd],
                    capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
