"""Mount-tree spawns drop the host-custom TMPDIR writable grant.

The context's writable baseline carries ``tempfile.gettempdir()``.
When the host TMPDIR is customised, that path exists only on the host
filesystem — the mount-tree child pivots onto a fresh tmpfs at /tmp —
so the post-pivot Landlock grant-open failed and wrote ``sandbox:
Landlock writable path could not be opened`` into the CHILD's stderr,
where consumers reading a tool's diagnostics (PoC-compile evidence,
build-failure summaries) misattributed it as the tool failing.
"""

from contextlib import contextmanager
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import pytest

from core.sandbox._spawn import _drop_host_tmpdir_grants, _mount_lane_temp_env


from core.sandbox import _spawn
from core.sandbox.tests.capability import requires_mount
from core.testing.module_bindings import mock_module_attribute
from core.testing.standalone_cli import standalone_cli_env
from core.testing.state_isolation import pin_user_state_dirs


_REPO = Path(__file__).resolve().parents[3]

pytestmark = [pytest.mark.skipif(
    sys.platform != "linux", reason="mount-ns / Landlock are Linux-only",
),
              pytest.mark.fresh_process(whole_file=True)]


@pytest.fixture(autouse=True)
def _user_state_in_tmp(tmp_path):
    with pytest.MonkeyPatch.context() as patch:
        pin_user_state_dirs(patch, tmp_path / "state")
        yield


@contextmanager
def _outside_tmp_workspace(prefix="raptor-host-tmp-"):
    # These contracts specifically need a host path outside /tmp: that
    # baseline grant would otherwise mask an incorrectly revoked grant.
    # Probe by acquiring owned state, not by trusting access/mode checks.
    try:
        owned = tempfile.TemporaryDirectory(prefix=prefix, dir="/var/tmp")
    except OSError as exc:
        if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM, errno.ENOENT):
            raise
        pytest.skip(f"requires writable host scratch outside /tmp: {exc}")
    with owned as workspace:
        yield workspace


class TestDropHostTmpdirGrants(unittest.TestCase):
    def setUp(self):
        self._saved_tempdir = tempfile.tempdir
        self.addCleanup(setattr, tempfile, "tempdir", self._saved_tempdir)
        self.scratch = self.enterContext(tempfile.TemporaryDirectory(prefix="custom-tmp-"))

    def test_custom_tmpdir_baseline_entry_dropped(self):
        tempfile.tempdir = self.scratch
        writable = [self.scratch, "/dev/shm", "/tmp", "/out/run"]
        result = _drop_host_tmpdir_grants(
            writable, target="/src/repo", output="/out/run", rootfs=None)
        self.assertNotIn(self.scratch, result)
        self.assertEqual(result, ["/dev/shm", "/tmp", "/out/run"])

    def test_default_tmp_untouched(self):
        tempfile.tempdir = "/tmp"
        writable = ["/tmp", "/dev/shm", "/out/run"]
        result = _drop_host_tmpdir_grants(
            writable, target="/src/repo", output="/out/run", rootfs=None)
        self.assertEqual(result, writable)

    def test_bound_output_equal_to_tmpdir_is_kept(self):
        # output= IS bind-mounted, so it exists post-pivot even when it
        # coincides with the custom tmpdir — dropping it would revoke a
        # caller-requested write surface.
        tempfile.tempdir = self.scratch
        writable = [self.scratch, "/tmp"]
        result = _drop_host_tmpdir_grants(
            writable, target=None, output=self.scratch, rootfs=None)
        self.assertEqual(result, writable)

    def test_paths_under_custom_tmpdir_are_kept(self):
        # Only the exact baseline entry is vestigial; caller-supplied
        # paths beneath it keep their (pre-existing) behaviour.
        tempfile.tempdir = self.scratch
        nested = os.path.join(self.scratch, "sub")
        writable = [self.scratch, nested]
        result = _drop_host_tmpdir_grants(
            writable, target=None, output="/out/run", rootfs=None)
        self.assertEqual(result, [nested])


class TestMountLaneTempEnv:
    """The mount lane never steers a child at an unserved temp dir."""

    @pytest.fixture
    def host_tmp(self, monkeypatch):
        with _outside_tmp_workspace() as workspace:
            monkeypatch.setattr(tempfile, "tempdir", workspace)
            yield workspace

    def _env(self, value, host_tmp, output="/out/run"):
        env = {"TMPDIR": value, "TEMP": value, "TMP": value, "KEEP": "1"}
        return env, _mount_lane_temp_env(
            env, writable_paths=[host_tmp, "/dev/shm", "/tmp", output],
            target="/src/repo", output=output, rootfs=None)

    def test_unserved_host_tmpdir_becomes_private_tmp(self, host_tmp):
        before, after = self._env(host_tmp, host_tmp)
        assert after == {"TMPDIR": "/tmp", "TEMP": "/tmp", "TMP": "/tmp", "KEEP": "1"}
        assert before["TMPDIR"] == host_tmp

    @pytest.mark.parametrize("value", ["/tmp", "/tmp/nested", "/out/run/scratch", ""])
    def test_served_or_empty_value_is_kept(self, host_tmp, value):
        before, after = self._env(value, host_tmp)
        assert after == before

    def test_sibling_prefix_is_not_served(self, host_tmp):
        _, after = self._env("/out/run-other", host_tmp)
        assert after["TMPDIR"] == "/tmp"

    @pytest.mark.linux_native
    @requires_mount
    @pytest.mark.parametrize("restrict_reads", [False, True])
    def test_child_can_use_temp_dir_and_host_dir_stays_unwritten(
            self, restrict_reads):
        from core.sandbox._spawn import mount_ns_available
        from core.sandbox.landlock import check_landlock_available
        if not mount_ns_available() or not check_landlock_available():
            pytest.skip("mount-ns backend with Landlock unavailable")
        # Launches seal process-wide key state, and a models config rightly
        # refuses unrestricted reads: use a fresh process without a config.
        script = (
            "import sys\n"
            "from core.sandbox import sandbox\n"
            "with sandbox(block_network=True, target=sys.argv[1], output=sys.argv[1],\n"
            "             restrict_reads=sys.argv[2] == 'True') as run:\n"
            "    done = run(['sh', '-c', 'f=$(mktemp) && echo \"made:$f\"'],\n"
            "               capture_output=True, text=True)\n"
            "sys.stderr.write(done.stderr)\n"
            "print(done.stdout, end='')\n"
            "sys.exit(done.returncode)\n")
        # The name must stay unbranded: sandbox() already re-points temp dirs
        # that name the framework, which would hide the defect. Keep the
        # child's home elsewhere too, so nothing creates host_tmp in the view.
        with (_outside_tmp_workspace("custom-tmp-") as host_tmp,
              _outside_tmp_workspace() as workspace, standalone_cli_env() as env):
            env.update(TMPDIR=host_tmp, TEMP=host_tmp, TMP=host_tmp,
                       RAPTOR_CONFIG="/nonexistent/absent-models.json",
                       PYTHONPATH=str(_REPO))
            result = subprocess.run(
                [sys.executable, "-c", script, workspace, str(restrict_reads)],
                cwd=_REPO, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=120)
            assert result.returncode == 0, result.stderr
            assert result.stdout.startswith("made:/")
            assert not [name for name in os.listdir(host_tmp) if name.startswith("tmp.")]


class TestMountNsChildStderrClean(unittest.TestCase):
    """End-to-end: a custom host TMPDIR no longer leaks a Landlock
    grant-open failure into the sandboxed child's stderr, and the
    write surfaces the baseline promises keep working."""

    def setUp(self):
        from core.sandbox._spawn import mount_ns_available
        from core.sandbox.landlock import check_landlock_available
        if not mount_ns_available():
            self.skipTest("mount-ns backend unavailable on this host")
        if not check_landlock_available():
            # The subject is the Landlock grant-open leak — vacuous
            # without Landlock. And on hosts where mount(2) is ALSO
            # refused at runtime (feature-matrix no-landlock/no-both
            # lanes probe mount_in_userns=fail), the spawn's Landlock-
            # only fallback hits the designed fail-closed refusal
            # (target/output confinement with no layer to enforce it),
            # which is the sandbox working as intended, not a grant
            # regression. Same gate as the sibling classes below.
            self.skipTest("Landlock unavailable — grant semantics "
                          "unobservable")
        self._saved_tempdir = tempfile.tempdir
        self.addCleanup(setattr, tempfile, "tempdir", self._saved_tempdir)
        # A real host dir so gettempdir() resolves; it will not exist
        # inside the child's fresh /tmp tmpfs.
        self.scratch = self.enterContext(tempfile.TemporaryDirectory(prefix="custom-tmp-"))
        tempfile.tempdir = self.scratch

    @requires_mount
    def test_no_grant_open_failure_and_writes_work(self):
        from tempfile import TemporaryDirectory

        from core.sandbox import sandbox
        # Outside /tmp: the per-sandbox tmpfs masks host /tmp, so a
        # /tmp-resident output would prove nothing about bind-mounted
        # write delivery.
        with _outside_tmp_workspace() as workspace, \
                TemporaryDirectory(dir=workspace) as target, \
                TemporaryDirectory(dir=workspace) as output:
            with sandbox(target=target, output=output, restrict_reads=True,
                         block_network=True) as run:
                result = run(
                    ["sh", "-c",
                     f"touch /tmp/probe && touch {output}/probe"],
                    capture_output=True, text=True, timeout=30,
                )
            self.assertNotIn(
                "Landlock writable path could not be opened",
                result.stderr or "",
                "host-custom TMPDIR grant leaked a Landlock open "
                "failure into the child's stderr",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(
                os.path.exists(os.path.join(output, "probe")))


if __name__ == "__main__":
    unittest.main()

class TestSymlinkedHostTmp(unittest.TestCase):
    """Hosts where /tmp itself resolves through a symlink: the drop
    must never take the LITERAL /tmp baseline entry with it — that
    entry names the per-sandbox tmpfs, and realpath equality with the
    host tmpdir is an artifact of the symlink, not vestigiality."""

    def setUp(self):
        self._saved_tempdir = tempfile.tempdir
        self.addCleanup(setattr, tempfile, "tempdir", self._saved_tempdir)
        tempfile.tempdir = "/tmp"

    def test_literal_tmp_entry_survives_symlinked_tmp(self):

        real = os.path.realpath

        def fake_realpath(path: str) -> str:
            if os.path.abspath(path) == "/tmp":
                return "/fake-resolved-tmp"
            return real(path)

        writable = ["/tmp", "/dev/shm", "/out/run"]
        with mock_module_attribute(_spawn, "os.path", "realpath", side_effect=fake_realpath):
            result = _drop_host_tmpdir_grants(
                writable, target=None, output="/out/run", rootfs=None)
        self.assertEqual(result, writable)


class TestMountlessLaneKeepsHostTmpdirGrant(unittest.TestCase):
    """Lane pin: the drop applies ONLY to mount-tree spawns. A
    mountless-ns child (skip_mount_ns) sees the HOST filesystem,
    where the custom-TMPDIR grant is load-bearing — applying the drop
    there would silently revoke the child's temp-dir write surface."""

    def setUp(self):
        from core.sandbox.landlock import check_landlock_available
        if sys.platform != "linux" or not check_landlock_available():
            self.skipTest("Landlock unavailable — grant semantics "
                          "unobservable")
        self._saved_tempdir = tempfile.tempdir
        self.addCleanup(setattr, tempfile, "tempdir", self._saved_tempdir)
        # Outside /tmp so no other baseline grant masks a revocation.
        self._workspace = self.enterContext(_outside_tmp_workspace())
        self.scratch = self.enterContext(tempfile.TemporaryDirectory(
            prefix="custom-tmp-", dir=self._workspace))
        tempfile.tempdir = self.scratch

    @pytest.mark.credential_free_process
    def test_skip_mount_ns_child_writes_host_tmpdir(self):
        from tempfile import TemporaryDirectory

        from core.sandbox import sandbox
        probe = os.path.join(self.scratch, "probe")
        with _outside_tmp_workspace() as workspace, \
                TemporaryDirectory(dir=workspace) as target, \
                TemporaryDirectory(dir=workspace) as output:
            with sandbox(target=target, output=output,
                         block_network=True) as run:
                result = run(
                    ["sh", "-c", f"touch {probe}"],
                    capture_output=True, text=True, timeout=60,
                    skip_mount_ns=True,
                )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(
                os.path.exists(probe),
                "host-TMPDIR write grant revoked on the mountless lane",
            )


class TestGrantOpenFailureNamesPath(unittest.TestCase):
    """A genuinely un-openable writable grant still fails loudly —
    and the failure line names the path, so it is attributable. The
    grant must be IN-VIEW for this shape to exist at all: an
    out-of-view grant refuses at spawn assembly with a named error
    (the bind-view contract tests in
    test_bind_source_validation_pin) instead of reaching the child's
    rule open."""

    def test_missing_writable_grant_named_in_stderr(self):
        from tempfile import TemporaryDirectory

        from core.sandbox import sandbox
        from core.sandbox.landlock import check_landlock_available
        if not check_landlock_available():
            self.skipTest("Landlock unavailable")
        with _outside_tmp_workspace() as workspace, \
                TemporaryDirectory(dir=workspace) as target, \
                TemporaryDirectory(dir=workspace) as output:
            # Under the OUTPUT bind (an in-view tree), but
            # nonexistent: passes spawn assembly, fails the child's
            # post-pivot rule open — which must name it.
            missing = os.path.join(output, "no-such-grant-dir-e79b1c")
            with sandbox(target=target, output=output,
                         block_network=True,
                         writable_paths=[missing], restrict_reads=True) as run:
                result = run(["true"], capture_output=True, text=True,
                             timeout=60)
        self.assertIn(
            f"Landlock writable path could not be opened: {missing}",
            result.stderr or "",
        )
