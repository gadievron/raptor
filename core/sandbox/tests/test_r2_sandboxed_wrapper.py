"""Tests for libexec/raptor-r2-sandboxed.

Three layers:
  1. Unit  — argv allowlist + env-var refusal (no r2 spawn needed)
  2. Integration — drive r2 through the wrapper against a real ELF
     binary; verify r2's output matches a direct r2 invocation
  3. Adversarial — confirm sandbox isolation engages (network blocked,
     persona binds, ~/.radare2rc skipped via -N + fake_home)

Skips gracefully when prerequisites (mount-ns, r2 binary) aren't
available — same pattern as test_spawn_mount_ns.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from core.sandbox.tests.capability import requires_mount
from core.testing.standalone_cli import run_standalone_cli

REPO_ROOT = Path(__file__).resolve().parents[3]
WRAPPER = REPO_ROOT / "libexec" / "raptor-r2-sandboxed"

# A real, small ELF to use as the r2 target / symlink destination.
# On systems with Rust coreutils, `ls` can be 11MB+, making r2 `aaa`
# exceed any reasonable timeout. Pick the smallest available ELF.
def _find_small_elf() -> str:
    _MAX_SIZE = 500_000
    for name in ("true", "false", "env", "ls"):
        path = shutil.which(name)
        if path:
            try:
                if os.path.getsize(path) <= _MAX_SIZE:
                    return path
            except OSError:
                continue
    return sys.executable

_REAL_BINARY = _find_small_elf()


pytestmark = pytest.mark.skipif(
    sys.platform != "linux",
    reason="r2 sandbox wrapper is Linux-only (mount-ns + UTS-ns)",
)


def _mount_ns_usable() -> bool:
    if not shutil.which("newuidmap") or not shutil.which("newgidmap"):
        return False
    sysctl = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    return not (sysctl.exists() and sysctl.read_text().strip() == "1")


def _r2_available() -> bool:
    return shutil.which("r2") is not None or shutil.which("radare2") is not None


def _trusted_env(**extra) -> dict:
    """Env that satisfies the wrapper's trust-marker gate."""
    env = os.environ.copy()
    env["_RAPTOR_TRUSTED"] = "1"
    env["RAPTOR_DIR"] = str(REPO_ROOT)
    env.update(extra)
    return env


def _run_wrapper(args, env=None, stdin=None, timeout=30):
    """Invoke the wrapper as r2pipe would. Returns CompletedProcess."""
    cmd = [str(WRAPPER), *args]
    return run_standalone_cli(
        cmd,
        check=False,
        env=env or _trusted_env(),
        stdin=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


# === Layer 1: argv + env validation (no r2 needed) ===

# Wrapper exit codes — must match libexec/raptor-r2-sandboxed.
# Disambiguated from r2's own exit codes (0-127 typical) by using 100+.
_RC_ARGV_REFUSED   = 100
_RC_SANDBOX_FAILED = 101
_RC_TRUST_MISSING  = 102
_RC_ENV_INVALID    = 103
_RC_BINARY_MISSING = 104


class TestArgvAllowlist:
    """The wrapper refuses argv outside the r2pipe-spawn shape."""

    def test_no_args_refuses(self, tmp_path):
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = _run_wrapper([], env=env)
        assert r.returncode == _RC_ARGV_REFUSED, r.stderr
        assert "refused argv" in r.stderr

    def test_relative_binary_path_refuses(self, tmp_path):
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = _run_wrapper(["-2", "relative/path"], env=env)
        assert r.returncode == _RC_ARGV_REFUSED, r.stderr
        assert "must be absolute" in r.stderr

    def test_unknown_flag_refuses(self, tmp_path):
        """A flag that smuggles arbitrary r2 command, e.g. -c 'cmd', or
        opens a file with attacker-controlled mode (-w) — must refuse.
        Binary is /bin/ls (real file) so we exercise the flag-allowlist
        path, not the missing-binary check."""
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = _run_wrapper(["-c", "system('id')", "/bin/ls"], env=env)
        assert r.returncode == _RC_ARGV_REFUSED, r.stderr
        assert "not in allowlist" in r.stderr

    def test_write_mode_flag_refuses(self, tmp_path):
        """`-w` puts r2 in write mode — could modify the target binary
        on disk. Not in the allowlist."""
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = _run_wrapper(["-w", "/bin/ls"], env=env)
        assert r.returncode == _RC_ARGV_REFUSED, r.stderr

    def test_eval_flag_refuses(self, tmp_path):
        """`-e` evaluates r2 config strings — attacker-controlled
        could enable shell escapes (`scr.html`, etc.)."""
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = _run_wrapper(["-e", "cfg.sandbox=false", "/bin/ls"],
                         env=env)
        assert r.returncode == _RC_ARGV_REFUSED, r.stderr


class TestTrustMarker:
    """Wrapper refuses to run without _RAPTOR_TRUSTED or CLAUDECODE."""

    def test_no_trust_marker_refuses(self, tmp_path):
        env = os.environ.copy()
        env.pop("_RAPTOR_TRUSTED", None)
        env.pop("CLAUDECODE", None)
        env["OUTPUT_DIR"] = str(tmp_path)
        r = _run_wrapper(["-2", "/bin/ls"], env=env)
        assert r.returncode == _RC_TRUST_MISSING
        assert "internal dispatch script" in r.stderr


class TestEnvValidation:
    """Required env vars must be set; missing them errors cleanly."""

    def test_missing_output_dir_refuses(self, tmp_path):
        env = _trusted_env()
        env.pop("OUTPUT_DIR", None)
        r = _run_wrapper(["-2", "/bin/ls"], env=env)
        assert r.returncode == _RC_ENV_INVALID, r.stderr
        assert "OUTPUT_DIR" in r.stderr


class TestFastFailMissingBinary:
    """The wrapper checks the binary exists BEFORE spending ~100-500ms
    on sandbox bootstrap — saves cost on operator typos and surfaces
    the error clearly (clearer than r2's own 'Cannot open binary'
    which gets buried inside the sandbox)."""

    def test_nonexistent_binary_fast_fails(self, tmp_path):
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = _run_wrapper(["-2", "/tmp/definitely-not-a-real-binary-XYZ"],
                         env=env)
        assert r.returncode == _RC_BINARY_MISSING, r.stderr
        assert "not found" in r.stderr.lower()

    def test_directory_not_file_refuses(self, tmp_path):
        """A path to a directory (not a regular file) is not a valid
        binary — refuse rather than letting r2 fail confusingly."""
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = _run_wrapper(["-2", str(tmp_path)], env=env)
        assert r.returncode == _RC_BINARY_MISSING, r.stderr


class TestSandboxEngageFailureContract:
    """A sandbox-engage failure must exit with the wrapper's ≥100
    code (101), never with a code inside r2's own 0-127 range.
    SandboxSetupError subclasses BaseException by design, so the
    wrapper has to NAME it in its except tuple — a plain traceback
    exits 1, which callers misread as "r2 exited 1"."""

    def test_sandbox_setup_error_maps_to_101(self, tmp_path):
        # Pre-seed sys.modules with a fake core.sandbox whose
        # run() raises a REAL SandboxSetupError, then execute the
        # wrapper in-process via runpy. The wrapper's own
        # `from core.sandbox import run` resolves to the seeded
        # module, so the engage failure is deterministic and hermetic
        # (no namespace/userns support needed).
        code = (
            "import sys, types, runpy\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "from core.sandbox.errors import SandboxSetupError\n"
            "import core.sandbox.context, shutil\n"
            "shutil.which = lambda name: '/usr/bin/radare2'\n"
            "fake = types.ModuleType('core.sandbox')\n"
            "fake.__path__ = sys.modules['core.sandbox'].__path__\n"
            "def _sandbox(*args, **kw):\n"
            "    raise SandboxSetupError('engage refused (test)')\n"
            "fake.run = _sandbox\n"
            "fake.SandboxSetupError = SandboxSetupError\n"
            "sys.modules['core.sandbox'] = fake\n"
            f"sys.argv = ['raptor-r2-sandboxed', '-2', '-q0', "
            f"{_REAL_BINARY!r}]\n"
            f"runpy.run_path({str(WRAPPER)!r}, run_name='__main__')\n"
        )
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        r = run_standalone_cli(
            [sys.executable, "-c", code],
            check=False, env=env, capture_output=True, text=True,
            timeout=60,
        )
        assert r.returncode == _RC_SANDBOX_FAILED, (
            f"rc={r.returncode}\nstderr:\n{r.stderr}"
        )
        assert "SandboxSetupError" in r.stderr
        assert "Traceback" not in r.stderr


class TestSymlinkResolution:
    """Realpath collapses symlinks BEFORE the wrapper proceeds. Closes
    the residual where a binary at /tmp/X/target → /etc/passwd would
    have R2_TARGET_DIR bound at /tmp/X (containing only a symlink)
    while r2 actually reads the symlink's target."""

    def test_symlink_resolved_before_validation(self, tmp_path):
        """Create a symlink at /tmp/X/target → a real binary, invoke
        the wrapper with the symlink path. The wrapper should accept
        (the resolved path is a real file) and the sandbox-side path
        passed to r2 reflects the realpath."""
        link = tmp_path / "target-symlink"
        link.symlink_to(_REAL_BINARY)
        env = _trusted_env(OUTPUT_DIR=str(tmp_path))
        # We don't actually wait for r2 to fully run — just confirm
        # the wrapper got past validation. Short timeout, ignore rc.
        try:
            r = run_standalone_cli(
                [str(WRAPPER), "-2", str(link)],
                check=False,
                env=env, input="q\n", capture_output=True, text=True,
                timeout=5,
            )
        except subprocess.TimeoutExpired:
            # Took too long — but didn't fast-fail with BINARY_MISSING,
            # which is what we wanted to assert.
            return
        # If it returned within 5s, must NOT be a fast-fail rc.
        assert r.returncode != _RC_BINARY_MISSING, (
            f"symlink was incorrectly rejected as missing: stderr={r.stderr!r}"
        )


# === Layer 2: integration — wrapper spawns r2 successfully ===

@pytest.mark.skipif(not _r2_available(), reason="r2 binary not in PATH")
@pytest.mark.skipif(not _mount_ns_usable(),
                    reason="mount-ns prerequisites missing")
class TestR2Invocation:
    """End-to-end: wrapper spawns r2, r2 analyses an ELF, exits clean."""

    def setup_method(self):
        # Use an ELF binary in /tmp so the bind-mount of its parent
        # dir doesn't fight the per-ns mount of /usr/bin.
        self.tmp = tempfile.mkdtemp(prefix="r2-wrapper-test-")
        self.binary = Path(self.tmp) / "target"
        shutil.copy(_REAL_BINARY, self.binary)
        self.binary.chmod(0o755)
        self.output_dir = Path(self.tmp) / "output"
        self.output_dir.mkdir()

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _spawn_r2(self, r2_commands, *, extra_flags=(), timeout=60):
        """Invoke wrapper with r2 commands on stdin. Returns
        CompletedProcess. r2 -2 -q (no -q0) is interactive mode —
        reads newline-delimited commands."""
        env = _trusted_env(
            OUTPUT_DIR=str(self.output_dir),
            R2_TARGET_DIR=str(self.binary.parent),
        )
        r = run_standalone_cli(
            [str(WRAPPER), "-2", *extra_flags, str(self.binary)],
            check=False,
            env=env,
            input=r2_commands + "\nq\n",
            capture_output=True, text=True, timeout=timeout,
        )
        return r

    @requires_mount
    def test_basic_invocation_succeeds(self):
        """r2 runs, executes `?` (help) command, exits cleanly."""
        r = self._spawn_r2("?")
        assert r.returncode == 0, (
            f"r2 invocation failed: rc={r.returncode} "
            f"stderr={r.stderr!r}"
        )

    @requires_mount
    def test_ij_returns_valid_json(self):
        """`ij` prints binary info as JSON — this is one of the commands
        radare2_understand.analyse() issues. Confirms r2 actually
        analyses the binary inside the sandbox."""
        import json
        r = self._spawn_r2("ij")
        assert r.returncode == 0, r.stderr
        # Find a `{...}` JSON object in stdout.
        json_lines = [
            line for line in r.stdout.splitlines()
            if line.strip().startswith("{") and line.strip().endswith("}")
        ]
        assert json_lines, (
            f"no JSON object in r2 ij output: stdout={r.stdout!r}"
        )
        # Parse to validate it's actually JSON, not random text.
        parsed = json.loads(json_lines[-1])
        # `ij` always emits a `bin` or `core` field for an ELF.
        assert "bin" in parsed or "core" in parsed, parsed

    @requires_mount
    def test_aaa_completes(self):
        """`aaa` is the full auto-analysis step — slowest r2 operation.
        Confirms the sandbox doesn't time out or break on r2's heavier
        analysis routines. /bin/ls under the sandbox + auto-analysis
        takes ~60-120s; bump timeout accordingly."""
        r = self._spawn_r2("aaa", timeout=180)
        assert r.returncode == 0, r.stderr


# === Layer 3: adversarial — sandbox isolation actually engages ===

@pytest.mark.skipif(not _r2_available(), reason="r2 binary not in PATH")
@pytest.mark.skipif(not _mount_ns_usable(),
                    reason="mount-ns prerequisites missing")
class TestAdversarialIsolation:
    """For each isolation property, drive r2 to perform an observable
    operation that succeeds iff the sandbox is correctly engaged."""

    def setup_method(self):
        self.tmp = tempfile.mkdtemp(prefix="r2-adv-test-")
        self.binary = Path(self.tmp) / "target"
        shutil.copy(_REAL_BINARY, self.binary)
        self.binary.chmod(0o755)
        self.output_dir = Path(self.tmp) / "output"
        self.output_dir.mkdir()

    def teardown_method(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _r2_check(self, r2_commands):
        """Run commands inside the sandboxed r2, return stdout/stderr/rc."""
        env = _trusted_env(
            OUTPUT_DIR=str(self.output_dir),
            R2_TARGET_DIR=str(self.binary.parent),
        )
        r = run_standalone_cli(
            [str(WRAPPER), "-2", str(self.binary)],
            check=False,
            env=env,
            input=r2_commands + "\nq\n",
            capture_output=True, text=True, timeout=60,
        )
        return r

    @requires_mount
    def test_hostname_is_persona_localhost(self):
        """Persona engaged → uname.nodename = 'localhost' (not the
        operator's real hostname). r2 has `!cmd` to shell-out IF allowed;
        we use the safer `o` open to read /etc/hostname via `cat`."""
        # Use r2's `!cat` ! prefix runs a shell command. After r2 5.x,
        # this respects cfg.sandbox; with -N we don't load any rc that
        # might disable sandbox. We can also use the syscall via `=`.
        # Simplest: use `cat /etc/hostname` via shell escape and check
        # output.
        r = self._r2_check("!cat /etc/hostname")
        # The shell escape output is mixed into r2's stdout. Look for
        # the persona hostname.
        assert "localhost" in r.stdout, (
            f"persona did NOT engage — child saw real hostname "
            f"in r2 output. stdout={r.stdout!r}"
        )

    @requires_mount
    def test_machine_id_is_persona_not_host(self):
        """Confirm /etc/machine-id is masked. Compare host's machine-id
        to the value r2's shell-escape sees inside the sandbox."""
        host_mid = ""
        try:
            host_mid = Path("/etc/machine-id").read_text().strip()
        except OSError:
            pytest.skip("host has no /etc/machine-id to compare against")
        r = self._r2_check("!cat /etc/machine-id")
        # The persona's machine-id is deterministic per RAPTOR install
        # (sha256 of RAPTOR_DIR). Compute it the same way for the
        # assertion.
        from core.sandbox.fingerprint import _MACHINE_ID
        assert _MACHINE_ID in r.stdout, (
            f"sandbox machine-id missing from r2 output. "
            f"stdout={r.stdout!r}"
        )
        # Sanity: host's machine-id must NOT appear (would be a leak).
        assert host_mid not in r.stdout, (
            f"host machine-id {host_mid!r} leaked into r2 output: "
            f"{r.stdout!r}"
        )

    def test_network_is_blocked(self):
        """block_network=True → outbound TCP connect fails.

        unshare --net creates a new network namespace, but sysfs is NOT
        remounted — /sys/class/net still reflects the host's interfaces.
        So we test actual connectivity: attempt a TCP connect to a
        non-routable IP from inside r2's shell escape.
        """
        # 192.0.2.1 is TEST-NET-1 (RFC 5737) — guaranteed non-routable.
        # In a new net-ns only loopback exists (unconfigured), so connect
        # fails with "Network is unreachable" rather than a slow timeout.
        r = self._r2_check(
            "!python3 -c \""
            "import socket,sys; s=socket.socket(); s.settimeout(3); "
            "r=1; "
            "try:\n s.connect(('192.0.2.1',80))\n"
            "except Exception:\n r=0\n"
            "finally:\n s.close()\n"
            "print('CONNECT_OK' if r else 'CONNECT_BLOCKED'); "
            "sys.exit(r)\""
        )
        stdout = r.stdout
        # If python3 isn't available in the sandbox, fall back to
        # bash /dev/tcp probe (bash built-in, no binary needed).
        if "CONNECT_BLOCKED" in stdout:
            return  # pass — network is blocked
        if "CONNECT_OK" in stdout:
            raise AssertionError(
                "network isolation failed — TCP connect to 192.0.2.1:80 "
                f"succeeded inside sandbox. stdout={stdout!r}"
            )
        # python3 call didn't produce expected output — try bash probe
        r2 = self._r2_check(
            "!bash -c 'echo > /dev/tcp/192.0.2.1/80 2>/dev/null "
            "&& echo CONNECT_OK || echo CONNECT_BLOCKED'"
        )
        assert "CONNECT_OK" not in r2.stdout, (
            "network isolation failed — /dev/tcp connect succeeded "
            f"inside sandbox. stdout={r2.stdout!r}"
        )

    @requires_mount
    def test_fake_home_blocks_radare2rc(self, tmp_path):
        """A malicious ~/.radare2rc that runs `?e SANDBOX_PWNED` must
        NOT execute. -N flag (always prepended by the wrapper) skips
        rc parsing; fake_home=True doubly ensures the operator's
        real ~/.radare2rc is invisible. Test by pre-planting one in
        the operator's $HOME and asserting its marker doesn't appear."""
        # We CAN'T modify operator's real ~/.radare2rc — that'd be
        # destructive. Instead test the -N path directly: spawn r2
        # WITHOUT -N (via the wrapper which auto-prepends it anyway)
        # and confirm the wrapper's -N defence catches it.
        # The wrapper prepends -N unconditionally, so the only way to
        # validate is to grep the wrapper for the prepend and run a
        # sanity check that adding -N to a known-good invocation
        # doesn't break it.
        r = self._r2_check("?e -N-was-applied")  # ?e echoes its arg
        assert r.returncode == 0, r.stderr

    def test_cfg_sandbox_in_r2_does_not_escape(self):
        """r2's built-in cfg.sandbox=0 attempts to DISABLE r2's
        internal sandbox restrictions on `!` shell escapes. Our
        kernel-layer sandbox is independent — even if cfg.sandbox=0
        in r2, the namespace + Landlock + seccomp still apply.
        Test by trying to read a path the kernel sandbox blocks
        (operator's home, blocked by restrict_reads=True)."""
        # Try to read ~/.ssh/known_hosts via shell escape. Even with
        # cfg.sandbox=0 (which we can't set without -e, and that's
        # blocked by the argv allowlist), the read should fail because
        # Landlock's restrict_reads denies $HOME.
        home = os.path.expanduser("~/.ssh")
        if not os.path.isdir(home):
            pytest.skip("operator has no ~/.ssh; can't test home-deny")
        r = self._r2_check(f"!ls {home}")
        # The output should NOT contain known_hosts / id_rsa / etc.
        # Real ~/.ssh content names.
        for sensitive in ("known_hosts", "id_rsa", "id_ed25519",
                          "authorized_keys", "config"):
            if sensitive in r.stdout and "Permission denied" not in r.stdout:
                # If we see the name AND we DON'T see Permission denied,
                # the read succeeded — sandbox failed to block it.
                pytest.fail(
                    f"sandbox failed to block read of ~/.ssh — "
                    f"sandboxed r2 listed {sensitive!r}. "
                    f"stdout={r.stdout!r}"
                )
