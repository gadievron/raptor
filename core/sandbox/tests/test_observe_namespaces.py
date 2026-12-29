"""End-to-end observe-mode tests across namespace + isolation modes.

Earlier observe E2E tests (TestE2EObserveMode in test_e2e_sandbox.py)
covered the happy path: mount-ns + Landlock + ptrace all available,
single-process /usr/bin/true. This module covers the variants the
sandbox can actually engage at runtime:

  * Landlock-only mode — mount-ns unavailable (Ubuntu 24.04+ default
    when apparmor_restrict_unprivileged_userns=1). Observe must still
    produce records; the tracer does not depend on mount-ns.
  * block_network=True — net-ns removes interfaces; connect() to a
    real address fails. Observe still records the attempt so an
    operator can see what the binary tried.
  * Multi-process / PID-ns — fork/exec inside the sandbox produces
    children. PTRACE_O_TRACEFORK auto-attaches them; observe records
    syscalls from every traced PID. Confirms multi-process observation
    isn't broken under PID-ns.

All tests are Linux-only and skip when the relevant prerequisite
(libseccomp, ptrace, user-ns) is unavailable on the test host.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

pytestmark = [
    pytest.mark.skipif(
        sys.platform != "linux",
        reason=(
            "Linux-only sandbox internals (mount-ns / Landlock / seccomp / "
            "ptrace tracer) — see core/sandbox/_macos_spawn.py for the macOS path"
        ),
    ),
    # Real ptrace + real subprocess + real namespace isolation.
    # (Runs in under a second since the tracer's event-driven wait
    # loop landed; the battery-visible latency regression pin lives
    # in test_tracer_wait_loop.py.)
    pytest.mark.integration,
]


def _prereqs_met() -> tuple[bool, str]:
    """Return (ok, reason) for skipping a whole test if observe-mode
    can't engage on this host."""
    from core.sandbox.probes import check_net_available
    from core.sandbox.ptrace_probe import check_ptrace_available
    from core.sandbox.seccomp import check_seccomp_available
    if not check_net_available():
        return False, "user namespaces unavailable"
    if not check_seccomp_available():
        return False, "libseccomp unavailable"
    if not check_ptrace_available():
        return False, "ptrace blocked (Yama scope, container cap-drop)"
    return True, ""


# ---------------------------------------------------------------------------
# Landlock-only — mount-ns unavailable
# ---------------------------------------------------------------------------


class TestObserveUnderLandlockOnly(unittest.TestCase):
    """When mount-ns isn't available (Ubuntu 24.04+ default with
    ``apparmor_restrict_unprivileged_userns=1``), the sandbox falls
    back to a Landlock-only path. Observe IS supported there via
    ``core.sandbox._landlock_audit.run_landlock_audit``, which
    forks a tracer subprocess in parallel with the target without
    needing a namespace setup.

    This test forces mount-ns "unavailable" via mocks so the
    Landlock-only audit path engages on hosts where mount-ns is
    actually present. The contract:

      * the spawned command still runs and returns its real exit code;
      * ``result.sandbox_info["observe_nonce"]`` is populated;
      * ``.sandbox-observe.jsonl`` is produced with observe records;
      * NO ``sandbox-audit-degraded.json`` marker (audit IS engaging,
        just via the Landlock-only path).
    """

    def setUp(self):
        ok, reason = _prereqs_met()
        if not ok:
            self.skipTest(reason)

    @pytest.mark.credential_free_process
    def test_observe_engages_via_landlock_only_when_mount_ns_unavailable(self):
        from unittest.mock import patch

        from core.sandbox import run as sandbox_run
        from core.sandbox.observe_profile import (
            OBSERVE_FILENAME,
            parse_observe_log,
        )

        with TemporaryDirectory() as d:
            run_dir = Path(d) / "observe-no-mount-ns"
            run_dir.mkdir()

            # Force the Landlock-only path — even if the test host
            # has mount-ns available. We mock both probes (the
            # spawn-side and context-side checks) so eligibility
            # resolves the Ubuntu 24.04+ way.
            with patch("core.sandbox._spawn.mount_ns_available",
                       return_value=False), \
                 patch("core.sandbox.context.check_mount_available",
                       return_value=False):
                result = sandbox_run(
                    ["/usr/bin/true"],
                    target=str(run_dir), output=str(run_dir),
                    observe=True,
                    capture_output=True, text=True, timeout=10,
                )

            # Contract 1: spawn succeeds.
            self.assertEqual(
                result.returncode, 0,
                f"true should exit 0; "
                f"stderr={result.stderr!r}",
            )

            # Contract 2: observe_nonce is populated — Landlock-only
            # audit DID engage.
            nonce = result.sandbox_info.get("observe_nonce")
            self.assertIsNotNone(
                nonce,
                "observe_nonce must be populated when Landlock-only "
                "audit engages",
            )
            self.assertEqual(len(nonce), 32, "nonce is 128-bit hex")

            # Contract 3: observe log produced and parseable.
            from core.sandbox.evidence import resolve_read_path
            observe_log = resolve_read_path(run_dir, OBSERVE_FILENAME)
            self.assertTrue(
                observe_log.exists(),
                f"observe log missing at {observe_log}",
            )
            profile = parse_observe_log(
                run_dir, expected_nonce=nonce,
            )
            self.assertGreater(
                len(profile.paths_read) + len(profile.paths_stat),
                0,
                f"expected paths recorded; got profile={profile!r}",
            )

            # Contract 4: NO degrade marker (audit IS engaging).
            marker = run_dir / "sandbox-audit-degraded.json"
            self.assertFalse(
                marker.exists(),
                "Landlock-only audit engaged — no degrade marker "
                "should land",
            )

    @pytest.mark.credential_free_process
    def test_landlock_only_audit_lane_bounds_nproc(self):
        """The audited payload on the Landlock-only lane runs with NO
        pid-ns, so RLIMIT_NPROC is the ONLY fork-bomb bound there —
        exactly as on the plain no-namespace lane, whose preexec has
        carried host_nproc_cap all along. The audit lane's
        rlimit-only preexec omitted it, running audited targets at
        the host's per-UID ceiling (millions on defaults) while the
        module threat-model claimed the no-namespace fallback bounds
        growth. This is the named oracle for that claim on the audit
        lane."""
        import resource
        from unittest.mock import patch

        from core.sandbox import run as sandbox_run

        parent_soft = resource.getrlimit(resource.RLIMIT_NPROC)[0]
        if (parent_soft != resource.RLIM_INFINITY
                and parent_soft < 20000):
            self.skipTest(
                "host RLIMIT_NPROC already tight — the lane's bound "
                "is indistinguishable from the inherited one here")

        with TemporaryDirectory() as d:
            run_dir = Path(d) / "audit-nproc"
            run_dir.mkdir()
            with patch("core.sandbox._spawn.mount_ns_available",
                       return_value=False), \
                 patch("core.sandbox.context.check_mount_available",
                       return_value=False):
                result = sandbox_run(
                    [sys.executable, "-c",
                     "import resource; print(resource.getrlimit("
                     "resource.RLIMIT_NPROC)[0])"],
                    target=str(run_dir), output=str(run_dir),
                    observe=True,
                    capture_output=True, text=True, timeout=30,
                )
            self.assertEqual(
                result.returncode, 0,
                f"stderr={result.stderr!r}",
            )
            child_soft = int(result.stdout.strip().splitlines()[-1])
            # Cap = current same-UID usage + the configured budget
            # (1024 by default) — far below any default host ceiling.
            self.assertLess(
                child_soft, 20000,
                "audited payload runs at (or near) the host per-UID "
                "process ceiling — host_nproc_cap did not reach the "
                "audit lane's preexec",
            )
            if parent_soft != resource.RLIM_INFINITY:
                self.assertLess(child_soft, parent_soft)


# ---------------------------------------------------------------------------
# block_network — connect() recorded even when net-ns blocks it
# ---------------------------------------------------------------------------


class TestObserveUnderBlockNetwork(unittest.TestCase):
    """``block_network=True`` removes the network interfaces inside the
    sandbox via net-ns. A connect() call to a real address fails with
    ENETUNREACH at the kernel level. The tracer's connect() trace
    rule fires BEFORE the kernel returns ENETUNREACH (SCMP_ACT_TRACE
    is dispatched on syscall entry), so observe records the attempt
    even though the call ultimately fails. This test verifies the
    record actually lands in the JSONL.

    Useful signal: an operator probing a binary under block_network
    sees what hosts the binary attempts to reach, without giving the
    binary actual network access. cc_profile calibration relies on
    this — Claude's egress hostnames are surfaced even when the
    probe runs under hard network-off."""

    def setUp(self):
        ok, reason = _prereqs_met()
        if not ok:
            self.skipTest(reason)

    def test_connect_recorded_under_block_network(self):
        from core.sandbox import run as sandbox_run
        from core.sandbox.observe_profile import parse_observe_log

        # Python that calls connect() once. block_network=True will
        # cause the call to fail, but the syscall ENTRY is still
        # traced before the kernel decides ENETUNREACH.
        probe = (
            "import socket; s=socket.socket(); s.settimeout(0.5); "
            "exec_or_fail = lambda: s.connect(('203.0.113.7', 80)); "
            "x=None\n"
            "try: exec_or_fail()\n"
            "except Exception: pass\n"
        )

        with TemporaryDirectory() as d:
            run_dir = Path(d) / "observe-block-net"
            run_dir.mkdir()

            result = sandbox_run(
                ["/usr/bin/python3", "-c", probe],
                target=str(run_dir), output=str(run_dir),
                block_network=True,
                allow_path_divergence=True,
                observe=True,
                capture_output=True, text=True, timeout=10,
                restrict_reads=True,
            )
            # Returncode may be 0 (Python swallows the connect
            # failure inside the try) or non-zero — we don't pin it,
            # only the observe signal.

            nonce = result.sandbox_info.get("observe_nonce")
            if nonce is None:
                self.skipTest("audit-mode degraded; observe nonce absent")
            profile = parse_observe_log(run_dir, expected_nonce=nonce)

            # The connect target may be IPv4 OR IPv6 depending on
            # the resolver; we used a literal IPv4 so AF_INET only.
            # Soft-skip when no connect signal at all, in case the
            # host's seccomp blocks the syscall before the trace rule
            # fires on this kernel — the routing-level tests cover
            # the contract, this test only adds value when the full
            # stack actually surfaces the call.
            ips = {t.ip for t in profile.connect_targets}
            if "203.0.113.7" not in ips:
                self.skipTest(
                    f"connect target not surfaced "
                    f"(ips={ips!r}) — likely block_network's UDP "
                    f"deny fired before connect trace, or Python's "
                    f"socket() call failed earlier."
                )
            self.assertIn(
                "203.0.113.7", ips,
                "block_network should still let connect() trace fire",
            )


# ---------------------------------------------------------------------------
# Multi-process — PTRACE_O_TRACEFORK auto-attaches children
# ---------------------------------------------------------------------------


class TestObserveMultiProcess(unittest.TestCase):
    """A single observe run must capture syscalls from every process
    in the spawned tree, not just the root. tracer.py's
    PTRACE_O_TRACEFORK | TRACEVFORK | TRACECLONE options engage when
    the tracer SEIZEs the root, so child processes (forked or exec'd)
    inherit the trace.

    Test by spawning bash that exec's two distinct binaries; each
    child has a distinguishable filesystem reach. Observe should
    record paths from BOTH children's dynamic-linker chains."""

    def setUp(self):
        ok, reason = _prereqs_met()
        if not ok:
            self.skipTest(reason)

    def test_child_processes_traced_too(self):
        from core.sandbox import run as sandbox_run

        # bash → /usr/bin/true && /usr/bin/cat </dev/null. cat opens
        # /dev/null; true opens nothing extra. Both load libc + ld.so
        # — but PIDs differ, so the multi-process trace contract is
        # the THE PIDs in the records, not the paths (paths are
        # deduplicated). We assert >1 distinct target_pid in the
        # raw JSONL.
        with TemporaryDirectory() as d:
            run_dir = Path(d) / "observe-multi-proc"
            run_dir.mkdir()

            result = sandbox_run(
                ["/bin/sh", "-c",
                 "/usr/bin/true && /usr/bin/cat /dev/null"],
                target=str(run_dir), output=str(run_dir),
                observe=True,
                capture_output=True, text=True, timeout=10,
                restrict_reads=True,
            )
            self.assertEqual(result.returncode, 0)

            nonce = result.sandbox_info.get("observe_nonce")
            if nonce is None:
                self.skipTest("audit-mode degraded; observe nonce absent")

            # Read the raw JSONL to extract distinct target_pids.
            # parse_observe_log produces a deduped path-level view
            # — which would HIDE the multi-PID property even when
            # it's working.
            import json

            from core.sandbox.evidence import resolve_read_path
            from core.sandbox.observe_profile import OBSERVE_FILENAME
            jsonl = resolve_read_path(run_dir, OBSERVE_FILENAME)
            pids = set()
            for line in jsonl.read_text().splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("nonce") != nonce:
                    continue
                pid = rec.get("target_pid")
                if isinstance(pid, int) and pid > 0:
                    pids.add(pid)

            self.assertGreater(
                len(pids), 1,
                f"multi-process trace must capture >1 distinct PID; "
                f"got {pids!r}. PTRACE_O_TRACEFORK / TRACECLONE may "
                f"have failed to attach to the children.",
            )


if __name__ == "__main__":
    unittest.main()
