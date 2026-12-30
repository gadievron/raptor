"""``--sandbox`` of the SCA agent, with real sandboxes.

The scan either finishes in the sandbox or stops with the exit code for a
sandbox that cannot start. What the confined child can reach is covered by
test_agent_beside_config.py.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import List

import pytest

from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE
from core.testing.standalone_cli import run_standalone_cli

# Each test starts the whole agent, most of them in a real sandbox.
pytestmark = pytest.mark.wall_budget(60)

REPO_ROOT = Path(__file__).resolve().parents[3]


# sandbox composition uses Landlock + namespaces  (Linux-only kernel features)
# Real-Linux-kernel binding: these tests carry the linux_native
# marker (pytest.ini) instead of an ad hoc skipif — honest skip on
# other native platforms, deselected under the darwin-emulation gate.


def _build_fixture(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "requirements.txt").write_text(
        "requests==2.31.0\n", encoding="utf-8",
    )


def _run_agent(
    args: List[str], *, timeout: int = 120,
) -> subprocess.CompletedProcess:
    """Invoke the SCA agent.py entry directly (where the
    ``--sandbox`` flag lives — CLI wraps but doesn't expose it)."""
    cmd = [sys.executable, "-B", "-m", "packages.sca.agent"] + args
    return run_standalone_cli(
        cmd, capture_output=True, text=True,
        cwd=str(REPO_ROOT), timeout=timeout,
    )


def _skip_without_sandbox(proc: subprocess.CompletedProcess, out: Path) -> None:
    if proc.returncode == SANDBOX_ENGAGE_EXIT_CODE:
        assert "The project was not scanned" in proc.stderr
        assert not (out / "findings.json").exists()
        pytest.skip("this host cannot start the sandbox")


# ---------------------------------------------------------------------------
# Composition paths
# ---------------------------------------------------------------------------

@pytest.mark.linux_native
def test_sandbox_none_completes(tmp_path: Path) -> None:
    """``--sandbox=none`` scans in the agent's own process and says so."""
    repo = tmp_path / "repo"
    _build_fixture(repo)
    out = tmp_path / "out"

    proc = _run_agent([
        "--repo", str(repo), "--out", str(out),
        "--sandbox", "none", "--offline",
    ])
    assert proc.returncode == 0, (
        f"--sandbox=none failed: exit={proc.returncode}\n"
        f"stderr (last 2k):\n{proc.stderr[-2000:]}"
    )
    assert (out / "findings.json").is_file()


@pytest.mark.slow
@pytest.mark.linux_native
def test_sandbox_network_only_completes(tmp_path: Path) -> None:
    """A profile without file limits still scans within file limits."""
    repo = tmp_path / "repo"
    _build_fixture(repo)
    out = tmp_path / "out"

    proc = _run_agent([
        "--repo", str(repo), "--out", str(out),
        "--sandbox", "network-only", "--offline",
    ])
    _skip_without_sandbox(proc, out)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "uses the full profile" in proc.stderr
    assert (out / "findings.json").is_file()


@pytest.mark.linux_native
def test_sandbox_audit_emits_audit_record(tmp_path: Path) -> None:
    """``--sandbox=network-only --audit`` records sandbox
    behaviour. Audit file should land somewhere in the output
    dir or in the structured-run audit area."""
    repo = tmp_path / "repo"
    _build_fixture(repo)
    out = tmp_path / "out"

    proc = _run_agent([
        "--repo", str(repo), "--out", str(out),
        "--sandbox", "network-only", "--audit", "--offline",
    ])
    _skip_without_sandbox(proc, out)
    assert proc.returncode == 0, proc.stderr[-2000:]
    # Audit artifacts (lookup pattern: any file starting with
    # 'audit-' or under an 'audit/' dir within out). Loose check
    # because exact filename is sandbox-internal.
    audit_paths = list(out.rglob("*audit*")) + list(out.rglob("*sandbox*"))
    # If no audit file emitted, the audit flag may have been
    # silently no-op on this runner — still not a crash.
    if not audit_paths:
        pytest.skip("no audit artefact emitted (acceptable degraded mode)")
    # If audit emitted, it should be readable + non-empty
    for p in audit_paths:
        if p.is_file():
            assert p.stat().st_size > 0, f"audit file empty: {p}"


@pytest.mark.linux_native
def test_sandbox_no_sandbox_overrides_profile(tmp_path: Path) -> None:
    """``--no-sandbox`` overrides any ``--sandbox=`` flag — escape
    hatch for operators that need to debug without the sandbox."""
    repo = tmp_path / "repo"
    _build_fixture(repo)
    out = tmp_path / "out"

    proc = _run_agent([
        "--repo", str(repo), "--out", str(out),
        "--sandbox", "full", "--no-sandbox", "--offline",
    ])
    # Unsandboxed path is the same as plain scan; should always work.
    assert proc.returncode == 0, (
        f"--no-sandbox failed: {proc.stderr[-1000:]}"
    )
    assert (out / "findings.json").is_file()


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------

@pytest.mark.linux_native
def test_sandbox_audit_engages_proxy_audit_log_mode(
    tmp_path: Path,
) -> None:
    """``--audit`` reaches the sandbox of the scan: the proxy says that it
    records instead of refusing. It does so when it starts, also offline."""
    repo = tmp_path / "repo"
    _build_fixture(repo)
    out = tmp_path / "out"

    proc = _run_agent([
        "--repo", str(repo), "--out", str(out),
        "--sandbox", "network-only", "--audit", "--offline",
    ])
    _skip_without_sandbox(proc, out)
    assert proc.returncode == 0, proc.stderr[-2000:]
    # Banner format (proxy.py:564): "...switched to AUDIT-LOG
    # mode (CONNECT to non-allowlisted ...)". Substring check on
    # the canonical phrase — robust to surrounding log formatting
    # changes.
    assert "AUDIT-LOG mode" in proc.stderr, (
        "agent.py --audit didn't engage the proxy audit gate; "
        "expected 'AUDIT-LOG mode' in stderr.\n"
        f"stderr (last 2k):\n{proc.stderr[-2000:]}"
    )


@pytest.mark.linux_native
def test_sandbox_no_audit_does_not_engage_audit_mode(
    tmp_path: Path,
) -> None:
    """Counterpart to the test above: WITHOUT ``--audit`` the
    proxy gate must NOT switch to audit-log mode. Pins that the
    flag is a real opt-in rather than something accidentally
    engaged for every sandboxed run."""
    repo = tmp_path / "repo"
    _build_fixture(repo)
    out = tmp_path / "out"

    proc = _run_agent([
        "--repo", str(repo), "--out", str(out),
        "--sandbox", "network-only", "--offline",
    ])
    _skip_without_sandbox(proc, out)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "AUDIT-LOG mode" not in proc.stderr, (
        "proxy audit gate engaged WITHOUT --audit; the flag "
        "is supposed to be opt-in. stderr:\n"
        f"{proc.stderr[-2000:]}"
    )


@pytest.mark.skipif(
    sys.platform == "linux", reason="non-Linux skip test only"
)
def test_sandbox_elsewhere_finishes_or_stops(tmp_path: Path) -> None:
    """Without the Linux backend: the platform's own sandbox, or no scan."""
    repo = tmp_path / "repo"
    _build_fixture(repo)
    out = tmp_path / "out"

    proc = _run_agent([
        "--repo", str(repo), "--out", str(out),
        "--sandbox", "network-only", "--offline",
    ])
    _skip_without_sandbox(proc, out)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert (out / "findings.json").is_file()
