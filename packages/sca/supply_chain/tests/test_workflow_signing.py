"""Tests for ``packages.sca.supply_chain.workflow_signing``.

Drives an actual git repository created via ``subprocess`` so the
test exercises real ``git log --format=%G?`` output rather than
mocking the subprocess shell.

The detector is anomaly-shaped (see module docstring). Tests
cover both regimes:

  * Norm-is-to-sign (rate ≥ 70%) — per-commit anomaly findings
    for the unsigned ones (medium severity).
  * Norm-is-mixed (0% < rate < 70%) — single summary finding
    (info severity).
  * No-signing-at-all (rate == 0%) — single summary finding
    (info severity).
  * Perfect signing (rate == 100%) — no findings.

Test fixtures with mixed signing rates use a throwaway GPG key
when available; on systems without ``gpg`` we still cover the
all-unsigned + no-git + no-workflows paths via the basic fixture.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from packages.sca.supply_chain.workflow_signing import (
    WorkflowSigningFinding,
    scan_target,
)

# Detector relies on git binary being available. Skip cleanly when
# we can't run any of this.
_HAS_GIT = shutil.which("git") is not None
_HAS_GPG = shutil.which("gpg") is not None


def _patch_safe_env_for_gnupghome(monkeypatch, gnupghome: str) -> None:
    """Make ``RaptorConfig.get_safe_env()`` include GNUPGHOME.

    The detector passes ``env=RaptorConfig.get_safe_env()`` to the
    ``git log`` subprocess.  ``get_safe_env()`` uses a strict
    allowlist that does not include GNUPGHOME (correctly — production
    code must not let a scanned repo steer GPG to an attacker-
    controlled keyring).  ``monkeypatch.setenv`` sets it in
    ``os.environ`` but the allowlist filter still drops it, so the
    test's throwaway keyring is invisible to the detector.

    Wrap ``get_safe_env`` to inject GNUPGHOME into the returned dict
    for the duration of the test.
    """
    from core.config import RaptorConfig
    _orig = RaptorConfig.get_safe_env

    def _patched(**kw):
        env = _orig(**kw)
        env["GNUPGHOME"] = gnupghome
        return env

    monkeypatch.setattr(RaptorConfig, "get_safe_env", staticmethod(_patched))


def _owned_git_env() -> dict[str, str]:
    """Keep a temporary repository on its own index, without changing its parent."""
    env = dict(os.environ)
    env.pop("GIT_INDEX_FILE", None)
    return env


def _git(target: Path, *args: str) -> None:
    r = subprocess.run(
        ["git", "-C", str(target), *args],
        capture_output=True, text=True, check=False, env=_owned_git_env(),
    )
    if r.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed (exit {r.returncode}):\n"
            f"  stderr: {r.stderr}\n  stdout: {r.stdout}"
        )


def _init_repo(target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    _git(target, "init", "--initial-branch=main")
    _git(target, "config", "user.email", "test@example.com")
    _git(target, "config", "user.name", "Test User")
    _git(target, "config", "commit.gpgsign", "false")


def _commit_workflow_unsigned(
    target: Path, name: str, body: str, *, message: str,
) -> None:
    wf_dir = target / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / name).write_text(body, encoding="utf-8")
    _git(target, "add", ".github/")
    _git(
        target, "-c", "commit.gpgsign=false",
        "commit", "--no-gpg-sign", "-m", message,
    )


def _fixture_setup_failure(stage, error):
    """Expose failures of the owned synthetic signer; never dump key material."""
    detail = getattr(error, "stderr", "") or ""
    if isinstance(detail, bytes):
        detail = detail.decode("utf-8", errors="replace")
    detail = "".join(char if char.isprintable() else " " for char in str(detail))[:1200]
    pytest.fail(
        f"synthetic GPG fixture {stage} failed: {type(error).__name__} "
        f"returncode={getattr(error, 'returncode', None)!r}; stderr={detail!r}",
        pytrace=False,
    )


@pytest.fixture()
def gpg_signing_key(tmp_path: Path, request: pytest.FixtureRequest):
    """Generate a throwaway GPG key + verify git can actually use
    it to produce a ``%G?``-verifiable signature in this environment.
    Missing gpg remains a capability skip. Once the installed tool is
    selected, setup failures fail with their actual stage and bounded
    synthetic diagnostics instead of hiding a regression as a skip.

    Yields ``(keyid, gnupghome)`` on success, ``None`` only when gpg
    is absent.
    """
    if not _HAS_GPG:
        yield None
        return
    home_root = tmp_path
    if sys.platform == "darwin":
        short_root = request.getfixturevalue("short_socket_dir")
        if not isinstance(short_root, Path):
            raise TypeError("short_socket_dir must provide an owned Path")
        home_root = short_root
    gnupghome = home_root / "gnupg-fixture"
    gnupghome.mkdir(mode=0o700)
    env = {
        **_owned_git_env(),
        "GNUPGHOME": str(gnupghome),
        "LC_ALL": "C",
        "GPG_TTY": "",
    }
    batch = (
        "%no-protection\n"
        "Key-Type: eddsa\n"
        "Key-Curve: ed25519\n"
        "Name-Real: Test Signer\n"
        "Name-Email: signer@test.invalid\n"
        "Expire-Date: 0\n"
        "%commit\n"
    )
    try:
        try:
            subprocess.run(
                ["gpg", "--batch", "--pinentry-mode=loopback",
                 "--gen-key"],
                input=batch, text=True, env=env,
                check=True, capture_output=True, timeout=60,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            _fixture_setup_failure("key generation", error)
        listed = subprocess.run(
            ["gpg", "--list-secret-keys", "--with-colons"],
            capture_output=True, text=True, env=env, check=True,
        )
        keyid: str | None = None
        fpr: str | None = None
        for line in listed.stdout.splitlines():
            if line.startswith("sec:"):
                cols = line.split(":")
                if len(cols) > 4 and cols[4]:
                    keyid = cols[4]
            elif line.startswith("fpr:") and fpr is None:
                cols = line.split(":")
                if len(cols) > 9 and cols[9]:
                    fpr = cols[9]
        if keyid is None:
            pytest.fail("synthetic GPG fixture listed no secret key after successful generation", pytrace=False)

        # Trust the key ultimately so git's --format=%G? returns "G"
        # (verified) rather than "U" (untrusted-but-valid). Without
        # this step ed25519 signing succeeds but git reports the
        # signature as untrusted, which our detector's _SIGNED_STATUSES
        # set DOES include — but cleaner to test against the
        # canonical "fully verified" status.
        if fpr is not None:
            subprocess.run(
                ["gpg", "--batch", "--yes",
                 "--command-fd", "0", "--edit-key", fpr],
                input="trust\n5\ny\nquit\n",
                text=True, env=env, capture_output=True, check=False,
            )

        # End-to-end smoke: build a throwaway commit + verify %G? returns
        # a signed-ish status. If we can't actually produce a verifiable
        # signature here, skip the test rather than fail with confusing
        # "all commits read as N" assertion errors downstream.
        smoke_repo = tmp_path / "gpg-smoke"
        smoke_repo.mkdir()
        try:
            subprocess.run(
                ["git", "-C", str(smoke_repo), "init",
                 "--initial-branch=main"],
                env=env, check=True, capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(smoke_repo), "config",
                 "user.email", "signer@test.invalid"],
                env=env, check=True, capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(smoke_repo), "config",
                 "user.name", "Test Signer"],
                env=env, check=True, capture_output=True,
            )
            (smoke_repo / "f").write_text("x")
            subprocess.run(
                ["git", "-C", str(smoke_repo), "add", "f"],
                env=env, check=True, capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(smoke_repo),
                 "-c", f"user.signingkey={keyid}",
                 "-c", "gpg.program=gpg",
                 "commit", "-S", "-m", "smoke"],
                env=env, check=True, capture_output=True, text=True,
            )
            verify = subprocess.run(
                ["git", "-C", str(smoke_repo),
                 "-c", "gpg.program=gpg", "log",
                 "--format=%G?", "-n", "1"],
                env=env, check=True, capture_output=True, text=True,
            )
            if verify.stdout.strip() not in ("G", "U"):
                pytest.fail(
                    f"synthetic GPG fixture smoke signature status {verify.stdout.strip()!r}",
                    pytrace=False,
                )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            _fixture_setup_failure("signed commit smoke verification", error)

        yield (keyid, str(gnupghome))
    finally:
        # The first gpg use in a homedir spawns a gpg-agent daemon that
        # later invocations reuse; without an explicit kill it reparents
        # to init and outlives the test run, so tear it down on every
        # exit path (the yield-None skip branches included).
        try:
            subprocess.run(
                ["gpgconf", "--kill", "gpg-agent"],
                env=env, check=False, capture_output=True,
                timeout=15,
            )
        except OSError:
            pass


def _commit_workflow_signed(
    target: Path, name: str, body: str, *, message: str,
    keyid: str, gnupghome: str,
) -> None:
    wf_dir = target / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / name).write_text(body, encoding="utf-8")
    _git(target, "add", ".github/")
    env = {**_owned_git_env(), "GNUPGHOME": gnupghome, "LC_ALL": "C",
           "GPG_TTY": ""}
    result = subprocess.run(
        ["git", "-C", str(target),
         "-c", f"user.signingkey={keyid}",
         "-c", "gpg.program=gpg",
         "commit", "-S", "-m", message],
        env=env, capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        # Surface stderr to make signing-setup issues visible in
        # the test output instead of failing silently.
        raise AssertionError(
            f"git commit -S failed (exit {result.returncode}):\n"
            f"  stderr: {result.stderr}\n"
            f"  stdout: {result.stdout}"
        )
    # Verify the commit actually carries a verified signature in
    # this env. Catches "git -S succeeded but no signature embedded"
    # earlier than the test assertion. Use the same env so git can
    # find the signing key for verification.
    verify = subprocess.run(
        ["git", "-C", str(target),
         "-c", "gpg.program=gpg", "log",
         "--format=%G?", "-n", "1"],
        env=env, capture_output=True, text=True, check=True,
    )
    status = verify.stdout.strip()
    if status not in ("G", "U"):
        raise AssertionError(
            f"signed commit produced %G?={status!r} "
            f"(expected G or U). stderr from commit: "
            f"{result.stderr!r}"
        )


# ---------------------------------------------------------------------------
# Negative cases — no findings regardless of regime.
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _HAS_GIT, reason="git binary not available")
def test_no_git_dir_means_no_findings(tmp_path: Path) -> None:
    """Target isn't a git repo — detector quietly no-ops."""
    assert scan_target(tmp_path, manifests=[]) == []


@pytest.mark.skipif(not _HAS_GIT, reason="git binary not available")
def test_no_workflow_files_means_no_findings(tmp_path: Path) -> None:
    """Repo with no ``.github/workflows/`` — nothing to audit."""
    _init_repo(tmp_path)
    (tmp_path / "README.md").write_text("hi")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "-c", "commit.gpgsign=false",
         "commit", "--no-gpg-sign", "-m", "init")
    assert scan_target(tmp_path, manifests=[]) == []


# ---------------------------------------------------------------------------
# No-signing-at-all regime (rate == 0%): one summary finding.
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _HAS_GIT, reason="git binary not available")
def test_all_unsigned_emits_single_summary_finding(tmp_path: Path) -> None:
    """All commits unsigned — emit ONE summary finding, not 25."""
    _init_repo(tmp_path)
    for i in range(5):
        _commit_workflow_unsigned(
            tmp_path, "ci.yml", f"name: CI\n# rev {i}\non: push\n",
            message=f"commit {i}",
        )
    findings: list[WorkflowSigningFinding] = scan_target(
        tmp_path, manifests=[],
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.stats is not None
    assert f.unsigned_commit is None
    assert f.severity == "info"
    assert f.stats.signing_rate == 0.0
    assert f.stats.unsigned_count == 5


# ---------------------------------------------------------------------------
# Norm-is-to-sign regime (rate ≥ 70%): per-commit anomaly findings.
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    not (_HAS_GIT and _HAS_GPG), reason="gpg not available",
)
def test_anomaly_branch_flags_unsigned_minority(
    tmp_path: Path, gpg_signing_key, monkeypatch,
) -> None:
    """7 signed + 2 unsigned commits — rate is 77.8%, above the
    70% threshold. The 2 unsigned commits are anomalies and each
    gets a finding at medium severity."""
    if gpg_signing_key is None:
        pytest.skip("gpg key generation failed in this environment")
    keyid, gnupghome = gpg_signing_key
    # Production ``_git_log_signatures`` passes
    # ``env=RaptorConfig.get_safe_env()`` which strips GNUPGHOME
    # (correctly — production must not let a scanned repo steer GPG).
    # Inject the test keyring into both os.environ AND get_safe_env.
    monkeypatch.setenv("GNUPGHOME", gnupghome)
    _patch_safe_env_for_gnupghome(monkeypatch, gnupghome)
    _init_repo(tmp_path)
    # 7 signed.
    for i in range(7):
        _commit_workflow_signed(
            tmp_path, "ci.yml",
            f"name: CI\n# rev {i}\non: push\n",
            message=f"signed {i}",
            keyid=keyid, gnupghome=gnupghome,
        )
    # 2 unsigned anomalies.
    for i in range(2):
        _commit_workflow_unsigned(
            tmp_path, "ci.yml",
            f"name: CI\n# unsig {i}\non: push\n",
            message=f"unsigned anomaly {i}",
        )
    findings = scan_target(tmp_path, manifests=[])
    # Only the 2 unsigned commits get findings; the 7 signed ones
    # don't.
    anomaly_findings = [
        f for f in findings if f.unsigned_commit is not None
    ]
    summary_findings = [f for f in findings if f.stats is not None]
    assert len(anomaly_findings) == 2
    assert summary_findings == []  # norm-is-to-sign skips summary
    for f in anomaly_findings:
        assert f.severity == "medium"
        assert f.unsigned_commit is not None
        assert f.unsigned_commit.sig_status == "N"
        assert "unsigned anomaly" in f.unsigned_commit.subject


# ---------------------------------------------------------------------------
# Mixed regime (0% < rate < 70%): summary, no per-commit flood.
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    not (_HAS_GIT and _HAS_GPG), reason="gpg not available",
)
def test_mixed_norm_emits_only_summary(
    tmp_path: Path, gpg_signing_key, monkeypatch,
) -> None:
    """3 signed + 5 unsigned commits — rate is 37.5%, below 70%.
    Don't flag individuals (would be noisy); emit one summary."""
    if gpg_signing_key is None:
        pytest.skip("gpg key generation failed in this environment")
    keyid, gnupghome = gpg_signing_key
    monkeypatch.setenv("GNUPGHOME", gnupghome)
    _patch_safe_env_for_gnupghome(monkeypatch, gnupghome)
    _init_repo(tmp_path)
    for i in range(3):
        _commit_workflow_signed(
            tmp_path, "ci.yml",
            f"name: CI\n# signed {i}\non: push\n",
            message=f"signed {i}",
            keyid=keyid, gnupghome=gnupghome,
        )
    for i in range(5):
        _commit_workflow_unsigned(
            tmp_path, "ci.yml",
            f"name: CI\n# unsigned {i}\non: push\n",
            message=f"unsigned {i}",
        )
    findings = scan_target(tmp_path, manifests=[])
    assert len(findings) == 1
    f = findings[0]
    assert f.stats is not None
    assert f.unsigned_commit is None
    assert f.severity == "info"
    assert 0.0 < f.stats.signing_rate < 0.70


# ---------------------------------------------------------------------------
# Perfect-signing regime (rate == 100%): no findings.
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    not (_HAS_GIT and _HAS_GPG), reason="gpg not available",
)
def test_all_signed_produces_no_findings(
    tmp_path: Path, gpg_signing_key, monkeypatch,
) -> None:
    """100% signed — no anomalies, no summary, no findings."""
    if gpg_signing_key is None:
        pytest.skip("gpg key generation failed in this environment")
    keyid, gnupghome = gpg_signing_key
    monkeypatch.setenv("GNUPGHOME", gnupghome)
    _patch_safe_env_for_gnupghome(monkeypatch, gnupghome)
    _init_repo(tmp_path)
    for i in range(4):
        _commit_workflow_signed(
            tmp_path, "ci.yml",
            f"name: CI\n# {i}\non: push\n",
            message=f"signed {i}",
            keyid=keyid, gnupghome=gnupghome,
        )
    assert scan_target(tmp_path, manifests=[]) == []


# ---------------------------------------------------------------------------
# Path-scope check (independent of signing regime).
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _HAS_GIT, reason="git binary not available")
def test_signed_statuses_include_E_missing_key() -> None:
    """``E`` (cannot check / missing public key) MUST count as
    signed.  Dogfooded against raptor: every workflow-touching
    commit in raptor's history reports ``E`` because the maintainer
    keys aren't in a fresh clone's local trust store — but the
    commits ARE signed (verified on github.com).  Pre-fix the
    detector reported 0% signing rate on the raptor clone; the only
    fix is to treat E as signed for rate-calculation purposes.
    """
    from packages.sca.supply_chain.workflow_signing import (
        _SIGNED_STATUSES,
    )
    # Every git status code OTHER than N must count as signed.
    # N is the only "no signature visible to a reviewer" state.
    for code in ("G", "U", "B", "X", "Y", "R", "E"):
        assert code in _SIGNED_STATUSES, (
            f"{code!r} must count as signed; pre-fix the detector "
            f"reported 0% signing rate on raptor (all commits E)"
        )
    assert "N" not in _SIGNED_STATUSES


def test_signing_rate_with_all_E_status_reports_100_percent(
    tmp_path: Path,
) -> None:
    """Integration-level: an all-E history (every commit signed but
    no local key to verify) computes as 100% signed and emits no
    findings.  The raptor dogfood case."""
    # Mock at the source-of-truth: _git_log_signatures returns
    # tuples of (sha, sig_status, author_name, author_email,
    # subject).  Patch to simulate the raptor case.
    from packages.sca.supply_chain import workflow_signing
    target = tmp_path / "fake_repo"
    target.mkdir()
    (target / ".git").mkdir()  # satisfies _is_git_repo
    fake_walked = [
        (f"sha{i:040x}", "E", "John C", "j@x.com", f"commit {i}")
        for i in range(50)
    ]
    original = workflow_signing._git_log_signatures
    workflow_signing._git_log_signatures = lambda *a, **k: fake_walked
    try:
        findings = workflow_signing.scan_target(target, [])
    finally:
        workflow_signing._git_log_signatures = original
    # All E → all signed → 100% signing rate → no finding emitted.
    assert findings == [], (
        f"all-E history must report no findings (100% signed); "
        f"got {[(f.severity, f.confidence.reason[:80]) for f in findings]}"
    )


def test_only_workflow_paths_audited(tmp_path: Path) -> None:
    """A commit touching only non-workflow files isn't surfaced —
    we audit history of ``.github/workflows/`` and friends, not
    the whole repo. Other commits don't dilute the signing-rate
    computation."""
    _init_repo(tmp_path)
    # Non-workflow commit (should not count toward audit).
    (tmp_path / "README.md").write_text("readme")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "-c", "commit.gpgsign=false",
         "commit", "--no-gpg-sign", "-m", "readme (non-workflow)")
    # Workflow commit.
    _commit_workflow_unsigned(
        tmp_path, "ci.yml", "name: CI\n",
        message="add workflow",
    )
    findings = scan_target(tmp_path, manifests=[])
    # All-unsigned → one summary; the readme commit doesn't dilute
    # the rate.
    assert len(findings) == 1
    f = findings[0]
    assert f.stats is not None
    assert f.stats.commits_walked == 1  # only the workflow commit
    assert f.stats.unsigned_count == 1


@pytest.mark.skipif(not _HAS_GIT, reason="git binary not available")
def test_dependabot_yml_is_audited(tmp_path: Path) -> None:
    """``.github/dependabot.yml`` is CI-executable enough that we
    audit its commit history alongside workflows."""
    _init_repo(tmp_path)
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "dependabot.yml").write_text(
        "version: 2\nupdates: []\n"
    )
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "-c", "commit.gpgsign=false",
         "commit", "--no-gpg-sign", "-m", "add dependabot")
    findings = scan_target(tmp_path, manifests=[])
    assert len(findings) == 1
    f = findings[0]
    assert f.stats is not None
    assert f.stats.unsigned_count == 1


# ---------------------------------------------------------------------------
# Anomaly-branch finding cap.
# ---------------------------------------------------------------------------

@pytest.mark.slow
@pytest.mark.skipif(
    not (_HAS_GIT and _HAS_GPG), reason="gpg not available",
)
def test_anomaly_findings_cap_at_emit_limit(
    tmp_path: Path, gpg_signing_key, monkeypatch,
) -> None:
    """Signing-norm repo with many unsigned anomalies — emit at
    most ``_MAX_PER_COMMIT_FINDINGS`` (20) to keep the report
    readable. Note: each unsigned anomaly drags the rate down;
    the test mixes enough signed commits to keep the rate above
    70% so the anomaly branch fires."""
    if gpg_signing_key is None:
        pytest.skip("gpg key generation failed in this environment")
    from packages.sca.supply_chain import workflow_signing as ws_mod
    keyid, gnupghome = gpg_signing_key
    monkeypatch.setenv("GNUPGHOME", gnupghome)
    _patch_safe_env_for_gnupghome(monkeypatch, gnupghome)
    _init_repo(tmp_path)
    # 80 signed + 25 unsigned → 76% signing rate (above 70%).
    # 25 unsigned anomalies should cap at 20 emitted.
    for i in range(80):
        _commit_workflow_signed(
            tmp_path, "ci.yml",
            f"name: CI\n# signed {i}\non: push\n",
            message=f"signed {i}",
            keyid=keyid, gnupghome=gnupghome,
        )
    for i in range(25):
        _commit_workflow_unsigned(
            tmp_path, "ci.yml",
            f"name: CI\n# unsig {i}\non: push\n",
            message=f"anomaly {i}",
        )
    findings = scan_target(tmp_path, manifests=[])
    # The newest 100 workflow commits include all 25 unsigned anomalies
    # and 75 signed commits, so the signing norm still exceeds 70%.
    # Require the cap to be reached: zero findings would not exercise it.
    anomalies = [f for f in findings if f.unsigned_commit is not None]
    assert len(anomalies) == ws_mod._MAX_PER_COMMIT_FINDINGS


# ---------------------------------------------------------------------------
# Orchestrator integration.
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not _HAS_GIT, reason="git binary not available")
def test_summary_finding_emits_through_orchestrator(
    tmp_path: Path,
) -> None:
    """End-to-end: the orchestrator wires the new detector and
    produces a SupplyChainFinding with ``finding_shape=summary``
    for the all-unsigned case."""
    from packages.sca.supply_chain import evaluate
    _init_repo(tmp_path)
    _commit_workflow_unsigned(
        tmp_path, "ci.yml", "name: CI\n",
        message="add CI",
    )
    findings = evaluate(
        target=tmp_path, manifests=[], deps=[],
    )
    ws_findings = [
        f for f in findings if f.kind == "workflow_unsigned_commit"
    ]
    assert len(ws_findings) == 1
    f = ws_findings[0]
    assert f.evidence["finding_shape"] == "summary"
    assert f.evidence["unsigned_count"] == 1
    assert f.evidence["signing_rate"] == 0.0
    assert f.severity == "info"


def test_bad_signature_status_surfaces_even_at_full_signing_rate(
    tmp_path: Path,
) -> None:
    """``B`` (signature present, verification failed) counts as signed
    for the rate — but it is anomalous in every regime, so it earns its
    own per-commit finding even when the rate branch would otherwise
    emit nothing (100% signed-ish history)."""
    from packages.sca.supply_chain import workflow_signing
    target = tmp_path / "fake_repo"
    (target / ".github" / "workflows").mkdir(parents=True)
    (target / ".git").mkdir()
    fake_walked = [
        (f"aa{i:038x}", "G", "Dev", "d@x.com", f"commit {i}")
        for i in range(9)
    ] + [("bb" + "0" * 38, "B", "Dev", "d@x.com", "odd one")]
    original = workflow_signing._git_log_signatures
    workflow_signing._git_log_signatures = lambda *a, **k: fake_walked
    try:
        findings = workflow_signing.scan_target(target, [])
    finally:
        workflow_signing._git_log_signatures = original
    assert len(findings) == 1
    hit = findings[0].unsigned_commit
    assert hit is not None and hit.sig_status == "B"
    assert findings[0].severity == "medium"


def test_bad_signature_finding_joins_summary_in_mixed_regime(
    tmp_path: Path,
) -> None:
    """In a mixed-signing regime the B-status per-commit signal is
    emitted alongside the usual rate summary, not instead of it."""
    from packages.sca.supply_chain import workflow_signing
    target = tmp_path / "fake_repo"
    (target / ".github" / "workflows").mkdir(parents=True)
    (target / ".git").mkdir()
    fake_walked = [
        (f"cc{i:038x}", "N", "Dev", "d@x.com", f"commit {i}")
        for i in range(8)
    ] + [
        ("dd" + "0" * 38, "G", "Dev", "d@x.com", "signed"),
        ("ee" + "0" * 38, "B", "Dev", "d@x.com", "bad sig"),
    ]
    original = workflow_signing._git_log_signatures
    workflow_signing._git_log_signatures = lambda *a, **k: fake_walked
    try:
        findings = workflow_signing.scan_target(target, [])
    finally:
        workflow_signing._git_log_signatures = original
    b_hits = [f for f in findings
              if f.unsigned_commit and f.unsigned_commit.sig_status == "B"]
    summaries = [f for f in findings if f.stats is not None]
    assert len(b_hits) == 1
    assert len(summaries) == 1


@pytest.mark.skipif(not (_HAS_GIT and _HAS_GPG), reason="git and gpg required for synthetic signer control")
def test_synthetic_gpg_fixture_uses_selected_verifier(tmp_path, monkeypatch, request):
    """The selected real signer also verifies when Git's default verifier is neutral."""
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "gpg.program")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "true")
    generated = gpg_signing_key.__wrapped__(tmp_path, request)
    try:
        keyid, home = next(generated)
        assert type(keyid) is str and keyid
        assert Path(home) == (request.getfixturevalue("short_socket_dir") if sys.platform == "darwin" else tmp_path) / "gnupg-fixture"
        target = tmp_path / "signed-control"
        _init_repo(target)
        _commit_workflow_signed(
            target, "ci.yml", "name: synthetic signer control\n",
            message="synthetic selected verifier control", keyid=keyid, gnupghome=home,
        )
        # Both smoke and signed-workflow helper require real G/U.
    finally:
        generated.close()


def test_owned_git_environment_preserves_parent_settings(monkeypatch):
    """Only a child repository's inherited index override is removed."""
    monkeypatch.setenv("GIT_INDEX_FILE", "/owned-parent-index")
    monkeypatch.setenv("GNUPGHOME", "/owned-keyring")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    before = dict(os.environ)
    child = _owned_git_env()
    assert "GIT_INDEX_FILE" not in child
    assert child["GNUPGHOME"] == "/owned-keyring"
    assert child["GIT_CONFIG_NOSYSTEM"] == "1"
    assert child == {name: value for name, value in before.items() if name != "GIT_INDEX_FILE"}
    assert dict(os.environ) == before


@pytest.mark.skipif(not (_HAS_GIT and _HAS_GPG), reason="git and gpg required for synthetic signer control")
def test_synthetic_signer_preserves_inherited_parent_index(tmp_path, monkeypatch, request):
    """Real smoke and workflow signing leave an unrelated parent index untouched."""
    parent = tmp_path / "parent"
    _init_repo(parent)
    (parent / "parent-only").write_text("parent index material")
    _git(parent, "add", "parent-only")
    index = parent / ".git" / "index"
    original_bytes = index.read_bytes()
    original_mode = index.stat().st_mode
    child = tmp_path / "child"
    child.mkdir()
    with monkeypatch.context() as patch:
        patch.setenv("GIT_INDEX_FILE", str(index))
        inherited = dict(os.environ)
        test_synthetic_gpg_fixture_uses_selected_verifier(child, patch, request)
        assert os.environ["GIT_INDEX_FILE"] == inherited["GIT_INDEX_FILE"]
        assert index.read_bytes() == original_bytes
        assert index.stat().st_mode == original_mode
    assert index.read_bytes() == original_bytes
    assert index.stat().st_mode == original_mode
