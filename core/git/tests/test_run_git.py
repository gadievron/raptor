"""Tests for :mod:`core.git.run` — the single plain-subprocess git
runner — plus the drift census that keeps per-module ``_git`` /
``_run_git`` wrapper copies (each one re-deciding argv hardening, env
sanitisation, and capture bounding) from coming back.
"""

from __future__ import annotations

import ast
import shutil
from pathlib import Path

import pytest

from core.git.run import DEFAULT_CAPTURE_BYTES, DEFAULT_TIMEOUT_S, run_git
from core.sandbox._capture import capture_truncated

REPO = Path(__file__).resolve().parents[3]

_IDENT = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
}

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None, reason="git not installed",
)


@pytest.fixture
def fixture_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert run_git(["init", "-q", str(repo)],
                   env_overrides=_IDENT, hooks_checked=True).returncode == 0
    (repo / "a.txt").write_text("alpha\n", encoding="utf-8")
    assert run_git(["add", "-A"], repo=repo,
                   env_overrides=_IDENT, hooks_checked=True).returncode == 0
    assert run_git(["commit", "-q", "-m", "one"], repo=repo,
                   env_overrides=_IDENT, hooks_checked=True).returncode == 0
    return repo


# ── behavior ──────────────────────────────────────────────────────────


def test_runs_against_repo_via_dash_c(fixture_repo: Path) -> None:
    proc = run_git(["rev-parse", "HEAD"], repo=fixture_repo)
    assert proc.returncode == 0
    assert len(proc.stdout.strip()) == 40


def test_nonzero_exit_is_returned_not_raised(fixture_repo: Path) -> None:
    proc = run_git(["rev-parse", "--verify", "no-such-rev"],
                   repo=fixture_repo)
    assert proc.returncode != 0


def test_text_false_returns_bytes(fixture_repo: Path) -> None:
    proc = run_git(["rev-parse", "HEAD"], repo=fixture_repo, text=False)
    assert isinstance(proc.stdout, bytes)


def test_default_argv_is_strict_readonly(fixture_repo: Path) -> None:
    """network=False must build the transport-refusing argv."""
    proc = run_git(["rev-parse", "HEAD"], repo=fixture_repo)
    assert "protocol.allow=never" in proc.args
    assert proc.args[0] == "git"


def test_network_argv_keeps_transports() -> None:
    """network=True keeps the per-protocol pins (no blanket refusal);
    argv-only check — nothing is dialled (``version`` has no remote)."""
    proc = run_git(["version"], network=True)
    assert proc.returncode == 0
    assert "protocol.allow=never" not in proc.args


def test_capture_is_byte_bounded_with_out_of_band_facts(
        fixture_repo: Path) -> None:
    (fixture_repo / "big.txt").write_text("x" * 4096, encoding="utf-8")
    run_git(["add", "-A"], repo=fixture_repo, env_overrides=_IDENT,
            hooks_checked=True)
    run_git(["commit", "-q", "-m", "two"], repo=fixture_repo,
            env_overrides=_IDENT, hooks_checked=True)
    proc = run_git(["show", "HEAD:big.txt"], repo=fixture_repo,
                   capture_cap=64)
    assert capture_truncated(proc) == (True, False)
    # Bounded retention plus one explicit in-band (display-only) marker.
    assert "truncated" in proc.stdout
    assert len(proc.stdout) < 1024


def test_uncapped_read_records_no_truncation(fixture_repo: Path) -> None:
    proc = run_git(["rev-parse", "HEAD"], repo=fixture_repo)
    assert capture_truncated(proc) == (False, False)


def test_env_overrides_ride_on_top(tmp_path: Path) -> None:
    repo = tmp_path / "r2"
    repo.mkdir()
    run_git(["init", "-q", str(repo)], env_overrides=_IDENT, hooks_checked=True)
    (repo / "f").write_text("1", encoding="utf-8")
    run_git(["add", "-A"], repo=repo, env_overrides=_IDENT, hooks_checked=True)
    run_git(["commit", "-q", "-m", "m"], repo=repo, env_overrides=_IDENT,
            hooks_checked=True)
    proc = run_git(["log", "-1", "--format=%an"], repo=repo)
    assert proc.stdout.strip() == "t"


def test_network_flag_drives_proxy_env_choice(monkeypatch) -> None:
    """network=True must opt in to the proxy-preserving env (git dials
    the remote directly); network=False gets the fully-stripped env."""
    import core.git.run as mod

    calls: list[bool] = []
    real = mod.get_safe_git_env

    def spy(*, preserve_proxy: bool = False) -> dict[str, str]:
        calls.append(preserve_proxy)
        return real(preserve_proxy=preserve_proxy)

    monkeypatch.setattr(mod, "get_safe_git_env", spy)
    run_git(["version"])
    run_git(["version"], network=True)
    assert calls == [False, True]


def test_defaults_are_sane() -> None:
    # Two-direction pins (rationale in core/git/run.py): a shrunk cap
    # re-breaks legitimate large log/diff parses; a grown default
    # re-opens the memory hand-off the bound exists to stop.
    assert DEFAULT_CAPTURE_BYTES == 8 * 1024 * 1024
    assert DEFAULT_TIMEOUT_S == 60


# ── drift census ──────────────────────────────────────────────────────

_RUNTIME_TREES = ("core", "packages", "libexec", "plugins", "engine")

#: Wrapper names whose per-module copies this consolidation removed.
_WRAPPER_NAMES = frozenset({"_git", "_run_git", "run_git"})

#: Files whose named wrapper may still call subprocess directly.
#:   core/git/run.py        — the single home itself.
#:   core/run/provenance.py — the TRUSTED-checkout branch only: it must
#:     keep answering on degraded installs where core.config (required
#:     by run_git's env helper) cannot import; its untrusted branch
#:     rides run_git (pinned below).
_ALLOWLIST = frozenset({
    "core/git/run.py",
    "core/run/provenance.py",
})


def _iter_runtime_modules():
    for tree in _RUNTIME_TREES:
        root = REPO / tree
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.py")):
            rel = path.relative_to(REPO).as_posix()
            if "/tests/" in f"/{rel}" or path.name.startswith("test_"):
                continue
            yield path, rel


def _direct_subprocess_calls(fn: ast.AST) -> bool:
    for sub in ast.walk(fn):
        if (isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr in ("run", "Popen")
                and isinstance(sub.func.value, ast.Name)
                and sub.func.value.id == "subprocess"):
            return True
    return False


# This full-tree AST census runs in the nightly tier; focused controls stay fast.
@pytest.mark.slow
def test_no_git_wrapper_copies_outside_the_single_home() -> None:
    offenders: list[str] = []
    scanned = 0
    wrappers_seen = 0
    for path, rel in _iter_runtime_modules():
        scanned += 1
        try:
            mod = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(mod):
            if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.name in _WRAPPER_NAMES):
                wrappers_seen += 1
                if _direct_subprocess_calls(node) and rel not in _ALLOWLIST:
                    offenders.append(f"{rel}:{node.lineno}:{node.name}")
    assert not offenders, (
        "git wrapper copy re-running subprocess directly — route through "
        f"core.git.run.run_git instead: {offenders}"
    )
    # Non-vacuity: the walk must actually cover the runtime trees and
    # see the migrated wrapper shims (which still exist by name).
    assert scanned > 200, f"census walked only {scanned} modules"
    assert wrappers_seen >= 8, f"census saw only {wrappers_seen} wrappers"


#: (file, wrapper name) pairs that must stay delegated to run_git.
_DELEGATED = (
    ("core/dataflow/parser_pack_harvest.py", "_run_git"),
    ("core/dataflow/cvefix_walk.py", "_run_git"),
    ("core/git/dirty.py", "_run_git"),
    ("core/run/provenance.py", "_git"),
    ("core/recall/crossfile_python.py", "_git"),
    ("core/recall/cvefix_manifest.py", "_git"),
    ("core/audit/corpus/sources.py", "_run_git"),
    ("core/analysis/gadget_oracle_precision.py", "_git"),
)


def test_migrated_wrappers_delegate_to_run_git() -> None:
    for rel, name in _DELEGATED:
        text = (REPO / rel).read_text(encoding="utf-8")
        mod = ast.parse(text)
        segments = [
            ast.get_source_segment(text, node)
            for node in ast.walk(mod)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ]
        assert segments, f"{rel}: wrapper {name} disappeared"
        assert any(seg and "run_git(" in seg for seg in segments), (
            f"{rel}: {name} no longer delegates to core.git.run.run_git"
        )


def test_openant_provenance_closures_delegate_to_run_git() -> None:
    """The scanner's two inline ``_git`` closures (text provenance probe
    + bytes object reader) must stay on the shared runner."""
    text = (REPO / "packages/openant/scanner.py").read_text(encoding="utf-8")
    assert text.count("run_git(") >= 3  # two closures + the commit read
    assert "subprocess.run(" not in text


def test_deliberate_variants_stay_off_the_plain_runner() -> None:
    """git_oracle runs git INSIDE the sandbox; forcing it onto the
    plain runner would drop isolation. Pin the stronger posture."""
    text = (REPO / "core/audit/git_oracle.py").read_text(encoding="utf-8")
    assert "sandbox_run(" in text
    assert "max_capture_bytes" in text
