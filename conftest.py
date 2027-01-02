"""Root-level pytest config.

libexec/ scripts now refuse to run without one of CLAUDECODE,
_RAPTOR_TRUSTED, or RAPTOR_DIR set in the environment (see the
trust-marker block at the top of each script). Several test suites
subprocess-invoke libexec scripts and inherit env from this test
runner — set the marker once here so every test is treated as a
trusted caller by default.

Tests that exercise the refusal path explicitly pop the marker from
the subprocess env when they spawn the wrapper.

`RAPTOR_DIR` is also set here. Modules that follow the project's
"hard lookup, no fallbacks" path-safety rule (CLAUDE.md, e.g.
packages/llm_analysis/agent.py) read `os.environ["RAPTOR_DIR"]` at
import time and KeyError if unset. CI runners and developer
shells that don't pre-export RAPTOR_DIR would otherwise fail
test collection. Set it here to the project root (the directory
this conftest.py lives in) so the import-time lookup succeeds
in every test invocation, while production code paths still
require operators to set it explicitly per the launcher rule.
"""

from collections.abc import Callable

import os
import sys
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("_RAPTOR_TRUSTED", "1")

# Disable reach_verdict_log atexit flush during tests so the synthetic
# inventories that test suites build don't pollute the operator-facing
# sidecar (the cross-project verdict-frequency log is supposed to
# reflect real operator runs, not the test corpus). Tests that
# exercise the log directly opt back in via ``RAPTOR_REACH_VERDICT_LOG``
# pointing at a tmp file (see core/analysis/tests/test_reach_verdict_log.py).
os.environ.setdefault("RAPTOR_REACH_VERDICT_LOG_DISABLED", "1")

# Same class of sidecar, same rule: the per-model reliability ledger
# (``core.llm.scorecard``) is operator telemetry — real runs grading
# real models. Any test that reaches a scorecard flush WITHOUT its
# suite's isolation fixture (a producer exercised from another tree,
# or a producer that lands before its fixture does) would fall
# through to the DEFAULT ledger path under RAPTOR_DIR and write
# fabricated cells (test models, synthetic decision classes) into
# production telemetry. Point the default at a session-scoped scratch
# file so that fallback is harmless everywhere; per-suite fixtures
# that pin their own tmp path run later and win, and a deliberately
# exported RAPTOR_SCORECARD_PATH survives (``setdefault``).
os.environ.setdefault(
    "RAPTOR_SCORECARD_PATH",
    os.path.join(
        tempfile.gettempdir(),
        f"raptor-pytest-scorecard-{os.getpid()}.json",
    ),
)

# Force RAPTOR_DIR to point at THIS worktree, not whatever the
# developer's login shell exports. ``setdefault`` is a no-op when the
# env var is already set, so a developer with multiple checkouts who
# exports ``RAPTOR_DIR=/home/me/other-raptor`` in their profile would
# silently run the test SUBPROCESS bootstrap (e.g.
# core/sandbox/tests/test_fork_safe_warn*.py) against the wrong tree
# — failing with "No module named core.sandbox._fork_safe_warn" when
# the module is new on this branch but missing from the other tree.
#
# CI environments that pre-export RAPTOR_DIR correctly are unaffected
# (the path already matches). Mismatch surfaces as a one-line warning
# on stderr so the developer notices the divergence.
_conftest_dir = str(Path(__file__).resolve().parent)
_existing = os.environ.get("RAPTOR_DIR")
if _existing and _existing != _conftest_dir:
    print(
        f"conftest: overriding RAPTOR_DIR ({_existing!r} → {_conftest_dir!r}) "
        f"to match the worktree this test run lives in",
        file=sys.stderr,
    )
os.environ["RAPTOR_DIR"] = _conftest_dir

# The operator's real ``~/.config/raptor/models.json`` must never
# steer tests: a configured API-served primary (e.g. a Bedrock entry)
# flips model selection, egress enablement and provider construction
# for every test that builds a real ``LLMConfig`` — observed as a
# full-suite hang when the egress proxy dutifully allowed the
# configured Bedrock host and a test's SDK call attempted a live
# connection. Keep an actual empty-models resource for the unconfigured
# test session: native launch protection must deny a real config object.
# Tests that exercise config parsing set their own path afterwards, and
# an explicitly exported RAPTOR_CONFIG remains untouched, even if empty.
_pytest_models_missing = str(Path(_conftest_dir) / ".pytest-no-operator-models.json")
# An xdist worker, or the child of a fresh_process test, inherits its parent's
# default config, which it does not own. It makes its own instead, but only when
# its direct parent is the process that published exactly this path: any other
# RAPTOR_CONFIG was someone's choice.
_PYTEST_MODELS_HANDOFF = "RAPTOR_PYTEST_DEFAULT_MODELS"
if (("PYTEST_XDIST_WORKER" in os.environ or "RAPTOR_PYTEST_FRESH_REPORTS" in os.environ)
        and os.environ.get(_PYTEST_MODELS_HANDOFF)
        == f"{os.getppid()}:{os.environ.get('RAPTOR_CONFIG')}"):
    del os.environ["RAPTOR_CONFIG"]
# Never pass on a handoff that this process did not publish itself.
os.environ.pop(_PYTEST_MODELS_HANDOFF, None)
_pytest_models_default = "RAPTOR_CONFIG" not in os.environ
_pytest_models_roots: tuple[Path, ...] = ()  # The private folder of the default config made below.
os.environ.setdefault("RAPTOR_CONFIG", _pytest_models_missing)
if _pytest_models_default and os.environ.get("RAPTOR_CONFIG") == _pytest_models_missing:
    # Keep the prior non-operator sentinel if creation fails. Publish the
    # real path only after the new private file is fully written/closed.
    _pytest_models_dir = tempfile.mkdtemp(prefix=f"raptor-pytest-{os.getpid()}-models-")
    _pytest_models_fd, _pytest_models_path = tempfile.mkstemp(
        prefix="models-", suffix=".json", dir=_pytest_models_dir,
    )
    with os.fdopen(_pytest_models_fd, "w", encoding="utf-8") as _pytest_models_stream:
        _pytest_models_stream.write('{"models": []}\n')
    if os.environ.get("RAPTOR_CONFIG") == _pytest_models_missing:
        os.environ["RAPTOR_CONFIG"] = _pytest_models_path
        os.environ[_PYTEST_MODELS_HANDOFF] = f"{os.getpid()}:{_pytest_models_path}"
        _pytest_models_roots = (Path(_pytest_models_dir),)
    # The controller/worker/native-child lifetime may outlast fixtures.
    # Retain this pid-owned resource for existing scratch retirement;
    # do not unlink it from a test teardown or manufacture a receipt.

# The claude CLI transport is the models.json analog for hosts running
# inside (or alongside) a live claude session: with ``CLAUDECODE`` set
# or ``claude`` on PATH, ``LLMClient()`` happily selects the
# claudecode transport, and any test that reaches a real dispatch —
# observed: run_orchestrator's IRIS refine loop building its
# "library callers and tests" fallback client — spawns the OPERATOR'S
# live CLI and spends real model budget as a side effect of running a
# tier. Live-LLM invocation from tests is explicit opt-in: export
# RAPTOR_TEST_LIVE_LLM=1 to run deliberately-live tests; everything
# else gets the spawn-time kill switch (billed claude spawns raise a
# named error; detection, selection and mock-driven transport-shape
# tests are unaffected). Subprocesses inherit the switch, so
# CLI-invoking e2e tests are covered without per-file plumbing.
# Force-assigned, not setdefault: an ambient RAPTOR_CC_TRANSPORT_
# DISABLED=0 (the documented spelling for keeping the transport live
# in production) would otherwise defeat the hermetic default silently.
# RAPTOR_TEST_LIVE_LLM=1 is the ONE spelling that makes test sessions
# live; per-module spawn-machinery opt-outs go through the
# cc_spawn_machinery_enabled fixture below.
if os.environ.get("RAPTOR_TEST_LIVE_LLM") != "1":
    os.environ["RAPTOR_CC_TRANSPORT_DISABLED"] = "1"

# The ambient CLI-backend selection is operator config of the same
# kind and must not steer tests either. With CLAUDE_CODE_USE_BEDROCK
# exported in the developer's shell, every test that builds a real CLI
# child env (``cc_subprocess_env(mint_aws_credentials=True)`` under
# ``run_skill_dispatch``/``invoke_cc`` — the spawn itself is mocked,
# but the env build runs first) takes the Bedrock branch and resolves
# the developer's ACTUAL AWS credential chain: a live botocore network
# call, observed stalling each such test for ~5 minutes behind an
# unreachable STS endpoint and copying real secret material into
# unit-test env dicts. CI exports neither var, so no test may rely on
# them ambiently — dropping them makes developer-shell runs
# CI-identical. Tests that exercise the Bedrock/Vertex overlays set
# the vars explicitly (monkeypatch.setenv, which runs after this
# import-time scrub and wins). The scrub honors the same single
# opt-in spelling as the transport kill switch above: a deliberately
# live session (RAPTOR_TEST_LIVE_LLM=1) on a Bedrock-/Vertex-only
# host must reach the real CLI WITH its backend selection, or the
# opted-in live tests would spawn a CLI pointed at a backend the
# host cannot serve.
if os.environ.get("RAPTOR_TEST_LIVE_LLM") != "1":
    for _backend_var in ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX"):
        os.environ.pop(_backend_var, None)

# Semgrep phones home on any invocation (semgrep.dev version check,
# anonymous metrics) unless suppressed; tests that shell out to a real
# semgrep — directly or through libexec — otherwise burn connect
# retries against the egress deny and trip the session-end leak
# tripwire. Production spawns get the same pair from get_safe_env().
os.environ.setdefault("SEMGREP_ENABLE_VERSION_CHECK", "0")
os.environ.setdefault("SEMGREP_SEND_METRICS", "off")

# Put the repo root on sys.path so ``from core.X import Y`` and
# ``from packages.Y.Z import W`` resolve during pytest collection.
# pytest.ini's ``pythonpath`` only lists a handful of package-standalone
# roots; ``--import-mode=importlib`` deliberately declines to auto-insert
# rootdir. Without this, parent-package ``__init__.py`` files that import
# from ``core.*`` fail collection whenever an xdist worker's batch starts
# with a test that hasn't already transitively imported something from
# ``core.*``. Insert at position 0 to shadow any environment-inherited
# ``core``/``packages`` on PYTHONPATH — the worktree conftest.py lives in
# is the source of truth per the RAPTOR_DIR block above.
if _conftest_dir not in sys.path:
    sys.path.insert(0, _conftest_dir)

# Pytest consults this hook only when a case has no explicit ID.
from core.testing import fresh_process as _fresh_process  # noqa: E402
from core.testing import provider_access_block as _provider_access_block  # noqa: E402
from core.testing.param_ids import (  # noqa: E402
    pytest_make_parametrize_id as pytest_make_parametrize_id,
)


# ---------------------------------------------------------------------------
# Darwin-emulation standing gate
# ---------------------------------------------------------------------------
#
# ``RAPTOR_TEST_EMULATE_PLATFORM=darwin`` runs the session with
# ``sys.platform`` patched to "darwin" BEFORE collection, so every
# platform-dispatching path — production dispatch, module-level skipif
# conditions, platform-resolved vocabularies — takes its darwin branch
# on a Linux host. That catches the Linux-authored-assertion class (a
# test that encodes the Linux answer for a platform-resolved value) in
# the cheap Linux lane instead of on a macOS runner.
#
# Three effects, all scoped to sessions with the env var set:
#
#  * ``sys.platform`` is patched in pytest_configure — pre-collection,
#    so test modules import after the patch and import-time gates see
#    the emulated platform.
#  * pytest's basetemp is relocated under a darwin-shaped tmp path
#    (…/private/var/folders/…): assertions that substring-match the
#    Linux tmp layout against ``tmp_path``-derived paths fail here
#    instead of on a real mac, where the per-user temp tree
#    legitimately contains "/var/folders". An explicit ``--basetemp``
#    still wins (per-run flags beat the gate). The relocation root
#    carries the reaper-listed ``raptor-pytest-`` prefix so a killed
#    session's leak is reclaimed like any other pytest scratch.
#  * every test marked ``darwin_native`` or ``linux_native``
#    (pytest.ini) is DESELECTED: the markers declare a binding to the
#    real kernel, and emulation must never stack on real kernel
#    behaviour — a monkeypatched darwin shape with the real kernel's
#    own clamp applying underneath measures neither platform.
#
# On native (un-emulated) runs the markers skip honestly instead: an
# item's native markers name the real platforms it can bind to, and a
# host outside that set skips it (a test carrying both markers runs on
# both). Emulation is in-process only — subprocess children observe
# the real platform — which is one more reason real-child tests carry
# a native marker.

_EMULATE_PLATFORM_ENV = "RAPTOR_TEST_EMULATE_PLATFORM"
_EMULATED_PLATFORM = os.environ.get(_EMULATE_PLATFORM_ENV) or None
_REAL_PLATFORM = sys.platform  # captured before the configure-time patch

_NATIVE_MARKERS = {"darwin_native": "darwin", "linux_native": "linux"}


def _apply_platform_emulation(config):
    # CPython's build/ABI metadata belongs to the real interpreter, not the
    # emulated dispatch platform. Initialize it before sys.platform changes:
    # lazy sysconfig would otherwise seek a nonexistent Darwin build module
    # on Linux and can retain an empty partially initialized config cache.
    # Also without emulation: single tests set sys.platform themselves, and
    # whether one ran first on its worker must not decide its result.
    import sysconfig
    sysconfig.get_config_vars()
    if _EMULATED_PLATFORM is None:
        return
    if _EMULATED_PLATFORM != "darwin":
        raise pytest.UsageError(
            f"{_EMULATE_PLATFORM_ENV}={_EMULATED_PLATFORM!r} is not a "
            "supported emulation target (only 'darwin' is)"
        )
    sys.platform = _EMULATED_PLATFORM
    if not config.option.basetemp:
        # xdist workers arrive here with basetemp already set (the
        # controller hands each one <controller-basetemp>/gwN), so
        # only the controller mints an emu root — and only the
        # controller runs the sibling sweep below.
        tmp_root = Path(_tempfile.gettempdir())
        # Reclaim prior sessions' emu roots before minting ours: the
        # per-pid root defeats pytest's keep-last-3 retention (it
        # prunes numbered runs under one SHARED basetemp, never
        # sibling per-pid roots) and, under the launcher, sits outside
        # the session-TMPDIR the stale-tmp sweep covers — dead emu
        # roots accreted ~25k inodes each. A dead owning pid marks
        # the session gone (the reaper gates the verdict: root pid
        # namespace only, mtime age floor); keep=3 preserves pytest's
        # post-mortem retention semantics at the root level.
        from core.run.tmp_reaper import _reap_dead_pid_dirs_guarded
        _reap_dead_pid_dirs_guarded(tmp_root, "raptor-pytest-emu-", keep=3)
        basetemp = (
            tmp_root
            / f"raptor-pytest-emu-{os.getpid()}"
            / "private" / "var" / "folders" / "zz" / "raptor-emu" / "T"
            / "pytest"
        )
        # pytest mkdirs only the LEAF of an explicit basetemp — the
        # darwin-shaped intermediate dirs are ours to create.
        basetemp.parent.mkdir(parents=True, exist_ok=True)
        config.option.basetemp = basetemp


# ---------------------------------------------------------------------------
# Git hermeticity — operator config must not steer tests; tests must
# never touch the operator's config.
# ---------------------------------------------------------------------------
#
# Incident class this kills: a test fixture whose ``cd`` / path
# resolution failed ran ``git config user.name "Test"`` with the real
# checkout as ambient cwd and wrote it into the operator's repo-level
# ``.git/config`` (and any other git command — commit, tag,
# ``checkout -b`` — could have hit the real repo the same way).
# Two-sided containment, logic in core/testing/git_hermeticity.py:
#
#  * Env pinning (here, import time, inherited by every subprocess):
#    ``GIT_CONFIG_GLOBAL`` / ``GIT_CONFIG_SYSTEM`` -> /dev/null and
#    ambient ``GIT_*`` identity/redirection variables stripped, so
#    operator config (init.defaultBranch, commit.gpgsign, an exported
#    GIT_DIR, ...) cannot change test outcomes, and a stray
#    ``git config --global`` from a test can never reach the operator's
#    real config. Forced, not setdefault — hermeticity must hold on
#    every host. A test that genuinely needs the ambient values opts
#    out per-test with ``@pytest.mark.ambient_git_config`` (registered
#    in pytest.ini; nothing needs it today — the marker exists so the
#    next legitimate case doesn't weaken the default).
#
#  * Ambient-config drift guard (pytest_sessionstart /
#    pytest_sessionfinish below): fingerprint the config file(s) a
#    repo-level ``git config`` write from inside this checkout would
#    land in (common-dir config, plus ``config.worktree`` for linked
#    worktrees), re-check at session end, and FAIL the session with a
#    loud summary on drift. Read-only — the guard itself never touches
#    the repo beyond reading those files.

from core.testing import git_hermeticity as _git_hermeticity  # noqa: E402

# xdist workers (and any nested pytest) inherit the controller's
# ALREADY-PINNED environment, so calling pin_git_env() there would
# record the pinned values as "ambient" and make the escape-hatch
# marker silently restore /dev/null instead of the operator's real
# values. The first (top-level) session therefore publishes the true
# displaced snapshot through an env var; every descendant session
# parses it instead of re-capturing.
import itertools as _itertools  # noqa: E402
import json as _json  # noqa: E402
import tempfile as _tempfile  # noqa: E402

_AMBIENT_GIT_ENV_HANDOFF = "RAPTOR_GIT_AMBIENT_ENV"
if os.environ.get(_AMBIENT_GIT_ENV_HANDOFF):
    _ambient_git_env = _json.loads(os.environ[_AMBIENT_GIT_ENV_HANDOFF])
    _git_hermeticity.pin_git_env()  # re-assert; idempotent
else:
    _ambient_git_env = _git_hermeticity.pin_git_env()
    os.environ[_AMBIENT_GIT_ENV_HANDOFF] = _json.dumps(_ambient_git_env)


@pytest.hookimpl(wrapper=True)
def pytest_fixture_setup(fixturedef, request):
    """The same, for keys minted while a class, module or session fixture runs.

    No single test owns those records, and a per-test owner refuses to start
    while they exist. The key files stay; the next use records them again.
    """
    scratch = request.config.stash.get(_SESSION_SCRATCH_KEY, None)
    if fixturedef.scope == "function" or scratch is None:
        return (yield)
    from core.testing.key_metadata import _healthy_test_key_metadata

    with _healthy_test_key_metadata(
            request.config._tmp_path_factory.getbasetemp(), scratch, *_pytest_models_roots):
        return (yield)


@pytest.fixture(autouse=True)
def _own_tools_for_each_test():
    """A run takes the scanned project's tools off PATH for its whole process."""
    from core.startup.project_path import _TOOL_VARIABLES
    before = {name: os.environ.get(name) for name in ("PATH", *_TOOL_VARIABLES)}
    yield
    for name, value in before.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


@pytest.fixture(autouse=True)
def _not_in_an_agent_session(request, monkeypatch):
    """An agent that runs the tests must not change what RAPTOR accepts in them.

    Inside a session RAPTOR refuses or ignores choices of less protection, which
    many tests make. Those of core/security ask for the real answer themselves.
    Programs that a test starts still see the session.
    """
    if "core/security/tests" not in request.node.path.as_posix():
        from core.security import operator_folders
        monkeypatch.setattr(operator_folders, "in_agent_session", lambda: False)


@pytest.fixture(autouse=True)
def _healthy_key_metadata(request, tmp_path_factory, _contained_system_tmp):
    """Stop healthy test keys accumulating to the process registry's cap.

    Every key a test mints is recorded for the life of the process. After 16
    of them registration fails for good, and each later launch or key use on
    that worker refuses. Declared first so it retires after the test's other
    fixtures. Sealed or failed state is never touched.
    """
    from core.testing.key_metadata import _healthy_test_key_metadata

    before, stranded = _key_state_poisoned(), _key_records_held()
    # These roots belong to this pytest process and outlive every test. Without
    # the last one, a test that registers the session's own models config would
    # stop all later retirement on this worker.
    with _healthy_test_key_metadata(
            tmp_path_factory.getbasetemp(), _contained_system_tmp, *_pytest_models_roots):
        yield
    if not before and (_key_state_poisoned() or not stranded and _key_records_held()):
        from core.testing.fresh_process import note_key_state_ended
        note_key_state_ended(request.node)


_OPERATOR_LITELLM_CONFIG = Path(os.path.expanduser("~/.config/litellm/config.yaml"))


@pytest.fixture(autouse=os.path.lexists(_OPERATOR_LITELLM_CONFIG))
def _no_operator_litellm_migration(monkeypatch):
    """The developer's own old LiteLLM config must not stop LLM tests.

    Active only when that file exists. Tests that set their own HOME still get
    the real answer, and the file stays hidden from sandboxed commands.
    """
    from core.llm import litellm_migration

    required = litellm_migration.migration_required

    def pending():
        if litellm_migration.legacy_config_path() == _OPERATOR_LITELLM_CONFIG:
            return None
        return required()

    monkeypatch.setattr(litellm_migration, "migration_required", pending)


def _key_state_poisoned() -> bool:
    mac = sys.modules.get("core.security.mac_key")
    return mac is not None and (mac._NORMAL_DENIAL_SEALED or mac._NORMAL_DENIAL_FAILURE)


def _key_records_held() -> bool:
    mac = sys.modules.get("core.security.mac_key")
    return mac is not None and (
        mac._NORMAL_METADATA_SCOPE is not None or bool(mac._NORMAL_DENIAL_RECORDS))


@pytest.fixture(autouse=True)
def _ambient_git_config_escape(request):
    """Escape hatch: restore the operator's git env for tests marked
    ``@pytest.mark.ambient_git_config``; re-pin afterwards."""
    if request.node.get_closest_marker("ambient_git_config") is None:
        yield
        return
    pinned_state = {k: v for k, v in os.environ.items()
                    if k.startswith("GIT_")}
    _git_hermeticity.restore_git_env(_ambient_git_env)
    try:
        yield
    finally:
        # Exact re-pin: wipe every GIT_* — including vars outside the
        # strip list that the marked test may have set — then reinstate
        # the pinned state byte-for-byte.
        for _key in [k for k in os.environ if k.startswith("GIT_")]:
            del os.environ[_key]
        os.environ.update(pinned_state)


# ---------------------------------------------------------------------------
# System-tmp containment
# ---------------------------------------------------------------------------
#
# Test suites (and the production code they exercise) create scratch
# via raw ``tempfile.mkdtemp`` / ``TemporaryDirectory`` in hundreds of
# call sites. Context-managed sites clean up on normal exit, but a
# SIGKILLed / OOM-killed session leaks every dir live at that moment
# as an anonymous ``$TMP/tmpXXXXXXXX`` nobody can attribute or safely
# sweep (shared multi-session hosts forbid a generic /tmp/tmp* sweep).
#
# Containment instead of per-site chasing: point the session's TMPDIR
# and ``tempfile.tempdir`` at ONE ``core.run.scratch`` dir with the
# reaper-listed ``raptor-pytest-`` prefix. Everything raw tempfile
# creates in-process lands inside it, as does the litter of
# subprocesses that inherit this environment (the mount-ns sandbox
# re-creates ``$TMPDIR`` inside its private tmpfs, step 7b). Children
# spawned through ``get_safe_env()`` are NOT contained — that scrubber
# strips TMPDIR by design (DANGEROUS_ENV_VARS) — which is the status
# quo those tools already handle with their own reaper-listed
# prefixes. Normal exit removes the whole dir; a killed session leaks
# one ``raptor-pytest-*`` dir per pytest process (one per xdist
# worker under ``-n N``), each reclaimed by ``core.run.tmp_reaper``
# past the age floor (swept at every raptor ``start_run`` and once at
# the start of every later test session, below).
#
# pytest's own ``tmp_path`` basetemp is pinned under the REAL system
# tmp first (``getbasetemp()`` before the redirect), so pytest's
# keep-last-3-runs retention for post-mortem debugging is preserved.
#
# Sites that must NOT be contained (AF_UNIX 108-char path cap) already
# pass ``dir="/tmp"`` explicitly and are unaffected.

_SESSION_SCRATCH_KEY = pytest.StashKey[Path]()


@pytest.fixture(autouse=True, scope="session")
def _contained_system_tmp(tmp_path_factory: pytest.TempPathFactory, pytestconfig):
    import tempfile

    from core.run import tmp_reaper
    from core.run.scratch import scratch_dir

    # Resolve pytest's basetemp against the real system tmp before the
    # redirect below can capture it.
    tmp_path_factory.getbasetemp()
    # Reclaim orphans of earlier killed sessions (age-gated, liveness-
    # probed, own-prefixes-only, never raises). The dead-owner sweep
    # for pid-keyed session scratch runs in pytest_configure — a
    # session FIXTURE never executes on an xdist controller, so a
    # sweep here would be inert in exactly the -n runs that leak
    # biggest (each worker minting its own pid-keyed dir below).
    tmp_reaper.reap_stale_tmp()

    prior_env = os.environ.get("TMPDIR")
    prior_data_home = os.environ.get("XDG_DATA_HOME")
    prior_cached = tempfile.tempdir
    with scratch_dir(
        f"raptor-pytest-{os.getpid()}-", env=os.environ,
    ) as session_tmp:
        # macOS aliases /var and /tmp through /private. Keep fixture paths
        # consistent with the canonical paths production boundaries return.
        session_tmp = session_tmp.resolve()
        os.environ["TMPDIR"] = str(session_tmp)
        tempfile.tempdir = str(session_tmp)
        # Every test gets its own data home. Module and class fixtures run
        # before that, and would sign with keys in the operator's real one.
        os.environ["XDG_DATA_HOME"] = str(session_tmp / "session-xdg-data")
        pytestconfig.stash[_SESSION_SCRATCH_KEY] = session_tmp
        try:
            yield session_tmp
        finally:
            del pytestconfig.stash[_SESSION_SCRATCH_KEY]
            # Multiprocessing roots its PROCESS-LIFETIME temp dir
            # (``pymp-*`` — the forkserver socket lives there) under
            # whatever tempdir is current at first use, i.e. inside
            # THIS soon-to-be-removed scratch dir, and removes it via
            # an atexit finalizer at INTERPRETER exit — after the
            # ``with`` below has already deleted the parent. The
            # finalizer then crashed process exit with
            # FileNotFoundError (traceback after the pytest summary,
            # corrupted exit status on composed single-process runs).
            # Redirecting tempdir breaks multiprocessing's lifetime
            # assumption, so the redirect's owner reconciles: run
            # multiprocessing's own exit function NOW, while the
            # parent still exists. It is atexit-idempotent (the
            # ``_exiting`` guard makes the real-exit invocation a
            # no-op) and this is session teardown — no pools or
            # children may legitimately outlive this point.
            if "multiprocessing.util" in sys.modules:
                sys.modules["multiprocessing.util"]._exit_function()
            tempfile.tempdir = prior_cached
            if prior_env is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = prior_env
            if prior_data_home is None:
                os.environ.pop("XDG_DATA_HOME", None)
            else:
                os.environ["XDG_DATA_HOME"] = prior_data_home


# ---------------------------------------------------------------------------
# Build-ID binary cache isolation
# ---------------------------------------------------------------------------
#
# ``core.audit.build_id_cache.load_build_id_cache()`` defaults to
# ``RaptorConfig.REPO_ROOT / ".cache/binary"`` — the install root, i.e.
# THIS checkout under pytest (RAPTOR_DIR is pinned above). Any test that
# exercises binary-oracle enrichment (``core.inventory.builder`` with
# ``BINARY_ORACLE_PATHS`` set, the audit orchestrator's binary bridge)
# would populate the operator-facing cache with test artifacts and leave
# an untracked ``.cache/`` in the source tree, tripping the
# tree-changed-mid-run sentinel below. ``RAPTOR_BINARY_CACHE_DIR`` is the
# documented override and is re-read on every ``load_build_id_cache()``
# call, so one session-scoped redirect covers every code path — including
# subprocess-invoked CLIs, which inherit this process's environment.
# ``setdefault`` semantics: a deliberately exported cache dir still wins.

@pytest.fixture(autouse=True, scope="session")
def _binary_cache_in_tmp(tmp_path_factory):
    if os.environ.get("RAPTOR_BINARY_CACHE_DIR"):
        yield
        return
    cache_dir = tmp_path_factory.mktemp("binary-cache")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("RAPTOR_BINARY_CACHE_DIR", str(cache_dir))
        yield


@pytest.fixture(autouse=True, scope="session")
def _raptor_logger_propagates():
    """Let caplog capture records from RaptorLogger-using modules."""
    import logging
    raptor = logging.getLogger("raptor")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(raptor, "propagate", True)
        yield


# The session registry (~/.local/share/raptor/sessions.d) is REAL user
# state: start_run appends run-ledger records for the owning claude
# session, /project use|create write binding entries, and a battery
# running inside a live claude session would otherwise perturb the
# operator's actual entries (and accrete records pointing at pytest
# temp dirs). PER-TEST isolation: each test gets a fresh registry dir,
# so one test's binding writes can never poison another's layered
# get_active() resolution. Session identity is also neutralised by
# default — the tree walk finding the developer's real claude ancestor
# would make batch behaviour differ between "run inside claude" and CI.
# Tests that exercise resolution patch resolve_session_pid (or the
# walk) explicitly, as the registry suites already do.

@pytest.fixture(autouse=True)
def _llm_egress_env_hermetic():
    """Scrub proxy routes, pin OLLAMA_HOST and reset egress flags per test.

    Restore-only isolation kept tests from leaking INTO each other but
    still ran every test under the host's ambient proxy/OLLAMA_HOST —
    a suite constructing a real LLM client outside the per-directory
    reset conftests inherited the developer's egress route, making
    outcomes host-dependent. Apply the full shared reset body to every
    test instead: proxy vars scrubbed, OLLAMA_HOST pinned to the
    documented default (identical to the unset behaviour of
    ``RaptorConfig.OLLAMA_HOST``), egress flags reset both ways. A
    test that exercises a specific route sets its own vars afterwards
    and wins; live-network suites construct their routes explicitly.
    """
    from core.testing.llm_env import reset_llm_egress_state

    with pytest.MonkeyPatch.context() as patch:
        yield from reset_llm_egress_state(patch)


@pytest.fixture
def cc_spawn_machinery_enabled(monkeypatch):
    """Clear the claude-CLI transport kill switch for tests that
    exercise the SPAWN MACHINERY itself against test-local fake
    children (``python -c`` scripts, mocked ``subprocess.run``) — no
    real ``claude`` is reachable from them. The root conftest sets
    ``RAPTOR_CC_TRANSPORT_DISABLED`` for every test session unless the
    operator opts into live LLM tests; files that opt out via this
    fixture must never dispatch the real CLI (declare fakes in the
    module docstring)."""
    monkeypatch.delenv("RAPTOR_CC_TRANSPORT_DISABLED", raising=False)


_SESSIONS_DIR_SEQ = _itertools.count()


@pytest.fixture(autouse=True)
def _registry_paths(_llm_egress_env_hermetic):
    """Keep registry isolation outside the test body's undo stack.

    A unique, never-created base avoids pytest's numbered-directory scan per
    test. Writers create it on demand inside the session-owned scratch tree.
    One registry-home value also keeps reloaded modules and children aligned
    with the in-process project, active-link and session overrides.
    """
    from core.testing.state_isolation import pin_user_state_dirs

    base = (
        Path(_tempfile.gettempdir())
        / f"raptor-test-registries-{os.getpid()}-{next(_SESSIONS_DIR_SEQ)}"
    )
    with pytest.MonkeyPatch.context() as patch:
        pin_user_state_dirs(patch, base)
        yield


@pytest.fixture(autouse=True)
def _process_pin_state(_registry_paths):
    """Own process pin and CLI defaults even when a test undoes its patches."""
    from contextlib import ExitStack
    from core.run import pin
    from core.sandbox import state
    from core.testing.module_state import isolated_module_state

    with ExitStack() as scope:
        scope.enter_context(isolated_module_state(pin, {
            "_frozen_pins": {}, "_process_project": None,
            "_process_project_set": False, "_process_project_threaded": False,
        }))
        scope.enter_context(isolated_module_state(state, {
            "_cli_sandbox_disabled": False, "_cli_sandbox_profile": None,
            "_cli_sandbox_disable_consent": None,
            "_cli_sandbox_exploits_bare": False,
        }))
        yield


@pytest.fixture
def monkeypatch(_process_pin_state):
    # Body overrides must unwind before the process defaults restore callers.
    with pytest.MonkeyPatch.context() as patch:
        yield patch


@pytest.fixture(autouse=True)
def _sessions_registry_in_tmp(_registry_paths):
    """Session redirects share the independent registry owner."""


@pytest.fixture(autouse=True)
def _projects_registry_in_tmp(_registry_paths):
    """Project redirects share the independent registry owner."""


# ---------------------------------------------------------------------------
# Default-tier slow-test guard
# ---------------------------------------------------------------------------
#
# Preventive backstop for the "a default-tier test is slow because it
# does real I/O it should mock" class — real subprocess / network /
# time.sleep / sandbox setup that turns a 30ms unit test into a 30s one.
# faulthandler_timeout (set in tests.yml) catches a *hang*; this catches
# slow-but-finishes, the day it lands, instead of in a later --durations
# sweep.
#
# Activated ONLY when RAPTOR_MAX_TEST_SECONDS is set — tests.yml sets it
# for the default-tier matrix; nightly.yml deliberately does NOT (its
# `-m "slow or integration"` tests are legitimately slow), and local
# `pytest` is unaffected. The guard FLAGS, it does not kill: every test
# still runs to completion; the session then fails at the end naming the
# offenders, so the signal is "this test got slow", not "killed mid-run".
#
# A genuinely-heavy test is not a bug — mark it @pytest.mark.slow (moves
# it to the nightly tier, out of this guard's scope). A deliberate
# default-tier SENTINEL that must keep running every PR can instead
# carry @pytest.mark.wall_budget(seconds) — a raise-only per-test
# widening of this guard's budget (see the marker block below).

# ---------------------------------------------------------------------------
# Randomised test order
# ---------------------------------------------------------------------------
#
# When RAPTOR_RANDOMISE_TESTS is set (to any value, or a numeric seed),
# randomise the collected test order so order-dependent failures
# surface early.  No external plugin required.
#
# Scope-grouped: the MODULE order is shuffled, then the class-bucket
# order within each module, then the test order within each bucket.  A
# flat item shuffle scattered every module across the session, so
# pytest re-ran module- and class-scoped fixtures once per contiguous
# fragment — observed as 4-6 re-runs of the multi-second audit-prep
# module fixtures per shuffled session (and the same fragmentation for
# expensive class fixtures within their module), a pure fixture-cost
# multiplier on the single-process nightly tier.  Grouping bounds every
# module and class fixture to one setup per session while keeping the
# order-dependence classes the tier has actually caught: cross-module
# state leaks (module order still random), cross-class coupling (class
# order within the module still random), and intra-class coupling
# (item order still random).  What it no longer exercises is one
# scope's test running in the MIDDLE of another scope's fragment —
# pairs of that shape are covered per-worker in the xdist PR tier,
# where distribution interleaves scopes anyway.
#
# Deterministic: same seed → same order.  The seed is printed in the
# terminal header so a failure can be reproduced.

_RANDOMISE_SEED_RAW = os.environ.get("RAPTOR_RANDOMISE_TESTS")


def pytest_addoption(parser):
    parser.addoption(
        "--run-crash-tests", action="store_true", default=False,
        help="Run intentional native-crash tests (may produce OS crash reports/dialogs).",
    )


def pytest_collection_modifyitems(config, items):
    # Even `-m ""` must not turn a normal developer run into deliberate
    # native crashes. Explicit opt-in keeps real signal coverage in CI.
    if not config.getoption("run_crash_tests"):
        selected = [item for item in items
                    if not item.get_closest_marker("intentional_crash")]
        deselected = [item for item in items
                      if item.get_closest_marker("intentional_crash")]
        if deselected:
            config.hook.pytest_deselected(items=deselected)
            items[:] = selected
    # Native-kernel markers: deselect under emulation, honest skip on
    # native runs (see the darwin-emulation gate block above).
    if _EMULATED_PLATFORM is not None:
        kept, deselected = [], []
        for item in items:
            if any(item.get_closest_marker(m) for m in _NATIVE_MARKERS):
                deselected.append(item)
            else:
                kept.append(item)
        if deselected:
            config.hook.pytest_deselected(items=deselected)
            items[:] = kept
    else:
        for item in items:
            allowed = {plat for mark, plat in _NATIVE_MARKERS.items()
                       if item.get_closest_marker(mark)}
            if allowed and _REAL_PLATFORM not in allowed:
                item.add_marker(pytest.mark.skip(
                    reason="requires the real "
                           f"{'/'.join(sorted(allowed))} kernel"))
    for item in items:
        try:
            _validate_wall_budget_marker(item)
        except pytest.UsageError as exc:
            # Re-raise in the controller (non-xdist) where it surfaces
            # as a clean collection error.  Inside an xdist worker the
            # unhandled UsageError kills the process — and since every
            # worker collects the same files, ALL workers die, producing
            # the opaque "Unexpectedly no active workers available" crash.
            # Stash the message and fail the item at setup time so it
            # shows as a red FAILED in the summary.
            if not hasattr(config, "workerinput"):
                raise
            item.stash[_WALL_BUDGET_ERROR_KEY] = str(exc)
    if _RANDOMISE_SEED_RAW is None:
        return
    import random as _random
    try:
        seed = int(_RANDOMISE_SEED_RAW)
    except (ValueError, TypeError):
        # Random's string seeding consumes the entire value deterministically.
        # Truncating to eight bytes discarded the iteration suffix of GitHub
        # run-id seeds, making all three nightly iterations identical.
        seed = _RANDOMISE_SEED_RAW
    rng = _random.Random(seed)

    # module path → ordered class-buckets → items.  The bucket key is
    # the nodeid minus its final component: module-level functions
    # bucket per module, class methods per class (parametrised ids
    # keep their function's bucket).
    module_order: list[str] = []
    module_buckets: dict[str, dict[str, list]] = {}
    for item in items:
        parts = item.nodeid.split("::")
        module_key = parts[0]
        bucket_key = "::".join(parts[:-1]) or module_key
        buckets = module_buckets.get(module_key)
        if buckets is None:
            module_buckets[module_key] = buckets = {}
            module_order.append(module_key)
        buckets.setdefault(bucket_key, []).append(item)
    rng.shuffle(module_order)
    reordered = []
    for module_key in module_order:
        buckets = module_buckets[module_key]
        bucket_order = list(buckets)
        rng.shuffle(bucket_order)
        for bucket_key in bucket_order:
            bucket = buckets[bucket_key]
            rng.shuffle(bucket)
            reordered.extend(bucket)
    items[:] = reordered


def pytest_report_header():
    lines = []
    if _EMULATED_PLATFORM is not None:
        lines.append(
            f"raptor: emulating sys.platform={_EMULATED_PLATFORM!r} on a "
            f"real {_REAL_PLATFORM!r} host ({_EMULATE_PLATFORM_ENV}) — "
            "*_native tests deselected, basetemp darwin-shaped"
        )
    if _RANDOMISE_SEED_RAW is not None:
        lines.append(
            f"raptor: randomised test order (seed={_RANDOMISE_SEED_RAW})")
    return lines


_MAX_TEST_SECONDS = os.environ.get("RAPTOR_MAX_TEST_SECONDS")
_slow_test_threshold = float(_MAX_TEST_SECONDS) if _MAX_TEST_SECONDS else None
_slow_test_overruns: "list[tuple[str, str, float]]" = []

# Pre-emption band: at HALF the failure budget (5s at the CI default),
# a test is one load spike away from the cliff — the guard's own
# incident history is tests discovered AT the threshold, not
# approaching it. Overruns of the warn band get a loud terminal
# listing (never a failure) so the drift is visible run-over-run.
_slow_test_warnings: "list[tuple[str, str, float]]" = []

# Per-test wall-budget override: a deliberate default-tier SENTINEL —
# a pin that must run on every PR, so @pytest.mark.slow (which moves
# it to the nightly tier) is not an option — whose honest schedule
# costs more wall on a slow runner than the global budget allows can
# carry ``@pytest.mark.wall_budget(seconds)``. Raise-only: the
# effective budget is max(global, marker) — the marker widens the net
# for its own declared cost, never tightens it (a tighter bound is
# the test's own assert's job) and never disables it (a marked test
# that overruns ITS budget still flags, and because the override can
# only exceed the global budget the FAILED summary's "exceeded
# RAPTOR_MAX_TEST_SECONDS" line stays literally true for marked
# offenders too). The warn band scales with the effective budget
# (half of it), so a correctly sized override also stops the
# run-over-run half-band warning noise for the sentinel's known
# cost. The budget rides to ``pytest_runtest_logreport`` inside
# ``report.user_properties`` — the documented per-report channel
# xdist serialises — because that hook sees only the report, never
# the item. Use sites must justify their figure both directions
# (churn-prone-limits doctrine), same as any other bound.
_WALL_BUDGET_MARK = "wall_budget"
_WALL_BUDGET_PROP = "raptor-wall-budget"
_WALL_BUDGET_ERROR_KEY = pytest.StashKey[str]()


def _wall_budget_seconds(item) -> "float | None":
    """The item's wall_budget override in seconds, or None.

    Assumes the marker already passed collection-time validation
    (``_validate_wall_budget_marker``), which is what guarantees the
    single positive finite numeric argument read here.
    """
    marker = item.get_closest_marker(_WALL_BUDGET_MARK)
    if marker is None:
        return None
    return float(marker.args[0])


def _validate_wall_budget_marker(item) -> None:
    """Fail collection loudly on a malformed wall_budget marker.

    Validated for every collected item in every tier — not just when
    RAPTOR_MAX_TEST_SECONDS is set — so a bad marker is caught by the
    author's local run, not first by CI.
    """
    marker = item.get_closest_marker(_WALL_BUDGET_MARK)
    if marker is None:
        return
    import math
    usage = (
        f"{item.nodeid}: @pytest.mark.wall_budget takes exactly one "
        "positional argument — the per-test wall budget as a positive "
        "finite number of seconds, e.g. @pytest.mark.wall_budget(20.0)"
    )
    if len(marker.args) != 1 or marker.kwargs:
        raise pytest.UsageError(usage)
    seconds = marker.args[0]
    if (
        isinstance(seconds, bool)
        or not isinstance(seconds, (int, float))
        or not math.isfinite(seconds)
        or seconds <= 0
    ):
        raise pytest.UsageError(usage)


def pytest_runtest_setup(item):
    msg = item.stash.get(_WALL_BUDGET_ERROR_KEY, None)
    if msg is not None:
        pytest.fail(msg, pytrace=False)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    """Stamp a wall_budget item's override onto its phase reports.

    ``TestReport.__init__`` COPIES ``item.user_properties`` into each
    phase report, so the setup and call reports are stamped
    independently, each on its own list. The stamp is appended
    UNCONDITIONALLY: a duplicate or a colliding entry under the same
    key (``record_property`` writes to ``item.user_properties``, which
    the call report's copy already carries) is harmless because the
    reader below takes the max of every valid entry — whereas a
    presence check here would let a colliding entry suppress the
    genuine stamp and spuriously flag the marked test. junitxml
    renders testcase properties from the teardown report, which is
    never stamped; only its call-report fallback for a test that
    fails in BOTH call and teardown would show the stamp, as one
    inert extra property. The guard below reads only setup/call
    reports.
    """
    report = yield
    if _slow_test_threshold is None or report is None:
        return report
    if report.when not in ("setup", "call"):
        return report
    # Workers retain malformed-marker UsageErrors for an explicit setup
    # failure. Preserve that report instead of parsing the invalid marker
    # again and crashing the report/worker channel.
    if item.stash.get(_WALL_BUDGET_ERROR_KEY, None) is not None:
        return report
    budget = _wall_budget_seconds(item)
    if budget is None:
        return report
    report.user_properties.append((_WALL_BUDGET_PROP, budget))
    return report


def _effective_wall_budget(report, threshold: float) -> float:
    """The report's guard threshold: the global budget, raised (never
    lowered) by the item's wall_budget stamp when one rode along.

    Transport-hardened to mirror the marker validation: only finite
    positive numbers raise the threshold, and every matching entry is
    considered (max, not first-match), so a colliding entry written
    under the same key via ``record_property`` can neither disable
    the guard (inf/NaN) nor shadow the real stamp.
    """
    import math
    for key, value in getattr(report, "user_properties", []):
        if (
            key == _WALL_BUDGET_PROP
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value)
            and value > 0
        ):
            threshold = max(threshold, float(value))
    return threshold

# Per-TIER wallclock tripwire, companion to the per-test guard above:
# RAPTOR_MAX_TEST_SECONDS catches one slow test; this catches the
# aggregate drift no single test explains (suite growth, a fixture
# cost multiplied across thousands of tests). Activated only when the
# workflow sets RAPTOR_MAX_SESSION_SECONDS to that tier's measured
# baseline plus headroom; flags at session end (never kills), so the
# failure names the budget instead of dying as an opaque runner-level
# job timeout. Local runs are unaffected.

_MAX_SESSION_SECONDS = os.environ.get("RAPTOR_MAX_SESSION_SECONDS")
_session_budget = float(_MAX_SESSION_SECONDS) if _MAX_SESSION_SECONDS else None
_session_started_at: "float | None" = None
_session_overrun: "float | None" = None


_summary_phases: "list[tuple[float, str, str, float]]" = []


def _write_phase_time_summary(session):
    """Append the slowest phases once, from the controller's merged reports."""
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if not target or not _summary_phases or hasattr(session.config, "workerinput"):
        return
    if session.config.stash.get(_fresh_process._REPORTS_KEY, None):
        return  # The child of a fresh_process test: its parent lists the phase.
    from html import escape

    lines = ["", "### Test phases over 60% of their time limit", "", "<pre>"]
    for duration, nodeid, phase, limit in sorted(_summary_phases, reverse=True):
        name = escape(" ".join(nodeid.splitlines()))
        lines.append(f"{duration:.3f}s / {limit:g}s  {phase}  {name}")
    try:
        with open(target, "a", encoding="utf-8") as summary:
            summary.write("\n".join([*lines, "</pre>", ""]))
    except (OSError, ValueError):
        # A missing or unwritable job summary must leave the guard result intact.
        pass


def pytest_runtest_logreport(report):
    """Record any test whose SETUP or CALL phase exceeds a band.

    Setup counts the same as call: fixture work is test work (the
    audit-prep fixtures have historically been the heaviest phase in
    the tier), and a 10s setup reds a shard exactly like a 10s call.
    Teardown is deliberately out of both bands — nothing in the tier
    has a nontrivial teardown today, and adding a new failure surface
    for cleanup cost should be its own decision.
    """
    if _slow_test_threshold is None:
        return
    if report.when not in ("setup", "call"):
        return
    threshold = _effective_wall_budget(report, _slow_test_threshold)
    if report.duration > threshold * 0.6 and os.environ.get("GITHUB_STEP_SUMMARY"):
        import heapq

        entry = (report.duration, report.nodeid, report.when, threshold)
        if len(_summary_phases) < 20:
            heapq.heappush(_summary_phases, entry)
        else:
            heapq.heappushpop(_summary_phases, entry)
    if report.duration > threshold:
        _slow_test_overruns.append(
            (report.nodeid, report.when, report.duration))
    elif report.duration > threshold / 2:
        _slow_test_warnings.append(
            (report.nodeid, report.when, report.duration))


def pytest_sessionfinish(session, exitstatus):
    """Fail an otherwise-green session if any test overran the threshold,
    the session overran its tier wallclock budget, mutated the ambient
    checkout's repo-level git config, or leaked the LLM-egress proxy
    env past the end of the session."""
    _guard_checks_complete = False
    try:
        _check_git_config_drift(session)
        _check_egress_leak(session)
        _check_session_budget(session)
        # The leak-marker dir has served its purpose once the controller's
        # check above merged it (workers never remove it — their controller
        # still needs it). Findings live on in _egress_leaks for the
        # terminal summary. SIGKILLed sessions leak one reaper-prefixed
        # dir, reclaimed by tmp_reaper past the age floor.
        if _egress_leak_dir_owner and _egress_leak_dir:
            import shutil as _shutil
            _shutil.rmtree(_egress_leak_dir, ignore_errors=True)
        if _slow_test_threshold is None or not _slow_test_overruns:
            _guard_checks_complete = True
            return
        if session.exitstatus == 0:
            session.exitstatus = 1
        _guard_checks_complete = True
    finally:
        _write_global_guard_report(session, complete=_guard_checks_complete)
        _write_phase_time_summary(session)


def _write_global_guard_report(session, *, complete):
    """Keep controller-wide guard outcomes separate from testcase XML."""
    if getattr(session.config, "workerinput", None) is not None:
        return
    path = os.environ.get("RAPTOR_PYTEST_GUARD_REPORT")
    if not path:
        return
    attempt = os.environ.get("RAPTOR_PYTEST_GUARD_ATTEMPT")
    if not attempt or not Path(path).is_absolute():
        raise ValueError("guard report requires an absolute owned path and attempt binding")
    import json

    guards = {
        "git_config": not bool(_git_config_drift),
        "egress": not bool(_egress_leaks),
        "session_budget": _session_overrun is None,
        "test_wall_budget": not bool(_slow_test_overruns),
    }
    Path(path).write_text(json.dumps({
        "version": 1, "attempt": attempt, "complete": complete is True, "guards": guards,
    }, sort_keys=True) + "\n", encoding="utf-8")


def _check_session_budget(session):
    global _session_overrun
    if _session_budget is None or _session_started_at is None:
        return
    # Workers under xdist are partial views; the controller session
    # spans the whole tier run and is the one that enforces.
    if getattr(session.config, "workerinput", None) is not None:
        return
    import time as _time
    elapsed = _time.monotonic() - _session_started_at
    if elapsed <= _session_budget:
        return
    _session_overrun = elapsed
    if session.exitstatus == 0:
        session.exitstatus = 1


def _session_budget_summary(terminalreporter):
    if _session_overrun is None:
        return
    tr = terminalreporter
    tr.section("tier wallclock budget FAILED", red=True, bold=True)
    tr.write_line(
        f"This session took {_session_overrun:.0f}s against a "
        f"RAPTOR_MAX_SESSION_SECONDS budget of {_session_budget:.0f}s."
    )
    tr.write_line(
        "The budget is the tier's measured baseline plus headroom (set "
        "in the calling workflow). No single test need be slow for this "
        "to fire — look for suite-wide drift: a fixture cost multiplied "
        "across thousands of tests, heavyweight tests landing in bulk, "
        "or a starved runner. Compare --durations output against the "
        "baseline table in the workflow file, then either fix the drift "
        "or consciously raise the budget alongside the new baseline."
    )


# ---------------------------------------------------------------------------
# Ambient git-config drift guard (fails the session).
#
# Companion to the git-hermeticity env pinning above: env pins cannot
# stop a test from running git against the REAL checkout when its
# cwd/-C resolves to the ambient repo instead of its tmp fixture. This
# guard detects the incident class of that failure — repo-level
# ``git config`` writes — by fingerprinting the config file(s) at
# session start and comparing at session end, failing loudly on drift.
# (Ref/index/hook mutations are outside its scope; the audit found no
# pytest-reachable write-class git against the ambient repo at all —
# the fix pattern addresses the cause, this guard alarms on its most
# damaging symptom.) Controller-only under xdist (workers skip; the
# controller's sessionfinish runs after all workers, so any test's
# mutation is caught). Git-less environments skip silently, matching
# the tree-fingerprint convention.
# ---------------------------------------------------------------------------

_git_config_at_start = None
_git_config_drift: "list[str]" = []


def _check_git_config_drift(session):
    if getattr(session.config, "workerinput", None) is not None:
        return
    if _git_config_at_start is None:
        return
    now = _git_hermeticity.config_fingerprint(Path(_conftest_dir))
    if now is None or now == _git_config_at_start:
        return
    _git_config_drift.extend(
        _git_hermeticity.describe_drift(_git_config_at_start, now))
    if session.exitstatus == 0:
        session.exitstatus = 1


def _git_config_drift_summary(terminalreporter):
    if not _git_config_drift:
        return
    tr = terminalreporter
    tr.section("git hermeticity guard FAILED", red=True, bold=True)
    tr.write_line(
        "The ambient checkout's repo-level git config changed during "
        "this session (sha256 drift on the file(s) below). Most likely "
        "cause is the git-touching-tests-must-be-hermetic class: a "
        "test ran git against the REAL checkout instead of its tmp "
        "fixture — usually a cwd/-C that fell through to the ambient "
        "repo. (On a shared-config multi-worktree setup it can also "
        "be another session writing the common config mid-run.)"
    )
    for line in _git_config_drift:
        tr.write_line(f"  {line}")
    tr.write_line(
        "Fix the test to pin every git call to its own tmp repo (use "
        "core.testing.gitrepo), then inspect and repair the file(s) "
        "above (git config --local --list). The session exit status "
        "has been forced to 1."
    )


# ---------------------------------------------------------------------------
# LLM-egress leak guard (fails the session).
#
# enable_llm_egress (an LLMClient.__init__ side effect) points the
# HTTP(S)_PROXY family at an in-process loopback proxy. A test that
# constructs a real client without the shared reset fixture
# (core.testing.reset_llm_egress_state) leaks that dead pointer into
# every later suite in the same process — observed as sandbox proxy
# tests tunnelling via a long-gone upstream and mocked-client tests
# burning connect timeouts. The per-directory conftests fix known
# constructors; this guard makes the NEXT uncovered directory fail
# loudly at session end instead of poisoning combined runs.
#
# ENFORCED under xdist too: worker exitstatus propagation is weak, so
# a leaking worker additionally drops a marker file into a directory
# the spawning (controller) process created and published through the
# environment (same handoff pattern as the ambient-git-env snapshot).
# The controller reads the markers at ITS sessionfinish — which runs
# after every worker has completed — merges them into its own
# findings, and fails the run. Caller routes and enable state are captured
# at session start so preserved inherited state is not reported as a leak.
# Every non-worker pytest process creates
# a FRESH dir and re-publishes it, so nested pytest sessions (tests
# that spawn pytest) never write into an outer session's dir. Cost:
# one env scan per session + one empty-dir listing on the controller;
# core.llm.egress is looked up via sys.modules, never imported, so
# sessions that never touch LLM code pay nothing.
# ---------------------------------------------------------------------------

_egress_leaks: "list[str]" = []

_EGRESS_LEAK_DIR_ENV = "RAPTOR_EGRESS_LEAK_DIR"
_egress_leak_dir: "str | None" = None
_egress_leak_dir_owner = False


def _start_probe_diagnostic_retention() -> Callable[[], None] | None:
    """Retain safe probe decisions only for an explicitly selected CI worker."""
    prefix = os.environ.get("RAPTOR_CI_SANDBOX_PROBE_LOG")
    if not prefix:
        return None
    import logging

    messages = {
        "Sandbox: %s": "trusted-namespace-binary-unavailable",
        "Sandbox: true not found in trusted system directories": "trusted-true-unavailable",
        "Sandbox: unprivileged user namespaces disabled (sysctl)": "user-namespace-sysctl-disabled",
        "Sandbox: network test failed: %s": "network-test-refused",
        "Sandbox: staged pid-namespace creation refused (restricted unprivileged user namespaces) — namespace backend unavailable": "staged-pid-namespace-refused",
        "Sandbox: namespace probe could not run (transient infrastructure failure) — verdict unknown, not cached; attempting the namespace lane": "network-probe-unknown-not-cached",
        "Sandbox: mount-namespace probe could not run (transient infrastructure failure) — verdict unknown, not cached; attempting the mount-namespace lane": "mount-probe-unknown-not-cached",
    }
    exception_classes = {"TimeoutExpired", "FileNotFoundError", "OSError", "PermissionError", "NotADirectoryError", "IsADirectoryError", "InterruptedError", "BlockingIOError", "ChildProcessError", "ProcessLookupError"}
    fd = os.open(f"{prefix}-{os.getpid()}.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    stream = os.fdopen(fd, "w", encoding="utf-8")
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("pid=%(process)d event=%(message)s"))

    class RetainProbeDecision(logging.Filter):
        def __init__(self, original_level: int) -> None:
            super().__init__()
            self.original_level = original_level

        def filter(self, record: logging.LogRecord) -> bool:
            if record.levelno == logging.DEBUG and isinstance(record.msg, str):
                event = messages.get(record.msg)
                if record.msg == "Sandbox: network probe failed: %s":
                    event = "network-probe-exception"
                    args = record.args
                    if isinstance(args, tuple) and len(args) == 1 and isinstance(args[0], str) and args[0] in exception_classes:
                        event += ":" + args[0]
                if event is not None:
                    safe_record = logging.LogRecord(record.name, logging.DEBUG, record.pathname, record.lineno, event, (), None)
                    handler.handle(safe_record)
            # Keep the original logger's normal output threshold. In particular,
            # enabling this side channel must not add DEBUG/INFO to pytest logs.
            return record.levelno >= self.original_level

    configured = []
    for name in ("core.sandbox.probes", "raptor.core.sandbox.probes"):
        logger = logging.getLogger(name)
        old_level = logger.level
        tap = RetainProbeDecision(logger.getEffectiveLevel())
        logger.addFilter(tap)
        if logger.getEffectiveLevel() > logging.DEBUG:
            logger.setLevel(logging.DEBUG)
        configured.append((logger, old_level, tap))

    def close() -> None:
        for logger, old_level, tap in configured:
            logger.removeFilter(tap)
            logger.setLevel(old_level)
        handler.flush()
        handler.close()
        stream.close()

    return close


def pytest_configure(config):
    """Mint or adopt the egress-guard marker dir.

    Worker-ness is decided from ``config.workerinput`` — authoritative
    for THIS session — never from the inheritable PYTEST_XDIST_WORKER
    env var: a pytest child spawned from inside an xdist worker's test
    inherits that var, and an env-based check made such a child adopt
    (and its own workers contaminate) the OUTER session's guard dir.
    With workerinput, any non-worker session — top-level or a nested
    controller spawned by a test, under any parent shape — mints a
    fresh dir and re-publishes it, so marker files can only ever flow
    worker → own controller. xdist spawns workers after the
    controller's configure, so the published dir is always this
    controller's. The reaper-listed raptor-pytest- prefix covers the
    SIGKILL-leak case (normal exits remove it in sessionfinish).
    """
    probe_cleanup = _start_probe_diagnostic_retention()
    if probe_cleanup is not None:
        config.add_cleanup(probe_cleanup)
    _apply_platform_emulation(config)
    config.pluginmanager.register(_fresh_process, "raptor-fresh-process")
    if not config.pluginmanager.is_registered(_provider_access_block):
        config.pluginmanager.register(_provider_access_block, "raptor-provider-access-block")
    _sweep_dead_session_scratch(config)
    global _egress_leak_dir, _egress_leak_dir_owner
    if getattr(config, "workerinput", None) is not None:
        _egress_leak_dir = os.environ.get(_EGRESS_LEAK_DIR_ENV)
        _egress_leak_dir_owner = False
    else:
        _egress_leak_dir = _tempfile.mkdtemp(prefix="raptor-pytest-egress-")
        os.environ[_EGRESS_LEAK_DIR_ENV] = _egress_leak_dir
        _egress_leak_dir_owner = True


def _sweep_dead_session_scratch(config) -> None:
    """Dead-owner sweep for pid-keyed session scratch dirs
    (``raptor-pytest-<pid>-<rand>``, minted per PROCESS by the
    ``_contained_system_tmp`` fixture — under xdist every worker mints
    its own; the controller mints none).

    The emu-root sweep's sibling, same rationale: a KILLED session (or
    worker) never runs the fixture's teardown, and the age-gated
    stale-tmp sweep's 24h floor is far too slow for the worst leaks —
    one killed session left a multi-million-inode build tree that
    exhausted the tmp filesystem's inode table before the gate could
    fire. A dead owning pid marks the session gone; the reaper itself
    gates the verdict (root pid namespace only, mtime age floor — a
    namespaced session's kill() probes call every outer session's
    LIVE pid dead, and this sweep once deleted their scratch under
    the shared /tmp mid-run).

    Runs from ``pytest_configure`` on the CONTROLLER only —
    worker-ness decided from ``config.workerinput`` per this file's
    standing doctrine (a session fixture never executes on an xdist
    controller, and the PYTEST_XDIST_WORKER env var is inheritable by
    nested sessions), and swept over every distinct system tmp root
    (the launcher points tempfile.gettempdir() at a per-session
    TMPDIR, but bare-session leaks live in the real /tmp)."""
    if getattr(config, "workerinput", None) is not None:
        return
    from core.run.tmp_reaper import _reap_dead_pid_dirs_guarded
    for root in _scratch_sweep_roots():
        if root.is_dir():
            _reap_dead_pid_dirs_guarded(root, "raptor-pytest-", pid_suffix=True)


def _scratch_sweep_roots() -> "set[Path]":
    """Roots the dead-session scratch sweep covers. A seam so tests
    can pin the sweep to private roots instead of the real /tmp."""
    return {Path(tempfile.gettempdir()), Path("/tmp")}


def _capture_egress_baseline(session):
    """Remember caller routes without importing LLM code for a bare session."""
    import sys as _sys

    egress_mod = _sys.modules.get("core.llm.egress")
    session._raptor_egress_before = {
        "proxy": {key: value for key, value in os.environ.items()
                  if key.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")},
        "enabled": bool(getattr(egress_mod, "_enabled", False)),
    }


def _check_egress_leak(session):
    import sys as _sys

    before = getattr(session, "_raptor_egress_before", {"proxy": {}, "enabled": False})
    for key, value in os.environ.items():
        if key.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") \
                and "127.0.0.1" in value and value != before["proxy"].get(key):
            _egress_leaks.append(f"{key}={value}")
    egress_mod = _sys.modules.get("core.llm.egress")
    if (egress_mod is not None and getattr(egress_mod, "_enabled", False)
            and not before["enabled"]):
        _egress_leaks.append("core.llm.egress._enabled is still True")

    is_worker = getattr(session.config, "workerinput", None) is not None
    if is_worker:
        # Report to the controller — its sessionfinish runs after every
        # worker completes and is the one whose exit status the run
        # keeps. Best-effort: a write failure degrades to the old
        # print-only worker behaviour rather than masking the tests.
        if _egress_leaks and _egress_leak_dir:
            worker_id = os.environ.get("PYTEST_XDIST_WORKER", "gw?")
            try:
                marker = Path(_egress_leak_dir) / f"{worker_id}-{os.getpid()}.leak"
                marker.write_text(
                    "".join(f"{line}\n" for line in _egress_leaks),
                    encoding="utf-8",
                )
            except (OSError, ValueError):
                # ValueError covers UnicodeEncodeError from a
                # surrogate-bearing env value; degrade to the old
                # print-only worker behaviour, never mask tests.
                pass
    else:
        # Controller: merge every worker's report before deciding.
        if _egress_leak_dir:
            try:
                for marker in sorted(Path(_egress_leak_dir).glob("*.leak")):
                    worker_id = marker.name.rsplit("-", 1)[0]
                    for line in marker.read_text(
                            encoding="utf-8").splitlines():
                        _egress_leaks.append(f"[worker {worker_id}] {line}")
            except OSError:
                pass

    if not _egress_leaks:
        return
    if session.exitstatus == 0:
        session.exitstatus = 1


def _egress_leak_summary(terminalreporter):
    if not _egress_leaks:
        return
    tr = terminalreporter
    tr.section("LLM-egress hermeticity guard FAILED", red=True, bold=True)
    tr.write_line(
        "The in-process LLM egress proxy env leaked past session end — "
        "some test constructed a real LLMClient (enable_llm_egress) in "
        "a directory whose conftest does not wrap "
        "core.testing.reset_llm_egress_state:"
    )
    for line in _egress_leaks:
        tr.write_line(f"  {line}")
    tr.write_line(
        "Add the autouse reset fixture to that directory's conftest "
        "(see core/llm/tests/conftest.py for the pattern). The session "
        "exit status has been forced to 1."
    )


def pytest_terminal_summary(terminalreporter):
    _tree_drift_summary(terminalreporter)
    _git_config_drift_summary(terminalreporter)
    _egress_leak_summary(terminalreporter)
    _session_budget_summary(terminalreporter)
    if _slow_test_threshold is None:
        return
    tr = terminalreporter
    if _slow_test_warnings:
        tr.section("default-tier slow-test guard WARNING", yellow=True,
                   bold=True)
        tr.write_line(
            f"{len(_slow_test_warnings)} test phase(s) exceeded HALF the "
            f"RAPTOR_MAX_TEST_SECONDS={_slow_test_threshold}s budget — "
            "one load spike from the failure cliff. Not a failure; "
            "pre-empt now (mock the I/O, or mark @pytest.mark.slow if "
            "the cost is genuine) instead of meeting these again at "
            "the threshold."
        )
        for nodeid, phase, dur in sorted(
                _slow_test_warnings, key=lambda x: -x[2]):
            tr.write_line(f"  {dur:7.1f}s  {phase:5}  {nodeid}")
    if not _slow_test_overruns:
        return
    tr.section("default-tier slow-test guard FAILED", red=True, bold=True)
    tr.write_line(
        f"{len(_slow_test_overruns)} test phase(s) exceeded "
        f"RAPTOR_MAX_TEST_SECONDS={_slow_test_threshold}s in the default "
        "tier (setup counts the same as call: fixture work is test work)."
    )
    tr.write_line(
        "A default-tier test this slow is almost always real I/O that "
        "should be mocked (subprocess / network / time.sleep / sandbox "
        "setup). Fix it — or, if the cost is genuine, mark it "
        "@pytest.mark.slow so it runs in the nightly tier instead. A "
        "deliberate default-tier sentinel can raise its own budget "
        "with @pytest.mark.wall_budget(seconds) — raise-only, so a "
        "marked test in this list exceeded its own higher budget.",
    )
    for nodeid, phase, dur in sorted(
            _slow_test_overruns, key=lambda x: -x[2]):
        tr.write_line(f"  {dur:7.1f}s  {phase:5}  {nodeid}")


# ---------------------------------------------------------------------------
# Tree-changed-mid-run guard (warning only).
#
# A test session whose source tree is edited WHILE it runs (multi-agent
# checkouts, a patch series being applied mid-suite) produces failures
# indistinguishable from real ones — collection saw one tree, execution
# another. Fingerprint the tree at session start and compare at the end;
# on drift, print one prominent banner. Never fails or skips anything:
# CI and normal runs see zero behaviour change, and git-less environments
# skip silently.
# ---------------------------------------------------------------------------

_tree_state_at_start = None


def _tree_fingerprint():
    import hashlib
    import subprocess as _sp
    try:
        head = _sp.run(
            ["git", "-C", _conftest_dir, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if head.returncode != 0:
            return None
        dirty = _sp.run(
            ["git", "-C", _conftest_dir, "status", "--porcelain"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if dirty.returncode != 0:
            return None
        return (
            head.stdout.strip(),
            hashlib.sha256(dirty.stdout.encode()).hexdigest()[:16],
        )
    except (OSError, _sp.TimeoutExpired):
        return None


def pytest_sessionstart(session):
    global _tree_state_at_start, _git_config_at_start, _session_started_at
    _capture_egress_baseline(session)
    import time as _time
    _session_started_at = _time.monotonic()
    _tree_state_at_start = _tree_fingerprint()
    if getattr(session.config, "workerinput", None) is None:
        _git_config_at_start = _git_hermeticity.config_fingerprint(
            Path(_conftest_dir))


def _tree_drift_summary(terminalreporter):
    if _tree_state_at_start is None:
        return
    now = _tree_fingerprint()
    if now is None or now == _tree_state_at_start:
        return
    tr = terminalreporter
    tr.section("source tree changed during this session", yellow=True,
               bold=True)
    tr.write_line(
        "The checkout was edited while tests ran (HEAD or dirty state "
        "differs from session start). Failures above may be artifacts "
        "of a mid-run edit, not real regressions — re-run on a quiescent "
        "tree before investigating them."
    )
    tr.write_line(
        f"  start: HEAD {_tree_state_at_start[0][:12]} "
        f"dirty {_tree_state_at_start[1]}"
    )
    tr.write_line(f"  end:   HEAD {now[0][:12]} dirty {now[1]}")


@pytest.fixture
def expected_crash_runner():
    """Contain a direct test-owned fatal signal without desktop crash reports."""
    from core.testing.expected_crash import run_expected_crash, trace_unavailable_reason

    reason = trace_unavailable_reason()
    if reason:
        pytest.skip(reason)
    return run_expected_crash


@pytest.fixture
def raw_byte_filenames(tmp_path):
    """Require on-disk non-UTF8 names without assuming a particular OS."""
    import errno
    probe = os.fsencode(tmp_path) + b'/raw-name-\xff'
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        if exc.errno == errno.EILSEQ:
            pytest.skip('filesystem cannot represent non-UTF8 filenames')
        raise
    else:
        os.close(fd)
        os.unlink(probe)


@pytest.fixture
def short_socket_dir():
    """Private Unix-socket paths that fit macOS sun_path even in deep checkouts."""
    from tempfile import TemporaryDirectory

    with TemporaryDirectory(prefix="raptor-sk-", dir="/tmp") as directory:
        yield Path(directory)
