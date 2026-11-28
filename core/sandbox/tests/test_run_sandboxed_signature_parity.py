"""Signature-parity pins for the twin spawn backends.

``core.sandbox._spawn.run_sandboxed`` (Linux) and
``core.sandbox._macos_spawn.run_sandboxed`` (Darwin) are the two ends
of context.py's platform dispatch, and their 50/60-parameter keyword
lists are maintained BY HAND — the macOS file's own comments record
that the hand-sync already drifted once (security kwargs defaulted
``False`` on macOS while Linux required them, so a direct caller that
forgot ``block_network`` got a loud TypeError on Linux and a silent
unconfined run on macOS).

These pins make that drift a test failure instead of a latent hole:

* the REQUIRED (default-less) keyword set must be identical on both
  backends and must be exactly the documented security-critical set —
  adding a default to one side, or requiring a new kwarg on only one
  side, fails here;
* the overall keyword sets may differ only by the explicit
  platform-only allowlists below — parameter 51+ added to one backend
  without a parity decision fails here;
* the test-support ``spawn_kwargs`` floor must cover exactly the
  required set, so backend tests keep compiling against both twins.

Pure ``inspect.signature`` reflection: hermetic, no spawn, runs on
every platform.
"""

from __future__ import annotations

import inspect

from core.sandbox import _macos_spawn, _spawn
from core.testing.spawn_kwargs import SECURITY_KWARG_FLOOR

#: The security-critical kwargs BOTH backends must refuse to default:
#: each one names a containment decision (what is reachable, writable,
#: networked, resource-capped, environment-fed) that no entry point
#: may make silently on the caller's behalf.
REQUIRED_SECURITY_KWARGS = frozenset({
    "target", "output", "block_network", "nproc_limit", "limits",
    "writable_paths", "readable_paths", "allowed_tcp_ports",
    "seccomp_profile", "seccomp_block_udp", "env", "cwd", "timeout",
})

#: Kwargs that exist ONLY on the macOS backend — each is either a
#: Darwin-specific mechanism (sandbox_profile/SBPL layering,
#: use_egress_proxy/proxy_port wiring, fake_home, exclude_tmp_baseline,
#: keep_trust_markers out-of-band argv) or a subprocess.run passthrough
#: the fork-based Linux backend plumbs differently (encoding, errors,
#: input). Growing this set is a deliberate parity decision: update the
#: list here AND document the Linux-side story in the signature.
MACOS_ONLY_KWARGS = frozenset({
    "encoding", "errors", "exclude_tmp_baseline", "fake_home", "input",
    "keep_trust_markers", "map_root", "proxy_port", "sandbox_profile",
    "use_egress_proxy",
})

#: Kwargs that exist ONLY on the Linux backend. Deliberately empty:
#: the macOS twin accepts every Linux kwarg (documented in-signature as
#: honoured, or accepted-and-ignored for dispatch parity), so context's
#: dispatch can forward one kwarg set to either backend.
LINUX_ONLY_KWARGS = frozenset()


def _params(func) -> dict[str, inspect.Parameter]:
    return dict(inspect.signature(func).parameters)


def _required_keyword_set(func) -> set[str]:
    return {
        name
        for name, param in _params(func).items()
        if param.kind is inspect.Parameter.KEYWORD_ONLY
        and param.default is inspect.Parameter.empty
    }


def test_required_security_kwargs_identical_on_both_backends():
    """The default-less keyword block is the fail-closed contract:
    both twins must demand the same security decisions explicitly."""
    linux_required = _required_keyword_set(_spawn.run_sandboxed)
    macos_required = _required_keyword_set(_macos_spawn.run_sandboxed)
    assert linux_required == set(REQUIRED_SECURITY_KWARGS), (
        "Linux run_sandboxed required-kwarg set drifted from the "
        f"documented security set: {linux_required ^ set(REQUIRED_SECURITY_KWARGS)}"
    )
    assert macos_required == set(REQUIRED_SECURITY_KWARGS), (
        "macOS run_sandboxed required-kwarg set drifted from the "
        "documented security set (a permissive default here fails "
        "OPEN where Linux fails closed): "
        f"{macos_required ^ set(REQUIRED_SECURITY_KWARGS)}"
    )


def test_keyword_sets_differ_only_by_documented_platform_allowlists():
    """Parameter 51+ added on one side without a parity decision is
    exactly the class of bug the backends already confessed to once —
    make it fail at unit-test time, not as a runtime TypeError in the
    other platform's dispatch."""
    linux_params = set(_params(_spawn.run_sandboxed))
    macos_params = set(_params(_macos_spawn.run_sandboxed))
    macos_only = macos_params - linux_params
    linux_only = linux_params - macos_params
    assert macos_only == set(MACOS_ONLY_KWARGS), (
        "macOS-only kwarg set drifted from the documented allowlist: "
        f"unexpected={macos_only - set(MACOS_ONLY_KWARGS)}, "
        f"vanished={set(MACOS_ONLY_KWARGS) - macos_only}"
    )
    assert linux_only == set(LINUX_ONLY_KWARGS), (
        "Linux-only kwarg set drifted from the documented allowlist "
        "(the macOS twin must keep accepting every Linux kwarg so the "
        "context dispatch stays platform-agnostic): "
        f"unexpected={linux_only - set(LINUX_ONLY_KWARGS)}"
    )


def test_spawn_kwargs_floor_tracks_the_required_set():
    """The test-support helper passes exactly the required security
    kwargs — a required kwarg it misses breaks every backend test as
    a TypeError; an extra key it grows silently shadows a future
    defaulted kwarg. Keep the three in lockstep."""
    assert set(SECURITY_KWARG_FLOOR) == set(REQUIRED_SECURITY_KWARGS)


def test_required_kwargs_are_keyword_only_on_both_backends():
    """Security kwargs must never be satisfiable positionally — a
    positional slot reorders silently; a keyword cannot."""
    for func in (_spawn.run_sandboxed, _macos_spawn.run_sandboxed):
        params = _params(func)
        for name in REQUIRED_SECURITY_KWARGS:
            assert params[name].kind is inspect.Parameter.KEYWORD_ONLY, (
                f"{func.__module__}.run_sandboxed parameter {name} "
                "is not keyword-only"
            )
