"""Named sandbox profile definitions.

Profiles are the ONLY legitimate way for a user to downgrade isolation.
They map a human-memorable name onto a coherent set of layer settings.
Kept in a tiny standalone module so both `cli.py` (for argparse choices)
and `context.py` (for profile resolution in sandbox()) can import them
without a circular dependency.

Wrapped in MappingProxyType because `PROFILES` is exposed via __all__ —
a plain dict would let an external caller mutate `PROFILES["full"]
["block_network"] = False` and corrupt the module for every subsequent
sandbox() invocation in the process.
"""

from collections.abc import Mapping
import types
from typing import Literal, TypedDict

FRIDA_PROFILE = "frida"

# Profile definitions
# -------------------
# Profiles set ENFORCEMENT strictness. Audit mode is an ORTHOGONAL
# concern engaged by the `--audit` CLI flag (or `audit=True` kwarg)
# and works with any profile that has a seccomp filter (full, strict,
# target_run, debug, frida); on `network-only` it engages only the
# egress-proxy log-mode
# gate (the other audit layers are no-ops because there's no Landlock
# / seccomp to compare against), and on `none` it errors as
# incoherent.
#
# full:         network blocked + Landlock + seccomp (incl. ptrace) + rlimits.
#               The default. Appropriate for scan/exploit/PoC work. If the
#               host lacks an isolation backend it warns and degrades.
# strict:       same policy intent as full, but fail-closed if the host cannot
#               provide the platform isolation backend. On Linux target/output
#               isolation also requires mount namespaces.
# target_run:   posture for spawning a harness-authored target binary
#               that needs to expose a local listener (loopback TCP, UDS,
#               etc.). Same Landlock + seccomp posture as ``full`` but
#               ``block_network=False`` so the listener is reachable to
#               the spawning harness. Callers that want isolation FROM
#               the host's loopback (not just FROM the wider network)
#               pair this profile with ``core/sandbox/
#               netns_coordinator.py`` to put the listener in a shared
#               isolated net-ns; the coordinator overrides
#               ``block_network=True`` + ``inherit_netns=True`` per call,
#               so the profile's loopback setting is irrelevant on that
#               path. Defence-in-depth still comes from Landlock (caller
#               passes ``allowed_tcp_ports=[port]`` per call) and seccomp.
# debug:        full, but seccomp permits ptrace so gdb can trace the
#               target. Use for /crash-analysis. Target AND debugger run
#               in the same sandbox — debugger forks target as a descendant
#               so ptrace_scope=1 naturally authorises the trace.
#               Composes with --audit so operators can see what would
#               have been blocked while still running gdb.
# rr:           debug plus per-task performance counters. Mandatory Linux
#               mount/PID/network namespaces and seccomp; no degraded lane.
# frida:        debug + AF_UNIX sockets allowed (frida-helper uses Unix
#               domain sockets for its internal IPC with the target
#               process). AF_NETLINK/AF_PACKET/SOCK_RAW stay blocked.
#               ALSO ``block_network: False`` — the attach modes (USB /
#               remote frida-server) speak TCP to the server, so the
#               profile default leaves the network open for them. The
#               sandboxed runner (packages/frida/sandboxed.py) passes
#               ``block_network=spawn_mode`` per call, so SPAWNED
#               targets still run network-blocked; the per-call kwarg
#               is authoritative over this default, as everywhere.
# network-only: network blocked + rlimits only (no Landlock, no seccomp).
#               For tools whose correctness requires unrestricted fs or
#               syscalls within a build — user's last-resort-short-of-none.
# none:         rlimits only. Emergency escape hatch.
#
# `seccomp` is the profile name passed into _make_seccomp_preexec(); an
# empty string disables seccomp for that profile. The two audit fields
# moved out of the profile dict to CLI flags / per-call kwargs.
PROFILES = types.MappingProxyType({
    "full":         types.MappingProxyType({"block_network": True,  "use_landlock": True,  "seccomp": "full"}),
    # strict additionally defaults restrict_reads=True (and fake_home
    # when output= is set): an operator choosing fail-closed semantics
    # has accepted compatibility risk for guarantees, and read-
    # everywhere leaves $HOME credentials exposed in Landlock-only
    # mode (THREAT_MODEL.md I2-(a)). Explicit caller kwargs still win.
    "strict":       types.MappingProxyType({"block_network": True,  "use_landlock": True,  "seccomp": "full",
                                            "restrict_reads": True}),
    "target_run":   types.MappingProxyType({"block_network": False, "use_landlock": True,  "seccomp": "full"}),
    "debug":        types.MappingProxyType({"block_network": True,  "use_landlock": True,  "seccomp": "debug"}),
    # rr's counter exception is conditional on mandatory namespace and
    # seccomp enforcement in context.py; it never applies to debug/full.
    "rr":           types.MappingProxyType({"block_network": True, "use_landlock": True,
                                            "seccomp": "rr", "restrict_reads": True}),
    FRIDA_PROFILE:  types.MappingProxyType({"block_network": False, "use_landlock": True,  "seccomp": "frida"}),
    # Browser-only: strict filesystem/process containment, required web TCP
    # ports, and seccomp exceptions for Chromium's nested renderer sandbox.
    "chromium":     types.MappingProxyType({"block_network": False, "use_landlock": True,
                                            "seccomp": "chromium", "restrict_reads": True}),
    "network-only": types.MappingProxyType({"block_network": True,  "use_landlock": False, "seccomp": ""}),
    "none":         types.MappingProxyType({"block_network": False, "use_landlock": False, "seccomp": ""}),
})
DEFAULT_PROFILE = "full"

# Optional per-profile override for the live/post-hoc host-recon
# escalation threshold (core.sandbox.proxy.DEFAULT_HOST_RECON_THRESHOLD
# / core.sandbox.triage.DEFAULT_HOST_RECON_THRESHOLD — both currently
# 5). Deliberately empty: no profile has an empirical false-positive/
# false-negative basis yet for deviating from the default distinct-
# denied-host count that counts as recon. Add entries here (keyed by
# profile name, int value) as real usage data justifies loosening a
# profile that legitimately touches many hosts (e.g. a dependency-
# fetching workflow) or tightening one that should never need more
# than one or two. Looked up via `host_recon_threshold_for_profile()`
# below rather than read directly, so callers get the default
# uniformly without each needing its own `.get(..., DEFAULT)` dance.
_HOST_RECON_THRESHOLD_OVERRIDES: "types.MappingProxyType[str, int]" = (
    types.MappingProxyType({})
)


def host_recon_threshold_for_profile(profile_name: str,
                                     default: int) -> int:
    """Per-profile host-recon threshold, falling back to `default`
    (callers pass their own module's DEFAULT_HOST_RECON_THRESHOLD so
    this module doesn't need to import triage.py or proxy.py)."""
    return _HOST_RECON_THRESHOLD_OVERRIDES.get(profile_name, default)


# Kwargs that configure isolation. Callers must not pass these to
# sandbox().run() or run_trusted() — isolation is set on context creation,
# not per-call. Defined here so sandbox-context's inner run() and the
# top-level run_trusted() can both reference it.
#
# CONTRACT: this set mirrors sandbox()'s full parameter list (context.py).
# It cannot be generated from inspect.signature(sandbox) here — context.py
# imports THIS module, so importing sandbox back would be circular. A
# drift-guard test (test_sandbox.py::TestSandboxKwargsGuard) asserts exact
# parity with the signature in both directions; when you add a sandbox()
# parameter, add it here too.
_SANDBOX_KWARGS = frozenset({
    "block_network", "target", "output", "allowed_tcp_ports",
    "profile", "disabled", "limits", "map_root", "job_budget",
    "use_egress_proxy", "proxy_hosts", "proxy_allowed_ports",
    "require_proxy_netns", "keep_limits",
    "restrict_reads", "readable_paths",
    # writable_paths / exclude_tmp_baseline are sandbox()-level (the
    # Landlock rule set and the tmp-baseline exception list are
    # compiled into the preexec / mount plan at context setup).
    "writable_paths", "exclude_tmp_baseline",
    # observe implies audit_mode, decided at context creation.
    "observe",
    # loopback_unix_bridges is sandbox()-level (the forwarder lives in
    # the child netns built per context; per-call would silently no-op).
    "loopback_unix_bridges",
    # omit_etc_reads rides the same context-compiled read allowlist as
    # omit_proc_reads below.
    "omit_etc_reads",
    # degraded_net_deny is context-level (the Landlock TCP-connect deny
    # is compiled into the preexec at sandbox() setup); a per-call
    # override would silently no-op.
    "degraded_net_deny",
    # omit_proc_reads is context-level too (the read allowlist is
    # compiled into the preexec at sandbox() setup).
    "omit_proc_reads",
    "caller_label",
    "fake_home",
    # tool_paths is sandbox()-level (extra dirs to bind-mount in
    # mount-ns mode so operator-installed tools at non-standard
    # paths — pip --user, pyenv, homebrew — are visible inside
    # the sandbox). Passing to inner run() would silently no-op.
    "tool_paths",
    # rootfs is sandbox()-level (each run() pivots into the image
    # tree, but the fail-closed engagement gates are decided from
    # context-creation state). A per-call value would silently no-op.
    "rootfs",
    # Audit kwargs — included so run_trusted rejects them. Audit
    # mode is incoherent with profile="none" (no enforcement to
    # compare against), so passing audit=True to run_trusted is
    # almost certainly a caller mistake; raise rather than silently
    # no-op. audit_run_dir is sandbox()-level (decoupled target for
    # audit JSONL); passing it to inner run() would silently have no
    # effect — reject so the caller catches their mistake.
    # audit_required is sandbox()-level for the same reason: the
    # fail-closed decision is taken inside the context's run() closure
    # from context-creation state; a per-call value would silently
    # no-op.
    "audit", "audit_verbose", "audit_run_dir", "audit_required",
    # Fingerprint-sanitisation kwargs — sandbox-context-level because
    # the persona is built once per context and reused across run()
    # calls. Per-call override would silently no-op.
    "sanitise_host_fingerprint", "cpu_count", "require_sanitisation",
    # etc_overlay — dict mapping in-sandbox /etc paths to host source
    # files that should be bind-mounted over them inside the sandbox.
    # Sandbox-context-level because the bind happens during mount-ns
    # init; per-call override would silently no-op.
    "etc_overlay",
    # output_run_root_ok — acknowledgement that output= naming a
    # run-directory root is intended (suppresses the construction-time
    # seam warning). Sandbox-context-level: the check runs once at
    # sandbox() setup.
    "output_run_root_ok",
    # events_output — parent-side persistence dir for the egress audit
    # stream, decoupled from output= for anonymous-workspace callers.
    # Sandbox-context-level: both persist sites (per-spawn and the
    # __exit__ block drain) read it from context state.
    "events_output",
})


def _validate_inner_run_kwargs(
    kwargs: Mapping[str, object], sandbox_kwargs: frozenset[str],
) -> None:
    """Validate argument names without preparing or authorizing execution."""
    misused = sandbox_kwargs & kwargs.keys()
    if misused:
        msg_0 = (
            f"sandbox().run() does not accept sandbox kwargs "
            f"{sorted(misused)} — isolation is fixed by the enclosing "
            f"sandbox() context. Open a new sandbox(...) block to change it."
        )
        raise TypeError(msg_0)


def _degraded_udp_filter_policy(
        seccomp_profile: object, seccomp_available: bool, *,
        strict_required: bool = False) -> bool:
    """Resolve existing UDP-filter configuration from observed facts.

    The result configures a filter; it supplies no backend, custody, floor
    or execution authority. Strict aggregation retains its original deferred
    refusal, while ordinary fallback requires the original UDP layer.
    """
    if strict_required:
        return (bool(seccomp_profile) and seccomp_profile != "none"
                and seccomp_available)
    if (not seccomp_profile or seccomp_profile == "none"
            or not seccomp_available):
        from .errors import SandboxSetupError
        raise SandboxSetupError(
            "Sandbox: network namespace unavailable; Landlock only "
            "restricts TCP, and the required seccomp UDP/DNS block "
            "cannot engage \N{em dash} refusing network-blocked execution.",
            "Enable network namespaces, or select a seccomp-enabled "
            "profile with working libseccomp. "
            "degraded_net_deny=False explicitly accepts open egress "
            "on this fallback; a containment-floor waiver does not "
            "waive the required UDP/DNS filter.",
        )
    return bool(seccomp_profile) and seccomp_profile != "none"


def _fallback_udp_block(
        seccomp_block_udp: bool, demoted_net_deny: bool) -> bool:
    """Carry either existing UDP-denial source into rebuilt filters."""
    return seccomp_block_udp or demoted_net_deny


def _degraded_network_fallback_mode(
        platform: str, *, landlock_net_capable: bool,
        allowed_tcp_ports_present: bool, demoted: bool = False,
) -> Literal["deny-all", "allowlist", "unavailable"]:
    """Classify existing fallback policy from already observed scalar facts.

    Construction can retain a supplied TCP allowlist. Runtime demotion cannot
    claim the deny-all fallback for that allowlist. The mode configures policy
    only; it is not evidence of a backend, confinement, or execution authority.
    """
    if platform == "darwin" or not landlock_net_capable:
        return "unavailable"
    if allowed_tcp_ports_present:
        return "unavailable" if demoted else "allowlist"
    return "deny-all"


class _AuditFallbackNetworkOptions(TypedDict):
    block_udp: bool
    audit_mode: Literal[True]


def _audit_fallback_network_options(
        seccomp_block_udp: bool, demoted_net_deny: bool,
) -> _AuditFallbackNetworkOptions:
    """Build the existing audit-filter request, never an engagement receipt."""
    return {
        "block_udp": _fallback_udp_block(seccomp_block_udp, demoted_net_deny),
        "audit_mode": True,
    }
