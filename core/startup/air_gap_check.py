"""What ``raptor.py --airgap doctor`` finds out before a run without a network."""

from __future__ import annotations

import tempfile
from collections.abc import Callable
from pathlib import Path

from core.startup import air_gap

#: An address for documentation. It belongs to nobody.
_NOBODY = "192.0.2.1"


def _own_code() -> tuple[bool, str]:
    if air_gap.guard_holds():
        return True, "A direct connection of RAPTOR's own Python code is refused. Compiled libraries are not covered."
    return False, "RAPTOR's own code is not kept from connecting to other computers."


def _sandboxed_program() -> tuple[bool, str]:
    from core.sandbox import run
    from core.sandbox.errors import SandboxSetupError
    with tempfile.TemporaryDirectory(prefix="raptor-air-gap-") as folder:
        # Preparing to send is enough to find a way out; nothing is sent.
        try:
            done = run(["bash", "-c", f"exec 3<>/dev/udp/{_NOBODY}/9 && echo connected"], output=folder,
                       restrict_reads=True, capture_output=True, text=True, timeout=60)
        except SandboxSetupError:
            return False, "The sandbox does not work here. In air gap mode RAPTOR then starts no program."
    reasons = ("unreachable", "not permitted", "denied")
    if done.returncode and not done.stdout and any(reason in done.stderr for reason in reasons):
        return True, "Sandboxed programs have no network."
    if "connected" in done.stdout:
        return False, "Sandboxed programs are not cut off from the network."
    return False, "It could not be tested whether sandboxed programs are cut off from the network."


def _model() -> tuple[bool, str]:
    from core.llm.config import _get_default_primary_model
    from core.llm.egress import leaves_this_computer
    from core.security.log_sanitisation import sanitise_for_terminal
    main = _get_default_primary_model()
    if main is None:
        return False, "No model on this computer is configured: /agentic gives scan results only, /audit cannot run."
    name = sanitise_for_terminal(main.model_name, max_len=100)
    if leaves_this_computer(main):
        return False, f"The main model {name} is not on this computer and will be refused."
    return True, f"The main model {name} is on this computer."


def _semgrep() -> tuple[bool, str]:
    from core.config import RaptorConfig
    stored = len(list(RaptorConfig.SEMGREP_REGISTRY_CACHE_DIR.glob("c.*.json")))
    if stored:
        return True, f"Semgrep: {stored} stored rule packs."
    return False, "Semgrep: no stored rule packs; only RAPTOR's own rules will run. See docs/air-gap.md."


def _vulnerability_data() -> tuple[bool, str]:
    from core.cve import KevClient
    from core.json import JsonCache
    from packages.sca import default_client, sca_cache_root
    root = sca_cache_root()
    if root.is_dir() and KevClient(default_client(offline=True), JsonCache(root=root), offline=True).has_catalog():
        return True, "/sca: the list of exploited vulnerabilities is stored."
    return False, "/sca: the list of exploited vulnerabilities (KEV) is not stored. See docs/air-gap.md."


def _way_out() -> tuple[bool, str]:
    try:
        routes = [line.split()[1:2] for line in Path("/proc/net/route").read_text().splitlines()[1:]]
    except OSError:
        routes = []
    if ["00000000"] in routes:
        return True, ("This computer itself has a network. Only a firewall or an unplugged cable also stops "
                      "programs that RAPTOR does not start.")
    return True, "No route from this computer to the internet was found."


def check() -> tuple[list[str], list[str]]:
    """What is in order, and what is missing or does not hold."""
    good = [f"Air gap mode is on ({air_gap.source()})."]
    bad: list[str] = []
    steps: tuple[Callable[[], tuple[bool, str]], ...] = (
        _own_code, _sandboxed_program, _model, _semgrep, _vulnerability_data, _way_out)
    for step in steps:
        try:
            holds, text = step()
        except Exception as exc:  # noqa: BLE001 - a check that fails is no proof
            holds, text = False, f"Air gap mode: the check {step.__name__[1:]} failed ({type(exc).__name__})."
        (good if holds else bad).append(text)
    good.append("CodeQL: `python3 engine/codeql/tools/offline.py check` says whether its query packs are stored.")
    return good, bad
