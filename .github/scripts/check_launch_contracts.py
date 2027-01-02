#!/usr/bin/env python3
"""Launch-contract closure gate (per-PR).

Repository test code that launches processes — or loads CLI scripts
in-process — is inventoried by ``core/testing/cli_launch_inventory.py``
and reviewed against the catalogue
``core/testing/tests/data/cli_launch_contracts``: every launch
site carries a reviewed contract, the command/environment producer
files are sha-pinned witnesses, and shell routers that delegate into
Python are pinned too. The pytest variant of this closure runs in the
slow tier only, so a PR adding an unreviewed launch site or changing a
witnessed producer could merge green and sit undetected until the
nightly run. This gate runs the same closure per PR.

Failure modes reported:

* unclassified launch site — an inventory row with no catalogue
  record (new/changed process, helper, or loader launch);
* retired contract — a catalogue record with no matching inventory
  row (the site was removed or changed signature);
* witness-set drift — the derived source-witness file set differs
  from the catalogue's ``sources`` keys;
* witness content drift — a pinned producer file is missing or its
  sha256 changed;
* shell-router drift — the derived router set or a router's sha256
  differs from ``shell_routers``.

Every failure needs catalogue reconciliation with a reviewed contract
and purpose — the catalogue is the review record, not a baseline to
rubber-stamp.

Usage:
    python3 .github/scripts/check_launch_contracts.py
    python3 .github/scripts/check_launch_contracts.py --root <tree>

Exit codes: 0 clean, 1 drift, 2 usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import runpy
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType

_DEFAULT_ROOT = Path(__file__).resolve().parents[2]
_INVENTORY_MODULE = "core/testing/cli_launch_inventory.py"
_CATALOGUE = "core/testing/tests/data/cli_launch_contracts"
_load_catalogue = runpy.run_path(str(_DEFAULT_ROOT / "core/testing/launch_catalogue.py"))["load"]
_CONTRACTS = frozenset({
    "standalone", "owned-custom-launch", "owned-session-or-refusal",
    "owned-in-process", "non-cli-probe",
})
_ROUTER_PREFIXES = ("bin/", "libexec/", "plugins/", ".claude/hooks/")
_SHELL_SHEBANG = re.compile(r"\b(?:ba|da|z|k)?sh\b")
_REPORT_LIMIT = 20


def _load_inventory_module(root: Path) -> ModuleType:
    """Load the root-under-check's own inventory module by path (a
    package import would cache one root's module across roots)."""
    path = root / _INVENTORY_MODULE
    spec = importlib.util.spec_from_file_location(
        "_cli_launch_inventory_under_check", path)
    if spec is None or spec.loader is None:
        raise FileNotFoundError(path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tracked_paths(root: Path) -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root, capture_output=True, check=True, timeout=60,
        env={name: value for name, value in os.environ.items()
             if not name.startswith("GIT_")},
    )
    return sorted(set(path for path in
                      listed.stdout.decode("utf-8", errors="strict").split("\0")
                      if path))


def _bounded(items: list, label: str) -> str:
    shown = ", ".join(repr(item) if isinstance(item, str) else str(item)
                      for item in items[:_REPORT_LIMIT])
    extra = len(items) - _REPORT_LIMIT
    suffix = f" (+{extra} more)" if extra > 0 else ""
    return f"{label}: {shown}{suffix}"


def shell_witnesses(root: Path, paths: list[str], mod: ModuleType) -> tuple[dict[str, str], list[str]]:
    """Derive shell router pins for both generation and closure checks."""
    routers: dict[str, str] = {}
    undecodable: list[str] = []
    for path in paths:
        if not path.startswith(_ROUTER_PREFIXES):
            continue
        candidate = root / path
        if not candidate.is_file():
            continue
        try:
            source = candidate.read_text()
        except UnicodeError:
            # Fail closed: a router the closure cannot read is a hole,
            # not a pass — an undecodable byte sequence would otherwise
            # exempt a router from review entirely.
            undecodable.append(path)
            continue
        shebang = source.splitlines()[0] if source.startswith("#!") else ""
        # Any POSIX-shell interpreter counts (sh/bash/dash/zsh/ksh,
        # plain or via env) — a zsh- or dash-only router delegates into
        # Python exactly like a bash one.
        if shebang and _SHELL_SHEBANG.search(shebang):
            route = mod.shell_routes(path, source)
            if (route["delegates"] or route["modules"]
                    or route.get("scripts")):
                routers[path] = hashlib.sha256(
                    candidate.read_bytes()).hexdigest()
    return routers, undecodable


def closure_failures(root: Path, paths: list[str], *, inventory_module: ModuleType | None = None) -> list[str]:
    """Every launch-contract closure violation for *root*, as
    human-readable report lines (empty list == closed)."""
    mod = inventory_module if inventory_module is not None else _load_inventory_module(root)
    try:
        catalogue = _load_catalogue(root / _CATALOGUE)
    except (OSError, ValueError) as exc:
        return [f"Invalid launch catalogue: {exc}"]
    failures: list[str] = []

    rows = mod.inventory(root, paths)
    actual = Counter(
        (row["path"], row["scope"], row["signature"]) for row in rows)
    expected: Counter = Counter()
    for record in catalogue["sites"]:
        if record["contract"] not in _CONTRACTS:
            failures.append(
                f"catalogue record {record['path']}::{record['scope']} "
                f"carries unknown contract {record['contract']!r}")
        if not record["purpose"].strip():
            failures.append(
                f"catalogue record {record['path']}::{record['scope']} "
                f"has an empty purpose — the catalogue is the review "
                f"record")
        expected[(record["path"], record["scope"],
                  record["signature"])] += record["count"]

    unclassified = actual - expected
    if unclassified:
        failures.append(_bounded(
            sorted(unclassified),
            "unreviewed process/helper/loader launches — add reviewed "
            "contract records to the catalogue"))
    retired = expected - actual
    if retired:
        failures.append(_bounded(
            sorted(retired),
            "removed or changed launch contracts need reconciliation — "
            "retire or re-sign the catalogue records"))

    witnessed = mod.source_witnesses(root, paths, rows)
    missing = sorted(set(witnessed) - set(catalogue["sources"]))
    stale = sorted(set(catalogue["sources"]) - set(witnessed))
    if missing:
        failures.append(_bounded(
            missing, "new launch environment/helper witnesses — pin "
            "their sha256 in the catalogue after review"))
    if stale:
        failures.append(_bounded(
            stale, "catalogue witnesses no longer derived — remove "
            "after review"))
    changed = []
    for path, digest in catalogue["sources"].items():
        candidate = root / path
        exists = candidate.is_file()
        current = (hashlib.sha256(candidate.read_bytes()).hexdigest()
                   if exists else "MISSING")
        if not exists or current != digest:
            changed.append((path, digest, current))
    if changed:
        failures.append(_bounded(
            sorted(changed),
            "launch command/environment producers changed — review "
            "their launch ownership and refresh the pinned sha256 "
            "(path, reviewed, current)"))

    routers, undecodable = shell_witnesses(root, paths, mod)
    if undecodable:
        failures.append(_bounded(
            sorted(undecodable),
            "undecodable shell router(s) — the closure cannot review "
            "their routing; re-encode as UTF-8"))
    if routers != catalogue["shell_routers"]:
        reviewed = catalogue["shell_routers"]
        drifted = [
            (path, reviewed.get(path, "MISSING"), routers.get(path, "MISSING"))
            for path in sorted(set(routers) | set(reviewed))
            if path not in routers or path not in reviewed
            or routers[path] != reviewed[path]]
        failures.append(_bounded(
            drifted,
            "shell routing changed — review transitive Python launch "
            "ownership and refresh shell_routers (path, reviewed, current)"))
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=_DEFAULT_ROOT)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not (root / _CATALOGUE).is_dir():
        print(f"error: {root} carries no launch-contract catalogue",
              file=sys.stderr)
        return 2
    try:
        paths = tracked_paths(root)
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        print(f"error: git file listing failed: {exc}", file=sys.stderr)
        return 2

    failures = closure_failures(root, paths)
    if failures:
        print("launch-contract closure drift — reconcile "
              f"{_CATALOGUE} (review each change; the catalogue is "
              "the review record):", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("launch-contract closure: inventory, witnesses and shell "
          "routers all match the reviewed catalogue")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
