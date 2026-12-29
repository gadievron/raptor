"""Check the repository launch catalogue and the commands used to build it."""

from pathlib import Path

import pytest

from core.testing.cli_launch_inventory import shell_routes


def _census_paths(root: Path) -> list[str]:
    """List the census input files, or skip where the census cannot run.

    ``--others`` is deliberate: a NEW launch site must be reviewed
    before it is ever committed, so untracked files join the census.
    Consequence (documented contract): the verdict reflects the
    checkout's dirty state — an untracked scratch file containing a
    process launch fails the census until it is classified or
    removed.  A git-less host or a non-git tree (tarball/export)
    skips, matching the repo-wide convention.
    """
    import subprocess

    try:
        listed = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=root, capture_output=True, text=True, check=True, timeout=30,
        )
    except FileNotFoundError:
        pytest.skip("git binary not available on PATH")
    except subprocess.CalledProcessError:
        pytest.skip("not a git checkout (tarball/export tree)")
    return sorted(set(listed.stdout.splitlines()))


@pytest.mark.parametrize("failure", ["absent", "not-a-repo"])
def test_census_paths_skip_without_usable_git(failure, monkeypatch, tmp_path):
    """Census listing skips (never errors) when git cannot answer."""
    import subprocess

    def refuse(*args, **kwargs):
        if failure == "absent":
            raise FileNotFoundError("git")
        raise subprocess.CalledProcessError(128, args[0])

    monkeypatch.setattr(subprocess, "run", refuse)
    with pytest.raises(pytest.skip.Exception):
        _census_paths(tmp_path)


@pytest.mark.slow
def test_repository_launch_contracts_are_closed():
    import hashlib
    import json
    import re
    from collections import Counter

    from core.testing.cli_launch_inventory import inventory, source_witnesses

    root = Path(__file__).resolve().parents[3]
    paths = _census_paths(root)
    catalogue = json.loads((Path(__file__).parent / "data/cli_launch_contracts.json").read_text())
    rows = inventory(root, paths)
    actual = Counter((row["path"], row["scope"], row["signature"]) for row in rows)
    expected = Counter()
    contracts = {"standalone", "owned-custom-launch", "owned-session-or-refusal",
                 "owned-in-process", "non-cli-probe"}
    for record in catalogue["sites"]:
        assert record["contract"] in contracts
        assert record["purpose"].strip()
        expected[(record["path"], record["scope"], record["signature"])] += record["count"]
    unclassified, retired = actual - expected, expected - actual
    assert not unclassified, (
        "unreviewed process/helper/loader launches (census includes "
        f"UNTRACKED files — scratch files count): {list(unclassified)[:20]}"
    )
    assert not retired, f"removed or changed launch contracts need reconciliation: {list(retired)[:20]}"
    witnessed = source_witnesses(root, paths, rows)
    assert set(witnessed) == set(catalogue["sources"]), "launch environment/helper dependencies changed; review their owners"
    changed = [path for path, digest in catalogue["sources"].items()
               if not (root / path).is_file()
               or hashlib.sha256((root / path).read_bytes()).hexdigest() != digest]
    assert not changed, f"launch command/environment producers changed; review contracts: {changed[:20]}"
    routers = {}
    for path in paths:
        if not path.startswith(("bin/", "libexec/", "plugins/", ".claude/hooks/")):
            continue
        candidate = root / path
        if not candidate.is_file():
            continue
        try:
            source = candidate.read_text()
        except UnicodeError:
            pytest.fail(f"undecodable shell router {path}: the closure cannot review its routing")
        # Mirror check_launch_contracts.py: any POSIX-shell interpreter
        # counts, and script-path routes gate a router in too.
        if source.startswith("#!") and re.search(r"\b(?:ba|da|z|k)?sh\b", source.splitlines()[0]):
            route = shell_routes(path, source)
            if route["delegates"] or route["modules"] or route["scripts"]:
                routers[path] = hashlib.sha256(candidate.read_bytes()).hexdigest()
    assert routers == catalogue["shell_routers"], "shell routing changed; review transitive Python launch ownership"


def test_cli_help_launch_helpers_carry_launch_owning_contracts():
    """The two help-contract launch helpers are classed as real CLI
    launches with reviewed custom environments, not external-tool
    probes.

    ``_run_help`` and ``_help_output`` build their own strict child
    environments and launch every libexec CLI / ``raptor.py`` mode —
    they own a launch environment. Pin the class in both directions: a
    drift back to ``non-cli-probe`` would exempt first-party CLI
    launches from environment-ownership review, and a drift to
    ``standalone`` would falsely claim the reviewed shared launchers
    (``run_standalone_cli``/``standalone_cli_env``) own these commands.
    """
    import json

    catalogue = json.loads(
        (Path(__file__).parent / "data/cli_launch_contracts.json").read_text())
    helpers = {
        (".github/tests/test_libexec_help_contract.py", "_run_help"),
        (".github/tests/test_libexec_help_contract.py", "_help_output"),
    }
    seen = set()
    for record in catalogue["sites"]:
        key = (record["path"], record["scope"])
        if key in helpers:
            seen.add(key)
            assert record["contract"] == "owned-custom-launch", (
                f"{key}: help-contract launch helper reclassified to "
                f"{record['contract']!r}; these helpers launch first-party "
                f"CLIs under test-owned environments"
            )
            assert "external tool or library/OS probe" not in record["purpose"], (
                f"{key}: purpose reverted to the non-cli-probe boilerplate"
            )
    assert seen == helpers, f"catalogue records missing for {helpers - seen}"
