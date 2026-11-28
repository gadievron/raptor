"""Pin: the SCA PR gate's path trigger covers the scanner's manifests.

The gate only runs when a changed file matches its ``paths:`` filter,
so every statically-named manifest shape the scanner's discovery layer
knows (``packages/sca/discovery.py`` ``MANIFEST_FILENAMES`` /
``PATTERN_FILENAMES``) must be matched by some trigger glob — a new
manifest family added to discovery without a trigger row would let a
PR introduce a vulnerable dependency through it without the gate ever
running.

Deliberately out of scope: the predicate-matched broad families
(inline-install shell scripts, compose-variant and speculative
Kubernetes YAML). Triggering on those would fire the gate on nearly
every PR; the scheduled SCA refresh runs own that coverage.

Stdlib-only: discovery's dicts are read via AST (importing the sca
package would drag its runtime deps into the lint venv), the workflow
via regex (no yaml dependency in the lint venv).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DISCOVERY = REPO / "packages" / "sca" / "discovery.py"
WORKFLOW = REPO / ".github" / "workflows" / "sca-pr-gate.yml"

_PATH_ROW_RE = re.compile(r"^      - '([^']+)'\s*$")


def _discovery_dict_keys(name: str) -> set[str]:
    tree = ast.parse(DISCOVERY.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == name
                and isinstance(node.value, ast.Dict)):
            keys = set()
            for key in node.value.keys:
                assert isinstance(key, ast.Constant) and isinstance(
                    key.value, str), f"{name} key is not a string literal"
                keys.add(key.value)
            return keys
    raise AssertionError(f"{name} dict not found in {DISCOVERY}")


def _trigger_globs() -> list[str]:
    text = WORKFLOW.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^    paths:\n((?:      - '[^']+'\s*\n)+)", text)
    assert m, "sca-pr-gate.yml lost its pull_request paths block"
    return [row.group(1)
            for line in m.group(1).splitlines()
            if (row := _PATH_ROW_RE.match(line))]


def _glob_to_re(pattern: str) -> re.Pattern[str]:
    """GitHub path-filter glob: ``**`` crosses ``/``, ``*`` does not.

    Conservative translation (same model as
    test_sca_gate_file_shapes.py): ``**/name`` is treated as needing a
    leading segment, so every coverage candidate below lives in a
    subdirectory and root-level matching is never relied upon."""
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _covered(candidate: str, globs: list[str]) -> bool:
    return any(_glob_to_re(g).match(candidate) for g in globs)


def test_universe_is_populated() -> None:
    manifests = _discovery_dict_keys("MANIFEST_FILENAMES")
    suffixes = _discovery_dict_keys("PATTERN_FILENAMES")
    globs = _trigger_globs()
    # Floors: these three sets are the lint's entire subject matter —
    # an extraction regex gone stale must fail here, not pass the
    # coverage test vacuously.
    assert len(manifests) > 20, manifests
    assert suffixes, "PATTERN_FILENAMES emptied or moved"
    assert len(globs) > 10, globs


def test_every_static_manifest_shape_triggers_the_gate() -> None:
    globs = _trigger_globs()
    missing = sorted(
        name for name in _discovery_dict_keys("MANIFEST_FILENAMES")
        if not _covered(f"some/sub/dir/{name}", globs)
    )
    missing += sorted(
        f"*{suffix}"
        for suffix in _discovery_dict_keys("PATTERN_FILENAMES")
        if not _covered(f"some/sub/dir/project{suffix}", globs)
    )
    assert not missing, (
        "manifest shape(s) known to packages/sca/discovery.py have no "
        "matching trigger glob in sca-pr-gate.yml — a PR touching only "
        f"these would never run the SCA gate: {missing}"
    )


def test_glob_matcher_directions() -> None:
    assert _covered("a/b/Chart.yaml", ["**/Chart.yaml"])
    assert _covered("a/b/Gemfile.lock.release", ["**/Gemfile.lock.*"])
    # ``*`` must not cross path separators (a matcher that treats *
    # as .* would make every coverage assertion above trivially true).
    assert not _covered("a/b/pom.xml", ["*/pom.xml"])
    assert not _covered("a/b/other.txt", ["**/pom.xml"])
