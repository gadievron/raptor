"""The codeql pack-probe verification must not silently go stale.

Why this test exists
--------------------
core/security/codeql_trust.py documents the pack gate as
defense-in-depth on empirical grounds: the probe
(core/security/scripts/codeql-pack-probe) verified that ``database
create`` consumes no repo-tree pack config on the CLI release named
by ``PACK_PROBE_VERIFIED_CLI``. Pack/workspace semantics are
version-mobile, and the CLI is host-installed — nothing in-tree
changes when an operator upgrades it. The host-side companion in test_codeql_source_scope.py is the mechanical
reminder: it fails when the host CLI is newer than the anchor at
major.minor granularity, until the probe is re-run and the anchor
bumped (or, on a probe failure, the gate's framing revisited).

That host-side companion skips when no codeql is on PATH (CI runners without the toolchain).
The fast companion below needs no CLI: the CI-pinned release
(.github/scripts/codeql-cli.json — the sha256-pinned CLI every nightly
query job installs) is compared against the anchor in-tree, so a pin
bump past the verified release fails at review time instead of waiting
for a dev host to notice.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


_REPO = Path(__file__).resolve().parents[2]
_GATE = _REPO / "core" / "security" / "codeql_trust.py"


def _anchor() -> str:
    # Textual read, not an import: the anchor must be checkable
    # without dragging the module's import chain into this test.
    m = re.search(r'^PACK_PROBE_VERIFIED_CLI = "(\d+\.\d+\.\d+)"$',
                  _GATE.read_text(encoding="utf-8"), re.MULTILINE)
    assert m, "PACK_PROBE_VERIFIED_CLI constant missing from codeql_trust.py"
    return m.group(1)


def _major_minor(version: str) -> tuple[int, int]:
    parts = version.split(".")
    return int(parts[0]), int(parts[1])


class TestPinnedCliWithinAnchor(unittest.TestCase):
    """Fast, hermetic: in-tree pin vs in-tree anchor, no CLI needed."""

    def test_ci_pinned_cli_not_newer_than_verified_anchor(self) -> None:
        pin_path = _REPO / ".github" / "scripts" / "codeql-cli.json"
        pinned = json.loads(pin_path.read_text(encoding="utf-8"))["version"]
        self.assertRegex(pinned, r"^\d+\.\d+\.\d+$",
                         "codeql-cli.json version is not a plain semver")
        self.assertLessEqual(
            _major_minor(pinned), _major_minor(_anchor()),
            f"the CI-pinned codeql CLI {pinned} is newer than the "
            f"pack-probe anchor {_anchor()}: re-run core/security/"
            f"scripts/codeql-pack-probe against the new release and bump "
            f"PACK_PROBE_VERIFIED_CLI in core/security/codeql_trust.py "
            f"in the same change as the pin bump.",
        )


if __name__ == "__main__":
    unittest.main()
