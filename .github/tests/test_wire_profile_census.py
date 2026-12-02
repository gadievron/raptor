"""Repo-wide census of literal User-Agent sites.

The wire profile (``core/run/wire_profile.py``) is the single resolver
for what target-facing traffic says about us. The invariant enforced
here: **no runtime source file carries a literal User-Agent outside the
resolver and the documented vendor-API exemptions**. "Zero literals" is
a simpler invariant than any mode-conditional rule, and it is what
catches the next private-session consumer that would otherwise leak a
stack's own product string mid-scan.

Detection is structural (AST), not textual:

* dict entries ``{"User-Agent": <literal>}`` (header maps);
* ``user_agent=<literal>`` keyword arguments (client constructors);
* assignments to ``*USER_AGENT*``-named constants with literal values;
* literal header-line strings ``"User-Agent: ..."`` — f-strings with
  dynamic parts are NOT members (a dynamic value is the profile
  flowing through, which is the sanctioned pattern).

The member set must equal the allowlist exactly, in both directions: a
new literal site fails CI until it routes through the profile (or
earns a justified exemption), and a removed site must leave the
allowlist so the list never rots. Exemptions are vendor-API etiquette
(GitHub/OSV/NVD/registry clients identify the tool to the VENDOR, not
to a scan target — stealth there is pure loss) plus non-wire strings
(settings-registry descriptions).
"""

import ast
import re
import sys
import unittest
from contextlib import nullcontext as _path_nullcontext
from pathlib import Path
from unittest.mock import patch as _path_patch

with (_path_patch.object(sys, "path", sys.path.copy())
      if __name__ != "__main__" else _path_nullcontext()):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

    from runtime_universe import repo_root, runtime_file_universe  # noqa: E402

_HEADER_LINE = re.compile(r"(?i)\Auser-agent\s*:")

# path (repo-relative, posix) → justification. Every entry must name
# why a literal is correct there; "it was already there" is not one.
_ALLOWED: dict[str, str] = {
    "core/run/wire_profile.py":
        "THE resolver: owns DEFAULT_USER_AGENT, the auto-mode template, "
        "and the validation error texts",
    "core/project/project.py":
        "settings-registry description for the 'user-agent' KEY — "
        "operator help text, never a wire value",
    "core/http/__init__.py":
        "DEFAULT_USER_AGENT for vendor-API clients (GitHub requires a "
        "UA; identifying the tool to vendors is etiquette, not leakage)",
    "core/env/verify.py":
        "probes RAPTOR-built local containers, never a scan target",
    "core/oci/evidence_source.py":
        "OCI registry provenance client (vendor API)",
    "core/upstream_latest/github_releases.py":
        "GitHub API etiquette (vendor API)",
    "packages/cve_diff/cve_diff/agent/tools.py":
        "cve-diff vendor-API client (GitHub/GitLab/distro trackers)",
    "packages/cve_diff/cve_diff/diffing/extract_via_gitlab_api.py":
        "cve-diff vendor-API client",
    "packages/cve_diff/cve_diff/diffing/extract_via_patch_url.py":
        "cve-diff vendor-API client",
    "packages/cve_diff/cve_diff/discovery/distro_cache.py":
        "cve-diff vendor-API client",
    "packages/cve_diff/cve_diff/discovery/osv.py":
        "cve-diff vendor-API client (OSV)",
    "packages/cve_diff/cve_diff/infra/github_client.py":
        "cve-diff vendor-API client (GitHub requires a UA)",
    "packages/cve_diff/cve_diff/oracle/cross_check.py":
        "cve-diff vendor-API client",
    "packages/cve_diff/cve_diff/report/consensus.py":
        "cve-diff vendor-API client",
    "packages/cve_env/cve_env/tools/source_build.py":
        "cve-env vendor-API client (source archives)",
    "packages/cve_env/cve_env/tools/web_fetch.py":
        "cve-env vendor-API client",
    "packages/nvd/client.py":
        "raptor-nvd vendor-API client (NVD asks clients to identify)",
    "packages/sca/__init__.py":
        "SCA_USER_AGENT: /sca traffic is deliberately attributable to "
        "dependency registries (vendor API)",
    "packages/sca/sbom_inventory/uv_provenance.py":
        "uv provenance registry client (vendor API)",
}


def _literal_ua_sites(path: Path) -> list[int]:
    """Line numbers of literal User-Agent sites in one file."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    # Constants inside f-strings are formatting around a DYNAMIC value
    # — the sanctioned profile-flow shape — never literal-site members.
    fstring_parts = {
        id(part)
        for node in ast.walk(tree) if isinstance(node, ast.JoinedStr)
        for part in node.values
    }
    lines: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (isinstance(key, ast.Constant)
                        and isinstance(key.value, str)
                        and key.value.lower() == "user-agent"
                        and isinstance(value, ast.Constant)
                        and isinstance(value.value, (str, bytes))):
                    lines.append(node.lineno)
        elif (isinstance(node, ast.keyword) and node.arg == "user_agent"
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            lines.append(node.value.lineno)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = (node.targets if isinstance(node, ast.Assign)
                       else [node.target])
            if (any(isinstance(t, ast.Name) and "USER_AGENT" in t.id.upper()
                    for t in targets)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)):
                lines.append(node.lineno)
        elif (isinstance(node, ast.Constant)
                and isinstance(node.value, (str, bytes))
                and id(node) not in fstring_parts):
            text = (node.value.decode("latin-1")
                    if isinstance(node.value, bytes) else node.value)
            if _HEADER_LINE.match(text):
                lines.append(node.lineno)
    return sorted(set(lines))


class TestUserAgentLiteralCensus(unittest.TestCase):
    def test_member_set_equals_the_allowlist(self):
        repo = repo_root()
        found: dict[str, list[int]] = {}
        for path in runtime_file_universe(repo):
            lines = _literal_ua_sites(path)
            if lines:
                found[path.relative_to(repo).as_posix()] = lines

        new_sites = {p: ls for p, ls in found.items() if p not in _ALLOWED}
        self.assertFalse(
            new_sites,
            "Literal User-Agent site(s) outside the wire-profile "
            "resolver. Target-facing surfaces must take the UA from "
            "the run's WireProfile (core/run/wire_profile.py); "
            "vendor-API clients may earn a justified allowlist entry "
            f"here instead. New sites: {new_sites}")

        stale = sorted(set(_ALLOWED) - set(found))
        self.assertFalse(
            stale,
            "Allowlist entries with no remaining literal site — remove "
            f"them so the list never rots: {stale}")

    def test_every_exemption_carries_a_justification(self):
        for path, why in _ALLOWED.items():
            self.assertTrue(why and len(why.split()) >= 3, path)

    def test_detector_sees_the_canonical_shapes(self):
        # Self-test on a synthetic tree: each shape is detected, and
        # the sanctioned f-string flow shape is NOT a member.
        import tempfile
        source = (
            'HEADERS = {"User-Agent": "tool/1.0"}\n'
            'client(user_agent="tool/1.0")\n'
            'MY_USER_AGENT = "tool/1.0"\n'
            'line = "User-Agent: tool/1.0"\n'
            'flow = f"User-Agent: {ua}"\n'
            'other = {"Accept": "*/*"}\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.py"
            sample.write_text(source)
            self.assertEqual(_literal_ua_sites(sample), [1, 2, 3, 4])


if __name__ == "__main__":
    unittest.main()
