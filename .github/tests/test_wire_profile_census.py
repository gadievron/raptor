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

import pytest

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
    fstring_parts: set[int] = set()
    lines: list[int] = []
    # ast.walk visits each JoinedStr before its constant children, so one
    # traversal can record formatting fragments before inspecting them.
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            fstring_parts.update(id(part) for part in node.values)
            continue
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


# Marker census (packages/web only — the roots where probe values are
# built): a "marker" is a whitespace-free string literal carrying the
# product stem, the shape every retired scanner signature shared
# ("raptor-baseline", "raptorcanary", "__raptor_hits", ...). Probe
# VALUES must flow through WireProfile.mint(); the tokens that remain
# are non-wire (tool ids in reports, env-var names, artifact
# scaffolding) and each earns a justified entry. Prose mentions carry
# whitespace and are structurally out of scope.
_MARKER_STEM = re.compile(r"(?i)raptor")

# path (repo-relative, posix) → {literal → justification}.
_ALLOWED_MARKERS: dict[str, dict[str, str]] = {
    "packages/web/_browser_sandbox.py": {
        "raptor-web-browser-":
            "local tempdir prefix for the browser profile — filesystem "
            "name, never sent",
    },
    "packages/web/access_control.py": {
        "raptor-http":
            "tool-approval id in the execution-policy ledger (report "
            "plumbing, not wire bytes)",
    },
    "packages/web/api_testing.py": {
        "__RAPTOR_SWEEP_POSITION__":
            "internal raw-request placeholder, substituted with the "
            "real payload BEFORE the bytes reach the wire",
    },
    "packages/web/attempts.py": {
        "raptor-web":
            "producing_model stamp on attempt records (report plumbing)",
    },
    "packages/web/browser.py": {
        "RAPTOR_WEB_BROWSER_EXECUTABLE":
            "environment variable name (operator-side configuration)",
    },
    "packages/web/client.py": {
        "RAPTOR_NAT64_PREFIXES":
            "environment variable name (operator-side configuration)",
        "raptor-http":
            "tool-approval id in the execution-policy ledger",
    },
    "packages/web/internal_target.py": {
        "raptor":
            "name of the launcher in the command shown to the user",
        "RAPTOR_WEB_INTERNAL_TARGETS":
            "environment variable name (operator-side configuration)",
    },
    "packages/web/poc.py": {
        ",raptor-replay":
            "tag inside a GENERATED nuclei-template artifact — PoC "
            "scaffolding the operator reviews and runs, never scan "
            "traffic",
    },
    "packages/web/scanner.py": {
        "RAPTOR_DIR":
            "environment variable name (launcher contract)",
        "RAPTOR_ORIGIN_VERIFY_FILE":
            "environment variable name (operator-side configuration)",
        "RAPTOR_WEB_REQUIRED_HOSTS":
            "environment variable name (operator-side configuration)",
        "raptor-http":
            "tool-approval id in the execution-policy ledger",
        "raptor-crawler":
            "tool-approval id in the execution-policy ledger",
        "raptor-web-oracle":
            "tool-approval id in the execution-policy ledger",
        "raptor-web-checks":
            "tool-approval id in the execution-policy ledger",
    },
    "packages/web/tool_adapters.py": {
        "raptor-http": "tool adapter id (report/approval plumbing)",
        "raptor-crawler": "tool adapter id (report/approval plumbing)",
        "raptor-web-oracle": "tool adapter id (report/approval plumbing)",
    },
    "packages/web/verified_outcomes.py": {
        "raptor-web":
            "produced_by stamp on VerifiedOutcome records (report "
            "plumbing)",
    },
}


def _marker_literals(path: Path) -> dict[str, list[int]]:
    """Whitespace-free product-stem string literals in one file."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return {}
    found: dict[str, list[int]] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant)
                and isinstance(node.value, (str, bytes))):
            continue
        text = (node.value.decode("latin-1")
                if isinstance(node.value, bytes) else node.value)
        # f-string constant parts stay IN scope here (unlike the UA
        # census): historical markers were built exactly that way.
        if text and _MARKER_STEM.search(text) and not re.search(r"\s", text):
            found.setdefault(text, []).append(node.lineno)
    return found


class TestUserAgentLiteralCensus(unittest.TestCase):
    @pytest.mark.slow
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
            'split = {"Us" "er-Agent": "tool/1.0"}\n'
            'escaped = {"Us\\u0065r-Agent": "tool/1.0"}\n'
            'nested = f"{f\"User-Agent: {ua}\"}"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.py"
            sample.write_text(source)
            self.assertEqual(_literal_ua_sites(sample), [1, 2, 3, 4, 7, 8])


class TestMarkerLiteralCensus(unittest.TestCase):
    def _found(self) -> dict[str, dict[str, list[int]]]:
        repo = repo_root()
        found: dict[str, dict[str, list[int]]] = {}
        for path in runtime_file_universe(repo):
            rel = path.relative_to(repo).as_posix()
            if not rel.startswith("packages/web/"):
                continue
            literals = _marker_literals(path)
            if literals:
                found[rel] = literals
        return found

    def test_member_set_equals_the_allowlist(self):
        found = self._found()
        new_sites = {
            path: {lit: lines for lit, lines in literals.items()
                   if lit not in _ALLOWED_MARKERS.get(path, {})}
            for path, literals in found.items()
        }
        new_sites = {p: d for p, d in new_sites.items() if d}
        self.assertFalse(
            new_sites,
            "Marker-shaped literal(s) in web runtime source. Probe "
            "values must be minted from the run's WireProfile "
            "(core/run/wire_profile.py mint()) — a fixed token is a "
            "scanner signature. Non-wire tokens (tool ids, env names, "
            f"artifact scaffolding) earn a justified entry: {new_sites}")

        stale = {
            path: sorted(set(allowed) - set(found.get(path, {})))
            for path, allowed in _ALLOWED_MARKERS.items()
        }
        stale = {p: lits for p, lits in stale.items() if lits}
        self.assertFalse(
            stale,
            "Marker-allowlist entries with no remaining literal — "
            f"remove them so the list never rots: {stale}")

    def test_every_exemption_carries_a_justification(self):
        for path, literals in _ALLOWED_MARKERS.items():
            for literal, why in literals.items():
                self.assertTrue(why and len(why.split()) >= 3,
                                f"{path}: {literal}")

    def test_detector_sees_the_retired_marker_shapes(self):
        # Self-test on a synthetic tree: every retired marker shape is
        # a member; prose mentions and minted flows are not.
        import tempfile
        source = (
            '_SENTINEL = "__raptor_pp_probe_value_8472"\n'
            'BASELINE = "raptor-baseline"\n'
            'canary = f"raptorcanary{nonce}"\n'
            'host = "raptor-attacker.example.com"\n'
            'raw = b"raptorcb"\n'
            'prose = "No-match is not a refutation of RAPTOR oracle."\n'
            'minted = profile.mint("bare")\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.py"
            sample.write_text(source)
            members = _marker_literals(sample)
        self.assertEqual(
            sorted(members),
            ["__raptor_pp_probe_value_8472", "raptor-attacker.example.com",
             "raptor-baseline", "raptorcanary", "raptorcb"])


if __name__ == "__main__":
    unittest.main()
