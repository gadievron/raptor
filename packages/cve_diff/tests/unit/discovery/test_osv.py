from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from cve_diff.discovery.osv import OSVDiscoverer

FIXTURES = Path(__file__).resolve().parent.parent.parent / "fixtures" / "osv"


def _fixture(cve: str) -> dict:
    return json.loads((FIXTURES / f"{cve}.json").read_text())


class TestOSVParsing:
    """Parser tests against minimized OSV commit/range fixtures from api.osv.dev."""

    def test_curl_extracts_fix_and_introduced(self) -> None:
        """
        CVE-2023-38545 is the golden anchor — single range with both `fixed` and
        `introduced` as real commit SHAs.
        """
        result = OSVDiscoverer.parse(_fixture("CVE-2023-38545"))
        assert len(result.tuples) == 1
        tup = result.tuples[0]
        assert tup.repository_url == "https://github.com/curl/curl"
        assert tup.fix_commit == "172e54cda18412da73fd8eb4e444e8a5b371ca59"
        assert tup.introduced == "b8d1366852fd0034374c5de1e4968c7a224f77cc"

    def test_xz_yields_nothing_when_only_last_affected(self) -> None:
        """
        CVE-2024-3094 has no `fixed` event — only `last_affected` and
        `introduced: '0'` markers. The reference OSV parser declines to return
        these; we match that behaviour so the cascade can fall through.
        """
        result = OSVDiscoverer.parse(_fixture("CVE-2024-3094"))
        assert result.tuples == ()

    def test_openssh_extracts_real_fix_commit(self) -> None:
        """CVE-2024-6387 has many ranges; exactly one range carries a real `fixed` event."""
        result = OSVDiscoverer.parse(_fixture("CVE-2024-6387"))
        assert len(result.tuples) >= 1
        fix_commits = {t.fix_commit for t in result.tuples}
        assert "e1f438970e5a337a17070a637c1b9e19697cad09" in fix_commits

    def test_introduced_zero_marker_is_dropped(self) -> None:
        """OSV uses 'introduced: 0' to mean 'from the beginning of history'."""
        result = OSVDiscoverer.parse(_fixture("CVE-2024-6387"))
        for tup in result.tuples:
            assert tup.introduced != "0"


class TestOSVCommitRefPreference:
    """
    When OSV carries *both* a range `fixed` event and a reference `/commit/`
    URL for the same repo, the reference commit should win. Rationale: the
    range `fixed` is typically the release-tag commit (``VERSION: 1.1.12``)
    while the reference ``/commit/...`` is the actual bug-fix commit.
    """

    def test_ref_commit_emitted_before_range_fixed_same_repo(self) -> None:
        vuln = {
            "affected": [{
                "ranges": [{
                    "type": "GIT",
                    "repo": "https://github.com/opencontainers/runc",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "51d5e94601ceffbbd85688df1c928ecccbfa4685"},
                    ],
                }],
            }],
            "references": [
                {"type": "WEB", "url": "https://github.com/opencontainers/runc/commit/02120488a4c0fc487d1ed2867e901eeed7ce8ecf"},
            ],
        }
        result = OSVDiscoverer.parse(vuln)
        fixes = [t.fix_commit for t in result.tuples]
        assert fixes == ["02120488a4c0fc487d1ed2867e901eeed7ce8ecf"]

    def test_range_used_when_no_ref_commit(self) -> None:
        vuln = {
            "affected": [{
                "ranges": [{
                    "type": "GIT",
                    "repo": "https://github.com/curl/curl",
                    "events": [{"fixed": "172e54cda18412da73fd8eb4e444e8a5b371ca59"}],
                }],
            }],
        }
        result = OSVDiscoverer.parse(vuln)
        assert len(result.tuples) == 1
        assert result.tuples[0].fix_commit == "172e54cda18412da73fd8eb4e444e8a5b371ca59"

    def test_ref_and_range_for_different_repos_both_kept(self) -> None:
        vuln = {
            "affected": [{
                "ranges": [{
                    "type": "GIT",
                    "repo": "https://github.com/rapier1/hpn-ssh",
                    "events": [{"fixed": "6518797401f2ea05e4e5cc9e38a26221c7e1f3ca"}],
                }],
            }],
            "references": [
                {"type": "WEB", "url": "https://github.com/openssh/openssh-portable/commit/81c1099d22b81ebfd20a334ce986c4f753b0db29"},
            ],
        }
        result = OSVDiscoverer.parse(vuln)
        repos = {t.repository_url for t in result.tuples}
        assert "https://github.com/rapier1/hpn-ssh" in repos
        assert "https://github.com/openssh/openssh-portable" in repos


class TestKernelShortLinkRefs:
    """
    `kernel.dance/<sha>` and `git.kernel.org/{linus,stable}/c/<sha>` URLs
    appear in OSV FIX/WEB references for kernel CVEs that would otherwise
    have no github-shaped fix link. Both carry mainline SHAs; they map to
    torvalds/linux.
    """

    def test_kernel_dance_url_maps_to_torvalds_linux(self) -> None:
        vuln = {
            "references": [
                {"type": "FIX", "url": "https://kernel.dance/f342de4e2f33e0e39165d8639387aa6c19dff660"},
            ],
        }
        result = OSVDiscoverer.parse(vuln)
        assert len(result.tuples) == 1
        tup = result.tuples[0]
        assert tup.repository_url == "https://github.com/torvalds/linux"
        assert tup.fix_commit == "f342de4e2f33e0e39165d8639387aa6c19dff660"

    def test_git_kernel_org_stable_c_url_maps_to_torvalds_linux(self) -> None:
        vuln = {
            "references": [
                {"type": "WEB", "url": "https://git.kernel.org/stable/c/c60d252949caf9aba537525195edae6bbabc35eb"},
            ],
        }
        result = OSVDiscoverer.parse(vuln)
        assert any(t.repository_url == "https://github.com/torvalds/linux" for t in result.tuples)
        assert any(t.fix_commit == "c60d252949caf9aba537525195edae6bbabc35eb" for t in result.tuples)

    def test_git_kernel_org_linus_c_url_maps_to_torvalds_linux(self) -> None:
        vuln = {
            "references": [
                {"type": "FIX", "url": "https://git.kernel.org/linus/c/abcdef1234567890abcdef1234567890abcdef12"},
            ],
        }
        result = OSVDiscoverer.parse(vuln)
        assert len(result.tuples) == 1
        assert result.tuples[0].repository_url == "https://github.com/torvalds/linux"
        assert result.tuples[0].fix_commit == "abcdef1234567890abcdef1234567890abcdef12"

    def test_kernel_short_link_dedup_within_refs(self) -> None:
        """Two refs that reduce to the same (repo, sha) emit one tuple."""
        sha = "deadbeef1234567890deadbeef1234567890dead"
        vuln = {
            "references": [
                {"type": "WEB", "url": f"https://kernel.dance/{sha}"},
                {"type": "FIX", "url": f"https://git.kernel.org/stable/c/{sha}"},
            ],
        }
        result = OSVDiscoverer.parse(vuln)
        assert len(result.tuples) == 1

    def test_unrelated_url_does_not_produce_kernel_tuple(self) -> None:
        vuln = {
            "references": [
                {"type": "WEB", "url": "https://www.openwall.com/lists/oss-security/2024/04/10/22"},
                {"type": "WEB", "url": "https://example.com/path/abc123def456/more"},
            ],
        }
        result = OSVDiscoverer.parse(vuln)
        assert result.tuples == ()


class TestOSVFetch:
    """Fetch behaviour with injected stub client — no network."""

    def test_fetches_and_parses(self) -> None:
        from packages.osv.parser import parse_record
        stub = MagicMock()
        stub.get_vuln.return_value = parse_record(_fixture("CVE-2023-38545"))
        disc = OSVDiscoverer(client=stub)
        result = disc.fetch("CVE-2023-38545")
        assert result is not None
        assert len(result.tuples) == 1
        stub.get_vuln.assert_called_once_with("CVE-2023-38545")

    def test_404_returns_none(self) -> None:
        stub = MagicMock()
        stub.get_vuln.return_value = None
        disc = OSVDiscoverer(client=stub)
        assert disc.fetch("CVE-2024-9999") is None

    def test_network_error_returns_none(self) -> None:
        stub = MagicMock()
        stub.get_vuln.return_value = None
        disc = OSVDiscoverer(client=stub)
        assert disc.fetch("CVE-2024-9999") is None


class TestNormalizeRepo:
    """``_normalize_repo`` collapses git://, ssh://git@, and bare ``git@``
    SCP-style URLs to ``https://<host>/<path>``."""

    def test_git_at_scp_style_normalises(self) -> None:
        out = OSVDiscoverer._normalize_repo("git@github.com:owner/repo")
        assert out == "https://github.com/owner/repo"

    def test_git_at_scp_style_with_dot_git_suffix(self) -> None:
        out = OSVDiscoverer._normalize_repo("git@github.com:owner/repo.git")
        assert out == "https://github.com/owner/repo"

    def test_git_at_scp_style_gitlab(self) -> None:
        out = OSVDiscoverer._normalize_repo(
            "git@gitlab.com:group/subgroup/repo.git",
        )
        assert out == "https://gitlab.com/group/subgroup/repo"

    def test_git_protocol_normalises(self) -> None:
        out = OSVDiscoverer._normalize_repo("git://github.com/owner/repo.git")
        assert out == "https://github.com/owner/repo"

    def test_ssh_git_at_normalises(self) -> None:
        out = OSVDiscoverer._normalize_repo(
            "ssh://git@github.com/owner/repo.git",
        )
        assert out == "https://github.com/owner/repo"

    def test_https_passthrough(self) -> None:
        out = OSVDiscoverer._normalize_repo("https://github.com/owner/repo")
        assert out == "https://github.com/owner/repo"

    def test_empty_returns_empty(self) -> None:
        assert OSVDiscoverer._normalize_repo("") == ""


@pytest.mark.integration
class TestOSVLive:
    """Live OSV hit — marked `integration`, skipped by default."""

    def test_live_curl(self) -> None:
        from core.testing.live_network import direct_egress_skip_reason
        reason = direct_egress_skip_reason("api.osv.dev")
        if reason:
            pytest.skip(reason)
        result = OSVDiscoverer().fetch("CVE-2023-38545")
        assert result is not None
        assert any(t.repository_url == "https://github.com/curl/curl" for t in result.tuples)


class TestNormalizeRepoRejectsAuthorityGames:
    """Userinfo / port / fragment rejection must inspect the netloc —
    ``parts.hostname`` never contains ``@`` or ``:`` (urlsplit strips
    them first), so a hostname-based check was dead code and shapes
    like ``github.com@evil.com`` sailed through to confuse downstream
    substring host checks."""

    def test_userinfo_via_double_at_rejected(self) -> None:
        assert OSVDiscoverer._normalize_repo(
            "ssh://git@github.com@evil.com/owner/repo") == ""

    def test_userinfo_with_password_rejected(self) -> None:
        assert OSVDiscoverer._normalize_repo(
            "https://user:pass@evil.com/x") == ""

    def test_explicit_port_rejected(self) -> None:
        assert OSVDiscoverer._normalize_repo("git://evil.com:9418/x") == ""

    def test_invalid_port_rejected(self) -> None:
        assert OSVDiscoverer._normalize_repo("https://evil.com:99x99/x") == ""

    def test_fragment_rejected(self) -> None:
        assert OSVDiscoverer._normalize_repo(
            "https://github.com/owner/repo#frag") == ""

    def test_control_bytes_rejected(self) -> None:
        assert OSVDiscoverer._normalize_repo(
            "https://github.com/owner/repo\r\nX: y") == ""

    def test_plain_https_still_accepted(self) -> None:
        assert OSVDiscoverer._normalize_repo(
            "https://github.com/owner/repo",
        ) == "https://github.com/owner/repo"

    def test_scp_style_still_accepted(self) -> None:
        assert OSVDiscoverer._normalize_repo(
            "git@github.com:owner/repo.git",
        ) == "https://github.com/owner/repo"


def test_normalize_repo_rejects_query_strings() -> None:
    """The docstring promises query-bearing URLs are rejected; the check
    was missing while fragment/userinfo/port were enforced — the exact
    smuggling shape the docstring's own worked example describes."""
    assert OSVDiscoverer._normalize_repo(
        "https://github.com/owner/repo?token=steal&x=1"
    ) == ""
    assert OSVDiscoverer._normalize_repo("git@github.com:owner/repo?a=b") == ""


def test_normalize_repo_query_free_urls_still_pass() -> None:
    assert OSVDiscoverer._normalize_repo(
        "git@github.com:owner/repo"
    ) == "https://github.com/owner/repo"
