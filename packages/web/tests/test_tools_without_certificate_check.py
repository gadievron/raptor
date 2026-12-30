"""Only a part that checks the certificate of an https target gets the user's credentials."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("bs4")
pytest.importorskip("requests")

import packages.web.external_validators as validators_mod  # noqa: E402
import packages.web.ffuf as ffuf_mod  # noqa: E402
import packages.web.scanner as scanner_mod  # noqa: E402
from packages.web.discovery import DiscoveryResult  # noqa: E402
from packages.web.ffuf import FfufConfig  # noqa: E402
from packages.web.models import WebFinding  # noqa: E402
from packages.web.outside_tools import credentials_withheld, sends_unchecked  # noqa: E402

TOKEN, ORIGIN = "dummy-token", "a" * 64
CHECKED = ("https://target.example", True)
NOT_CHECKED = [("https://target.example", False), ("http://target.example", True)]


@pytest.fixture
def scanner(tmp_path):
    def make(url, verify_ssl, **options):
        made = scanner_mod.WebScanner(url, None, tmp_path / "out", verify_ssl=verify_ssl, origin_verify=ORIGIN, **options)
        made.session = SimpleNamespace(authenticated=True, mode="bearer", token=TOKEN)
        return made
    return make


@pytest.fixture
def program(tmp_path):
    path = tmp_path / "tool"
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return path


def _reasons(scanner):
    return [(row["phase"], row["reason"]) for row in scanner._phases_logged_out]


@pytest.mark.parametrize("url, verify_ssl", [CHECKED, *NOT_CHECKED])
def test_discovery_with_ffuf(tmp_path, monkeypatch, scanner, url, verify_ssl):
    given = []
    monkeypatch.setattr(ffuf_mod.FfufRunner, "run", lambda _self, config: given.append(config) or {"results": []})
    config = FfufConfig(wordlist=tmp_path / "words", filter_size=0)
    made = scanner(url, verify_ssl, ffuf_config=config)
    # A plain target stands for the one that ffuf reaches in a real scan.
    monkeypatch.setattr(scanner_mod, "left_out_reason", lambda *_args, **_options: None)
    made._phase_external_discovery(DiscoveryResult())
    sent = " ".join((*given[0].headers, *given[0].cookies))
    if (url, verify_ssl) == CHECKED:
        assert TOKEN not in sent and ORIGIN not in sent
        assert _reasons(made) == [("external_discovery", "ffuf ran without login and X-Origin-Verify, "
                                   "because it does not check the certificate of the target")]
    else:
        assert TOKEN in sent and ORIGIN in sent and _reasons(made) == []


def test_what_the_user_names_for_ffuf_is_sent(tmp_path, monkeypatch, scanner):
    given = []
    monkeypatch.setattr(ffuf_mod.FfufRunner, "run", lambda _self, config: given.append(config) or {"results": []})
    made = scanner(*CHECKED, ffuf_config=FfufConfig(wordlist=tmp_path / "words", filter_size=0, cookies=("a=b",)))
    made._phase_external_discovery(DiscoveryResult())
    assert (given[0].headers, given[0].cookies) == ((), ("a=b",))
    assert _reasons(made) == [("external_discovery", "ffuf ran without X-Origin-Verify, "
                               "because it does not check the certificate of the target")]


@pytest.mark.parametrize("url, verify_ssl", [CHECKED, *NOT_CHECKED])
def test_the_api_sweep(tmp_path, monkeypatch, scanner, url, verify_ssl):
    given = []
    monkeypatch.setattr(ffuf_mod.FfufRunner, "run", lambda _self, config: given.append(config) or {"results": []})
    monkeypatch.setattr(scanner_mod, "left_out_reason", lambda *_args, **_options: None)
    monkeypatch.setattr("packages.web.api_testing.build_raw_request", lambda *_args: "POST / HTTP/1.1\r\n\r\nFUZZ")
    made = scanner(url, verify_ssl, ffuf_api_wordlist=tmp_path / "words")
    operation = SimpleNamespace(url=f"{url}/a", body_template={"a": "b"}, string_body_fields=["a"])
    made._api_scale_sweep([operation, operation], lambda *_args: None)
    held_back = (url, verify_ssl) == CHECKED
    assert [any(TOKEN in header for header in config.headers) for config in given] == [not held_back] * 2
    assert [phase for phase, _reason in _reasons(made)] == ["api_sweep"] * held_back


@pytest.mark.parametrize("url, verify_ssl, reason", [
    (*CHECKED, "nuclei ran without login and X-Origin-Verify, because it does not check the certificate of the target"),
    (*NOT_CHECKED[0], "nuclei ran without login, because RAPTOR passes no login on to it")])
def test_nuclei_and_its_matches(tmp_path, monkeypatch, scanner, program, url, verify_ssl, reason):
    sent = []

    def run(command, **_options):
        sent.append("".join(Path(command[command.index("-H") + 1]).read_text() if "-H" in command else ""))
        row = {"template-id": "t", "matched-at": f"{url}/a", "info": {"name": "n", "severity": "high"}}
        return SimpleNamespace(returncode=0, stdout=json.dumps(row) + "\n", stderr="", sandbox_info={})

    monkeypatch.setattr(validators_mod, "run_untrusted_networked", run)
    made = scanner(url, verify_ssl, external_validators=["nuclei"], nuclei_config=validators_mod.NucleiConfig(
        binary=str(program), templates_dir=tmp_path))
    made._phase_external_validation([WebFinding(
        id="WEB-0001", title="t", severity="high", confidence="medium", status="needs_review", url=f"{url}/a",
        target_url=f"{url}/a", evidence="e", description="d", recommendation="r", vuln_type="sqli",
        asvs_category="V5", check_id="V5.2.1")])
    assert TOKEN not in sent[0] and (ORIGIN in sent[0]) is (not verify_ssl)
    assert _reasons(made) == [("external_validation", reason)]
    row = made._external_validation_results[0]
    assert (row["status"], row["certificate_checked"]) == ("matched", False)
    report = {"phases_logged_out": made._phases_logged_out, "external_tools": {"validators": [row]}}
    assert scanner_mod._unchecked_connection_notes(report) == [
        f"Logged out: external_validation: {reason}",
        "1 match(es) of nuclei came over a connection without a certificate check"]


def test_a_tool_that_did_not_run_is_not_named_as_logged_out(tmp_path, scanner):
    made = scanner(*CHECKED, external_validators=["nuclei"], nuclei_config=validators_mod.NucleiConfig(
        binary=str(tmp_path / "missing")))
    made._phase_external_validation([])
    assert _reasons(made) == []


def test_nothing_is_said_when_nothing_was_held_back():
    assert credentials_withheld("ffuf", given=False, login=False, origin_verify=False) is None


@pytest.mark.parametrize("verify_ssl", [True, False])
def test_the_browser_checks_certificates_like_the_scan(monkeypatch, scanner, verify_ssl):
    pytest.importorskip("packages.web.browser")
    made = scanner("https://target.example", verify_ssl)
    monkeypatch.setattr(made.client, "checked_addresses", lambda _url: ("203.0.113.9",))
    assert made._browser_engine()._verify_certificates is verify_ssl


@pytest.mark.parametrize("given", [{"headers": ("X-Key: k",)}, {"cookies": ("a=b",)}, {"request_file": "request.txt"}])
def test_values_for_ffuf_itself_are_announced(given):
    config = SimpleNamespace(**{"headers": (), "cookies": (), "request_file": None, **given})
    assert "cannot check the certificate" in sends_unchecked(config, "https://target.example", checked=True)
    for url, checked in (*NOT_CHECKED, ("https://target.example:8443", True)):  # ffuf is left out for the last one
        assert sends_unchecked(config, url, checked=checked) is None


def test_nothing_is_announced_without_such_values():
    config = SimpleNamespace(headers=(), cookies=(), request_file=None)
    for nothing in (None, config):
        assert sends_unchecked(nothing, "https://target.example", checked=True) is None
