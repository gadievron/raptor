"""Hardened nuclei external-validator runner (no network, sandbox mocked)."""

from __future__ import annotations

import packages.web.external_validators as _mock_consumer_shutil
from core.testing.module_bindings import patch_module_attribute


import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.sandbox._capture import record_truncation
from packages.web.execution_policy import WebExecutionPolicy
from packages.web.external_validators import (
    ExternalValidatorRunner,
    NucleiConfig,
)
from packages.web.models import WebFinding


def _finding(url: str, vuln_type: str = "sqli", **overrides) -> WebFinding:
    kwargs = dict(
        id=f"WEB-{abs(hash(url)) % 10000:04d}",
        title="t",
        severity="high",
        confidence="medium",
        status="needs_review",
        url=url,
        evidence="e",
        description="d",
        recommendation="r",
        vuln_type=vuln_type,
        asvs_category="V5",
        check_id="V5.2.1",
        target_url=url,
    )
    kwargs.update(overrides)
    return WebFinding(**kwargs)


def _runner(tmp_path: Path, templates: Path | None, **config_kwargs):
    policy = WebExecutionPolicy.for_target("https://example.test")
    return ExternalValidatorRunner(
        base_url="https://example.test",
        out_dir=tmp_path,
        policy=policy,
        nuclei_config=NucleiConfig(templates_dir=templates, **config_kwargs),
    )


@pytest.fixture()
def templates_dir(tmp_path: Path) -> Path:
    d = tmp_path / "pinned-templates"
    d.mkdir()
    (d / "sqli.yaml").write_text("id: x\n", encoding="utf-8")
    return d


def test_missing_binary_reports_unavailable(tmp_path, templates_dir, monkeypatch):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: None)
    results = _runner(tmp_path, templates_dir).run(
        [_finding("https://example.test/a")], ["nuclei"]
    )
    assert results == [
        {
            "tool": "nuclei",
            "status": "unavailable",
            "reason": "nuclei binary not found on PATH",
        }
    ]


def test_missing_pinned_templates_refuses_to_run(tmp_path, monkeypatch):
    """No pinned templates dir means no run — nuclei must never fall back
    to fetched or auto-updated templates."""
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    called = []
    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked",
        lambda *a, **k: called.append(1),
    )

    results = _runner(tmp_path, None).run(
        [_finding("https://example.test/a")], ["nuclei"]
    )

    assert results[0]["status"] == "unavailable"
    assert "pinned" in results[0]["reason"]
    assert not called


def test_batch_invocation_shape_and_scope(tmp_path, templates_dir, monkeypatch):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    seen: dict = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = list(cmd)
        seen["kwargs"] = kwargs
        seen["targets"] = Path(cmd[cmd.index("-l") + 1]).read_text(encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )

    findings = [
        _finding("https://example.test/a", "sqli"),
        _finding("https://example.test/b", "xss"),
        _finding("https://example.test/a", "ssti"),  # same target, extra tag
    ]
    results = _runner(tmp_path, templates_dir).run(findings, ["nuclei"])

    cmd = seen["cmd"]
    # One batch over both unique targets.
    assert seen["targets"].splitlines() == [
        "https://example.test/a",
        "https://example.test/b",
    ]
    # Supply-chain / posture hard defaults.
    assert "-duc" in cmd
    assert "-ni" in cmd
    assert "-dut" not in cmd  # pinned dir is the provenance gate
    assert cmd[cmd.index("-t") + 1] == str(templates_dir.resolve())
    assert cmd[cmd.index("-rl") + 1] == "50"
    # Tags: union of the findings' classes, sorted.
    assert cmd[cmd.index("-tags") + 1] == "sqli,ssti,xss"
    # Public target: local-network pivots restricted.
    assert "-lna" in cmd
    # Sandbox scope: proxy pinned to the target host; templates readable.
    assert seen["kwargs"]["proxy_hosts"] == ["example.test"]
    assert str(templates_dir.resolve()) in seen["kwargs"]["readable_paths"]
    assert seen["kwargs"]["caller_label"] == "web-validator-nuclei"
    # Both targets get explicit no_match records — silence is not data.
    assert {r["status"] for r in results} == {"no_match"}
    assert all("not a refutation" in r["note"] for r in results)


def test_batch_binds_anonymous_workspace_and_harvests_transcripts(
    tmp_path, templates_dir, monkeypatch
):
    """The child's OS-level write grant must be a throwaway scratch dir
    whose path carries no run/project marker — the mountinfo root field
    of the writable bind, the fake-HOME path, and any run_dir-pathed
    readable_paths file grant all re-leak their source path to the
    sandboxed child, which talks to live, possibly hostile targets. The
    transcript store is harvested into the durable run dir (scrubbed at
    rest) and the workspace is gone when the batch returns."""
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    out_dir = tmp_path / "scan-acme-webapp-20260101"
    out_dir.mkdir()
    token = "tok-" + "a" * 32
    seen: dict = {}

    def fake_run(cmd, **kwargs):
        seen["kwargs"] = kwargs
        seen["targets_path"] = Path(cmd[cmd.index("-l") + 1])
        store = Path(cmd[cmd.index("-srd") + 1])
        host_dir = store / "example.test"
        host_dir.mkdir(parents=True)
        (host_dir / "req1.txt").write_text(
            f"GET /a HTTP/1.1\nAuthorization: Bearer {token}\n\n",
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )

    _runner(out_dir, templates_dir).run(
        [_finding("https://example.test/a")], ["nuclei"]
    )

    run_dir = out_dir / "external-validators"
    bound = Path(seen["kwargs"]["output"])
    # The write grant lies outside the run dir and carries no trace of
    # the run-marker name.
    assert not bound.is_relative_to(out_dir)
    assert "scan-acme-webapp-20260101" not in str(bound)
    # ...and no framework or session marker either: the workspace is
    # minted outside the branded raptor-<euid> temp family under the
    # neutral `.ws-` name, so the mountinfo root field cannot even
    # fingerprint RAPTOR.
    assert bound.name.startswith(".ws-")
    assert not any(p == f"raptor-{os.geteuid()}" or p.startswith("session-")
                   for p in bound.parts)
    # The egress audit stream routes parent-side to the durable home,
    # and --audit evidence (audit JSONL, degraded marker, floor-refusal
    # records — default home `audit_run_dir or output`) must not die
    # with the workspace either.
    assert seen["kwargs"]["events_output"] == str(run_dir)
    assert seen["kwargs"]["audit_run_dir"] == str(run_dir)
    # Staged child inputs live inside the workspace, not behind a
    # run_dir-pathed readable_paths grant.
    assert seen["targets_path"].is_relative_to(bound)
    assert seen["kwargs"]["readable_paths"] == [str(templates_dir.resolve())]
    # The workspace was torn down with the run...
    assert not bound.exists()
    # ...after the transcript store was harvested to its stable home,
    # scrubbed at rest.
    harvested = run_dir / "nuclei-responses" / "example.test" / "req1.txt"
    assert harvested.is_file()
    assert harvested.stat().st_mode & 0o777 == 0o600
    text = harvested.read_text(encoding="utf-8")
    assert token not in text
    assert "Bearer [REDACTED]" in text


def test_loopback_target_skips_lna(tmp_path, templates_dir, monkeypatch):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    seen: dict = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = list(cmd)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )
    policy = WebExecutionPolicy.for_target("https://127.0.0.1")
    runner = ExternalValidatorRunner(
        base_url="https://127.0.0.1",
        out_dir=tmp_path,
        policy=policy,
        nuclei_config=NucleiConfig(templates_dir=templates_dir),
    )

    runner.run([_finding("https://127.0.0.1/a")], ["nuclei"])

    assert "-lna" not in seen["cmd"]


def test_policy_denied_target_is_recorded_and_excluded(
    tmp_path, templates_dir, monkeypatch
):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    seen: dict = {}

    def fake_run(cmd, **kwargs):
        seen["targets"] = Path(cmd[cmd.index("-l") + 1]).read_text(encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )

    results = _runner(tmp_path, templates_dir).run(
        [
            _finding("https://example.test/ok"),
            _finding("https://evil.test/out-of-scope"),
        ],
        ["nuclei"],
    )

    denied = [r for r in results if r["status"] == "denied"]
    assert len(denied) == 1
    assert "outside scope receipt" in denied[0]["reason"]
    assert "evil.test" not in seen["targets"]


def test_credential_headers_ride_a_private_file_not_argv(
    tmp_path, templates_dir, monkeypatch
):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    seen: dict = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = list(cmd)
        header_path = Path(cmd[cmd.index("-H") + 1])
        seen["mode"] = header_path.stat().st_mode & 0o777
        seen["content"] = header_path.read_text(encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )

    secret = "Authorization: Bearer nuclei-secret-42"
    _runner(tmp_path, templates_dir, headers=(secret,)).run(
        [_finding("https://example.test/a")], ["nuclei"]
    )

    assert secret not in " ".join(seen["cmd"])
    assert seen["mode"] == 0o600
    assert secret in seen["content"]
    # The header file must not outlive the run.
    assert not (tmp_path / "external-validators" / "nuclei-headers.txt").exists()


def test_reveal_secrets_harvests_headers_file_to_run_dir(
    tmp_path, templates_dir, monkeypatch
):
    """Pre-conversion, reveal_secrets suppressed the headers-file unlink
    and left it in the run dir for debugging; post-conversion the
    workspace teardown destroys the staged copy, so the keep-on-reveal
    contract is met by harvesting it out first — same path, 0600."""
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')

    def fake_run(cmd, **kwargs):
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )

    secret = "Authorization: Bearer nuclei-secret-42"
    runner = ExternalValidatorRunner(
        base_url="https://example.test",
        out_dir=tmp_path,
        policy=WebExecutionPolicy.for_target("https://example.test"),
        reveal_secrets=True,
        nuclei_config=NucleiConfig(templates_dir=templates_dir,
                                   headers=(secret,)),
    )
    runner.run([_finding("https://example.test/a")], ["nuclei"])

    kept = tmp_path / "external-validators" / "nuclei-headers.txt"
    assert kept.is_file()
    assert secret in kept.read_text(encoding="utf-8")
    assert kept.stat().st_mode & 0o777 == 0o600


def test_jsonl_matches_attributed_per_target(tmp_path, templates_dir, monkeypatch):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    stdout = "\n".join(
        [
            json.dumps(
                {
                    "template-id": "sqli-error",
                    "info": {"name": "SQL error", "severity": "high"},
                    "matched-at": "https://example.test/a?q=1",
                    "extracted-results": ["boom"],
                    "curl-command": "curl https://example.test/a",
                }
            ),
            "not-json",
        ]
    )

    def fake_run(cmd, **kwargs):
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )

    results = _runner(tmp_path, templates_dir).run(
        [
            _finding("https://example.test/a"),
            _finding("https://example.test/b"),
        ],
        ["nuclei"],
    )

    by_url = {r["target_url"]: r for r in results}
    assert by_url["https://example.test/a"]["status"] == "matched"
    assert (
        by_url["https://example.test/a"]["matches"][0]["template_id"] == "sqli-error"
    )
    assert by_url["https://example.test/b"]["status"] == "no_match"
    # Raw JSONL is kept as an artifact.
    assert (tmp_path / "external-validators" / "nuclei-results.jsonl").exists()


def test_backstop_timeout_keeps_partial_output(tmp_path, templates_dir, monkeypatch):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    partial = json.dumps(
        {
            "template-id": "xss-probe",
            "info": {"name": "x", "severity": "medium"},
            "matched-at": "https://example.test/a",
        }
    )

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=cmd, timeout=kwargs["timeout"], output=partial, stderr=b"late"
        )

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )

    results = _runner(tmp_path, templates_dir).run(
        [_finding("https://example.test/a")], ["nuclei"]
    )

    assert results[0]["status"] == "matched"
    assert results[0]["run"]["timed_out"] is True


@pytest.mark.parametrize("cut", [True, False])
@pytest.mark.parametrize("timed_out", [True, False])
def test_output_that_is_cut_short_is_no_clean_result(
    tmp_path, templates_dir, monkeypatch, cut, timed_out,
):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    match = json.dumps({
        "template-id": "sqli-error",
        "info": {"name": "x", "severity": "high"},
        "matched-at": "https://example.test/a",
    })

    def fake_run(cmd, **_kwargs):
        done = subprocess.CompletedProcess(cmd, 0, match + "\n", "")
        if timed_out:
            done = subprocess.TimeoutExpired(cmd, 1, output=match + "\n")
        if cut:
            record_truncation(done, stdout=True)
        if timed_out:
            raise done
        return done

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )
    results = _runner(tmp_path, templates_dir).run(
        [_finding("https://example.test/a"), _finding("https://example.test/b")],
        ["nuclei"],
    )
    by_url = {row["target_url"]: row for row in results}
    found = by_url["https://example.test/a"]
    other = by_url["https://example.test/b"]
    assert found["status"] == "matched"
    assert found["matches"][0]["template_id"] == "sqli-error"
    assert other["status"] == ("incomplete" if cut or timed_out else "no_match")
    assert found.get("reason") == other.get("reason")
    if cut:
        assert "--nuclei-severity" in other["reason"]
    elif timed_out:
        assert "time limit" in other["reason"]
    else:
        assert "reason" not in other


@pytest.mark.parametrize("empty", [False, True])
def test_run_without_a_template_says_why(tmp_path, templates_dir, monkeypatch, empty):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    if empty:
        (templates_dir / "sqli.yaml").unlink()

    def fake_run(cmd, **_kwargs):
        return subprocess.CompletedProcess(
            cmd, 1, "", "[FTL] Could not run nuclei: no templates provided for scan\n")

    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked", fake_run
    )
    [row] = _runner(tmp_path, templates_dir, severity="low").run(
        [_finding("https://example.test/a")], ["nuclei"])
    assert row["status"] == "incomplete"
    assert str(templates_dir) in row["reason"]
    assert "--nuclei-templates" in row["reason"]
    assert ("no nuclei template in" in row["reason"]) is empty
    assert ("severity low" in row["reason"]) is not empty


def test_non_external_adapter_is_skipped(tmp_path, templates_dir):
    results = _runner(tmp_path, templates_dir).run(
        [_finding("https://example.test/a")], ["raptor-web-oracle"]
    )

    assert results[0]["status"] == "skipped"


def test_denied_target_yields_one_row_across_many_findings(
    tmp_path, templates_dir, monkeypatch,
):
    patch_module_attribute(monkeypatch, _mock_consumer_shutil, 'shutil', 'which', lambda _b: '/usr/bin/nuclei')
    monkeypatch.setattr(
        "packages.web.external_validators.run_untrusted_networked",
        lambda cmd, **kwargs: SimpleNamespace(
            returncode=0, stdout="", stderr="",
        ),
    )

    results = _runner(tmp_path, templates_dir).run(
        [
            _finding("https://evil.test/a", vuln_type="sqli"),
            _finding("https://evil.test/a", vuln_type="xss"),
            _finding("https://evil.test/a", vuln_type="ssrf"),
        ],
        ["nuclei"],
    )

    denied = [r for r in results if r["status"] == "denied"]
    assert len(denied) == 1


def test_bare_host_port_matched_at_attributes_to_its_target():
    targets = {"http://127.0.0.1:8080/app": []}
    owner = ExternalValidatorRunner._attribute_target(
        None, "127.0.0.1:8080", targets,
    )
    # urlparse reads bare host:port as scheme "127.0.0.1" with no
    # hostname; the attribution must still find the batch target so
    # the match lands on its row instead of only in the raw jsonl.
    assert owner == "http://127.0.0.1:8080/app"


def test_attribution_respects_port_boundary():
    # Bare startswith attributed the :8080 match to batch sibling
    # http://example.com (dict order), reporting the wrong target
    # "matched" and the actually-matched one "no_match".
    targets = {"http://example.com": [], "http://example.com:8080": []}
    owner = ExternalValidatorRunner._attribute_target(
        None, "http://example.com:8080/login", targets,
    )
    assert owner == "http://example.com:8080"


def test_attribution_respects_path_segment_boundary():
    targets = {"http://host/app": [], "http://host/apple": []}
    owner = ExternalValidatorRunner._attribute_target(
        None, "http://host/apple/x", targets,
    )
    assert owner == "http://host/apple"
    # Both directions: the shorter target still owns its own matches.
    owner = ExternalValidatorRunner._attribute_target(
        None, "http://host/app/x", targets,
    )
    assert owner == "http://host/app"


def test_attribution_mismatched_port_falls_back_to_host():
    # http://h:80 must not swallow http://h:8080's match mid-digits;
    # with no port-exact batch target the host fallback owns it.
    targets = {"http://host:80/a": [], "http://host:8081/b": []}
    owner = ExternalValidatorRunner._attribute_target(
        None, "http://host:8080/x", targets,
    )
    assert owner in targets  # host fallback, never a mid-port prefix
    owner_exact = ExternalValidatorRunner._attribute_target(
        None, "http://host:8081/b/x", targets,
    )
    assert owner_exact == "http://host:8081/b"
