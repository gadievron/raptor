"""The signed function list is built before the first package manager runs."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from core.inventory import checklist_frame_mac
from core.json import JsonCache
from packages.sca import reachability, transitive
from packages.sca.osv import OSV_QUERY_BATCH_URL
from packages.sca.pipeline import RunOptions, run_sca
from packages.sca.tests.test_pipeline import StubHttp

RECORD = {
    "id": "GHSA-fake", "modified": "2024-01-01T00:00:00Z", "summary": "x",
    "affected": [{"package": {"ecosystem": "PyPI", "name": "vuln-pkg"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [
                      {"introduced": "0"}, {"fixed": "2.0"}]}],
                  "ecosystem_specific": {"imports": [
                      {"path": "vuln_pkg", "symbols": ["do_thing"]}]}}],
}


class Http(StubHttp):
    def post_json(self, url, body, timeout=30):
        assert url == OSV_QUERY_BATCH_URL
        return {"results": [{"vulns": [{"id": "GHSA-fake"}]} for _ in body["queries"]]}

    def get_json(self, url, timeout=30):
        if url.endswith("GHSA-fake"):
            return RECORD
        return {"vulnerabilities": []} if "cisa.gov" in url else {"data": []}


@pytest.fixture
def scan(tmp_path, monkeypatch):
    events = []
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "requirements.txt").write_text("vuln-pkg==1.0.0\n")
    monkeypatch.setattr(
        transitive, "expand_missing_transitives",
        lambda *_a, **_k: (events.append("package managers"), ([], []))[1])

    def run(built, **options):
        monkeypatch.setattr(
            reachability, "build_shared_inventory",
            lambda _target: (events.append("list"), built)[1])
        run_sca(tmp_path / "repo", tmp_path / "out", RunOptions(
            **{"enable_transitive_expansion": True, "enable_llm_review": False,
               "enable_triage": False, **options}),
            http=Http(), cache=JsonCache(root=tmp_path / "cache"))
        return events
    return run


@pytest.mark.parametrize("built", [{"files": []}, None], ids=["built", "failed"])
def test_list_is_built_once_and_first(scan, built):
    assert scan(built) == ["list", "package managers"]


def test_no_list_without_the_reachability_check(scan):
    assert scan({"files": []}, enable_reachability=False) == ["package managers"]


@pytest.mark.parametrize("fault", ["open folder", "second link"])
def test_an_open_key_does_not_stop_the_package_managers(scan, tmp_path, monkeypatch, fault):
    folder = tmp_path / "keys"
    folder.mkdir(mode=0o700)
    key = folder / "checklist-frame-mac.key"
    key.write_bytes(b"k" * 32)
    key.chmod(0o600)
    monkeypatch.setattr(checklist_frame_mac, "_key_path", lambda: key)
    assert reachability.list_key_allows_launches()
    if fault == "open folder":
        folder.chmod(0o755)
    else:
        os.link(key, folder / "second")
    assert not reachability.list_key_allows_launches()
    assert scan(None)[0] == "package managers"


@pytest.mark.parametrize(("review", "model", "expected"), [
    (True, True, ["memory key", "model keys"]), (True, False, ["memory key"]),
    (False, True, ["memory key"])])
def test_signing_keys_are_loaded_before_the_package_managers(scan, monkeypatch, review, model, expected):
    seen = []
    monkeypatch.setattr("core.sage.rowmac.prepare_for_run", lambda: seen.append("memory key"))
    monkeypatch.setattr("core.run.agentic_keys.prepare_models", lambda: seen.append("model keys"))
    monkeypatch.setattr("packages.llm_analysis.detect_llm_availability",
                        lambda: SimpleNamespace(external_llm=model, claude_code=False, llm_available=model))
    monkeypatch.setattr("packages.sca.llm.get_llm_client", lambda *_a, **_k: None)
    monkeypatch.setattr(transitive, "expand_missing_transitives",
                        lambda *_a, **_k: (seen.append("package managers"), ([], []))[1])
    scan({"files": []}, enable_llm_review=review)
    assert seen == [*expected, "package managers"]
