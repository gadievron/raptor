"""Without KEV or EPSS data the report says "unknown", not "no"."""

import json

import pytest

from core.cve import EpssClient, KevClient
from core.json import JsonCache
from packages.sca.diff import compute_delta
from packages.sca.findings import _scan_health_to_row
from packages.sca.pipeline import _missing_enrichment
from packages.sca.reporting import build_sca_document

_CVES = ["CVE-2021-44228", "CVE-2020-0001"]


class _Service:
    """Answers for both lists, or is not there."""

    def __init__(self, works=True):
        self.works = works

    def get_json(self, url, **_options):
        from core.http import HttpError
        if not self.works:
            raise HttpError("no answer")
        if "epss" in url:
            return {"data": [{"cve": _CVES[0], "epss": "0.9"}]}
        return {"vulnerabilities": [{"cveID": _CVES[0]}]}


def _kinds(kev, epss):
    epss.scores(_CVES)
    return [entry["kind"] for entry in _missing_enrichment(kev, epss)]


@pytest.mark.parametrize("offline", [True, False])
def test_missing_data_is_named_until_it_has_been_read_once(tmp_path, offline):
    cache = JsonCache(root=tmp_path)
    service = _Service(works=False)
    assert _kinds(KevClient(service, cache, offline=offline), EpssClient(service, cache, offline=offline)) == [
        "kev_data_missing", "epss_data_missing"]
    service.works = True
    assert _kinds(KevClient(service, cache), EpssClient(service, cache)) == []
    service.works = False
    assert _kinds(KevClient(service, cache, offline=offline), EpssClient(service, cache, offline=offline)) == []


def test_an_answer_later_in_the_run_settles_a_score(tmp_path):
    service = _Service(works=False)
    epss = EpssClient(service, JsonCache(root=tmp_path))
    epss.scores(_CVES)
    service.works = True
    epss.scores(_CVES)
    assert epss.unresolved == set()


def test_data_that_the_scan_does_not_use_is_not_missing():
    assert _missing_enrichment(None, None) == []


@pytest.mark.parametrize("missing", [True, False])
def test_the_report_says_unknown(tmp_path, missing):
    row = {"vuln_type": "sca:vulnerable_dependency", "severity": "high", "id": "a", "suppressed": False,
           "sca": {"name": "lib", "version": "1", "ecosystem": "PyPI", "in_kev": False, "advisory": {"id": "GHSA-1"}}}
    health = _missing_enrichment(KevClient(_Service(works=False), JsonCache(root=tmp_path), offline=True), None)
    rows = [row, *map(_scan_health_to_row, health if missing else [])]
    context, document = build_sca_document(rows=rows, target=tmp_path, output_dir=tmp_path, deps_analysed=1)
    assert context.state == ("partial" if missing else "completed")
    assert document.summary["KEV matches"] == ("unknown" if missing else 0)
    text = json.dumps(document.to_dict() if hasattr(document, "to_dict") else document, default=vars)
    assert ("could not be read" in text) == missing
    assert ("known-exploited advisory matches" in text) != missing


def test_a_comparison_names_newly_missing_data_but_resolves_none(tmp_path):
    epss = EpssClient(_Service(works=False), JsonCache(root=tmp_path), offline=True)
    epss.scores(_CVES)
    rows = list(map(_scan_health_to_row, _missing_enrichment(KevClient(
        _Service(works=False), JsonCache(root=tmp_path), offline=True), epss)))
    assert len(rows) == 2
    assert compute_delta(rows, []).resolved == []
    assert len(compute_delta([], rows).new) == 2
