"""Enforcement selectors use run-owned SARIF artifact identities conservatively."""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from core.analysis import sanitizer_cut_postpass as postpass


_ACTUAL = Path(postpass.__file__).resolve()
assert _ACTUAL == Path(__file__).resolve().parents[1] / "sanitizer_cut_postpass.py"
_SELECTOR = [{"rule_id": "R", "file": "src/View.py", "line": 7}]


def _finding(artifact, label="candidate", line=7):
    return {"ruleId": "R", "message": {"text": label}, "locations": [
        {"physicalLocation": {"artifactLocation": artifact,
                              "region": {"startLine": line}}}]}


def _write(tmp_path, runs):
    path = tmp_path / "combined.sarif"
    path.write_text(json.dumps({"version": "2.1.0", "runs": runs}, indent=2), encoding="utf-8")
    return path, path.read_bytes()


def _remaining(path):
    return [result["message"]["text"] for run in json.loads(path.read_text())["runs"]
            for result in run["results"]]


def test_unique_indexed_artifact_matches_original_selector(tmp_path):
    path, _ = _write(tmp_path, [{"artifacts": [{"location": {"uri": "src/View.py"}}],
                               "results": [_finding({"index": 0})]}])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 1
    assert _remaining(path) == []


@pytest.mark.parametrize("indexed", [False, True], ids=["explicit", "indexed"])
@pytest.mark.parametrize("root", ["src/", "file:///repo/src/"], ids=["relative-base", "file-base"])
def test_unique_base_relative_artifact_matches_original_selector(tmp_path, indexed, root):
    location = {"uri": "View.py", "uriBaseId": "SOURCE"}
    run = {"originalUriBaseIds": {"SOURCE": {"uri": root}},
           "artifacts": [{"location": location}],
           "results": [_finding({"index": 0} if indexed else location)]}
    path, _ = _write(tmp_path, [run])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 1
    assert _remaining(path) == []


@pytest.mark.parametrize("cross_run", [False, True], ids=["same-run", "cross-run"])
def test_indexed_alias_cannot_hide_selector_ambiguity(tmp_path, cross_run):
    first = {"results": [_finding({"uri": "src/View.py"}, "explicit")]}
    second = {"artifacts": [{"location": {"uri": "src/View.py"}}],
              "results": [_finding({"index": 0}, "indexed")]}
    if cross_run:
        runs = [first, second]
    else:
        first["artifacts"] = second["artifacts"]
        first["results"].extend(second["results"])
        runs = [first]
    path, before = _write(tmp_path, runs)
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 0
    assert path.read_bytes() == before
    assert _remaining(path) == ["explicit", "indexed"]


def test_artifact_index_is_owned_by_its_run(tmp_path):
    runs = [
        {"artifacts": [{"location": {"uri": "src/View.py"}}],
         "results": [_finding({"index": 0}, "selected")]},
        {"artifacts": [{"location": {"uri": "other/View.py"}}],
         "results": [_finding({"index": 0}, "other")]},
    ]
    path, _ = _write(tmp_path, runs)
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 1
    assert _remaining(path) == ["other"]


@pytest.mark.parametrize("artifact", [{"index": True}, {"index": -1}, {"index": 4},
                                       {"uri": "https://example.invalid/src/View.py"}])
def test_unresolved_or_remote_artifact_never_rewrites(tmp_path, artifact):
    path, before = _write(tmp_path, [{"artifacts": [{"location": {"uri": "src/View.py"}}],
                                    "results": [_finding(artifact)]}])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 0
    assert path.read_bytes() == before


def test_cyclic_uri_base_cannot_supply_a_selector_identity(tmp_path):
    run = {"originalUriBaseIds": {"LOOP": {"uri": "prefix/", "uriBaseId": "LOOP"}},
           "results": [_finding({"uri": "src/View.py", "uriBaseId": "LOOP"})]}
    path, before = _write(tmp_path, [run])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 0
    assert path.read_bytes() == before


@pytest.mark.parametrize("indexed", [False, True], ids=["explicit", "indexed"])
@pytest.mark.parametrize("uri", ["../src/View.py", "%2e%2e/src/View.py"], ids=["raw-parent", "encoded-parent"])
def test_uri_resolution_does_not_erase_traversal_refusal(tmp_path, indexed, uri):
    location = {"uri": uri, "uriBaseId": "SOURCE"}
    run = {"originalUriBaseIds": {"SOURCE": {"uri": "file:///repo/sub/"}},
           "artifacts": [{"location": location}],
           "results": [_finding({"index": 0} if indexed else location)]}
    path, before = _write(tmp_path, [run])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 0
    assert path.read_bytes() == before


def test_uri_resolution_does_not_erase_traversal_in_base(tmp_path):
    run = {"originalUriBaseIds": {"SOURCE": {"uri": "file:///repo/tmp/../src/"}},
           "results": [_finding({"uri": "View.py", "uriBaseId": "SOURCE"})]}
    path, before = _write(tmp_path, [run])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 0
    assert path.read_bytes() == before


def test_explicit_uri_and_different_line_neighbors_remain_precise(tmp_path):
    path, _ = _write(tmp_path, [{"results": [
        _finding({"uri": "src/View.py"}, "selected"),
        _finding({"uri": "src/View.py"}, "different-line", line=8),
        _finding({"uri": "other/View.py"}, "different-file"),
    ]}])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 1
    assert _remaining(path) == ["different-line", "different-file"]


def test_unrelated_bad_base_does_not_poison_explicit_identity(tmp_path):
    run = {"originalUriBaseIds": {"UNUSED": {"uri": "../unrelated/"}},
           "results": [_finding({"uri": "src/View.py"})]}
    path, _ = _write(tmp_path, [run])
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 1
    assert _remaining(path) == []


def test_malformed_document_failure_is_byte_preserving(tmp_path):
    path = tmp_path / "bad.sarif"
    path.write_text("not JSON", encoding="utf-8")
    before = path.read_bytes()
    assert postpass.filter_enforced_from_sarif(path, copy.deepcopy(_SELECTOR)) == 0
    assert path.read_bytes() == before


def test_actual_production_origin_receipt(tmp_path):
    receipt = {"path": str(_ACTUAL), "sha256": hashlib.sha256(_ACTUAL.read_bytes()).hexdigest()}
    (tmp_path / "r1-production-origin.json").write_text(json.dumps(receipt), encoding="utf-8")
    assert receipt["path"] == str(Path(__file__).resolve().parents[1] / "sanitizer_cut_postpass.py")


def test_component_budget_cannot_forget_a_late_matching_alias(tmp_path):
    # The explicit candidate would otherwise be removable. Fill the bounded
    # validation cache, then put its indexed alias beyond that boundary.
    # A forgotten alias must abort enforcement, not restore uniqueness.
    uris = [f"other/File{i}.py" for i in range(4096)] + ["src/View.py"]
    run = {"artifacts": [{"location": {"uri": uri}} for uri in uris],
           "results": [_finding({"uri": "src/View.py"}, "earlier-candidate")]
           + [_finding({"index": i}, f"indexed-{i}") for i in range(len(uris))]}
    path, before = _write(tmp_path, [run])
    assert len(before) < 8 * 1024 * 1024
    assert postpass.filter_enforced_from_sarif(path, _SELECTOR) == 0
    assert path.read_bytes() == before
