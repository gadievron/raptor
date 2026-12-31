from copy import deepcopy
from dataclasses import replace


from packages.sca.sbom_inventory.compare import compare
from packages.sca.sbom_inventory.model import Inventory, Notice, Record


def _sample(*rows):
    return Inventory("CycloneDX-1.5", "a" * 64, records=list(rows))


def _package(**kwargs):
    row = Record("one", "example", "1", "library", purl="pkg:npm/example@1", declarations=["MIT"])
    return replace(row, **kwargs)


def test_version_bumps_reuse_unique_identity_instead_of_add_remove():
    before = _sample(_package())
    after = _sample(_package(id="two", version="2", purl="pkg:npm/example@2"))
    result = compare(before, after)
    assert result["matched"] == 1
    assert result["counts"] == {"version_changed": 1}


def test_changed_license_and_new_gaps_are_explicit():
    old = _package(notices=[Notice("a" * 64, "LICENSE", "source")], notice_status="captured")
    new = _package(declarations=["NOASSERTION"], notice_status="missing")
    result = compare(_sample(old), _sample(new))
    assert result["counts"]["license_declaration_changed"] == 1
    assert result["counts"]["new_declaration_gap"] == 1
    assert result["counts"]["new_notice_gap"] == 1
    assert all(c["attention"] for c in result["changes"] if "gap" in c["kind"])


def test_spelling_year_and_notice_text_changes_are_only_informational():
    a = _package(notices=[Notice("a" * 64, "LICENSE", "source")], notice_status="captured")
    b = _package(notices=[Notice("b" * 64, "LICENSE", "source")], notice_status="captured")
    result = compare(_sample(a), _sample(b))
    assert result["counts"] == {"notice_text_changed": 1}
    assert not any(c["attention"] for c in result["changes"])


def test_flat_or_order_is_not_a_license_change_but_and_is():
    a = _package(declarations=["MIT OR Apache-2.0"])
    b = _package(declarations=["Apache-2.0 OR MIT"])
    assert compare(_sample(a), _sample(b))["counts"] == {}
    b.declarations = ["MIT AND Apache-2.0"]
    assert compare(_sample(a), _sample(b))["counts"] == {"license_declaration_changed": 1}


def test_reference_only_changes_do_not_claim_a_different_license():
    a = _package(declarations=["LicenseRef-first"])
    b = _package(declarations=["LicenseRef-second"])
    result = compare(_sample(a), _sample(b))
    assert result["counts"] == {"license_reference_changed": 1}
    assert not result["changes"][0]["attention"]


def test_parallel_occurrences_are_not_collapsed_or_arbitrarily_paired():
    before = _sample(_package(id="old-one"), _package(id="old-two"))
    after = _sample(_package(id="new-one", version="2"))
    result = compare(before, after)
    assert result["matched"] == 0
    assert len(result["ambiguous"]) == 1
    assert result["counts"] == {}
    assert len(result["ambiguous"][0]["before"]) == 2


def test_missing_graph_or_evidence_is_not_a_new_notice_gap():
    a = _package(notices=[Notice("a" * 64, "LICENSE", "source")], notice_status="captured")
    b = _package()
    assert "new_notice_gap" not in compare(_sample(a), _sample(b))["counts"]


def test_distro_and_architecture_remain_distinct():
    a = _package(purl="pkg:deb/debian/example@1?arch=amd64&distro=debian-12")
    b = _package(purl="pkg:deb/debian/example@1?arch=arm64&distro=debian-12")
    assert compare(_sample(a), _sample(b))["counts"] == {"added": 1, "removed": 1}


def test_same_input_is_deterministic_and_unchanged():
    inventory = _sample(_package())
    before = deepcopy(inventory)
    assert compare(inventory, inventory)["counts"] == {}
    assert inventory == before


def test_source_candidates_from_different_tools_are_distinct():
    a = _package(scope="source-candidates", purl="", evidence={"tool": "one"})
    b = _package(scope="source-candidates", purl="", evidence={"tool": "two"})
    assert compare(_sample(a), _sample(b))["counts"] == {"added": 1, "removed": 1}


def test_distro_source_version_bumps_preserve_identity_but_source_names_do_not():
    a = _package(purl="pkg:deb/debian/example@1?arch=amd64&distro=debian-12&upstream=source%401")
    b = _package(id="new", version="2", purl="pkg:deb/debian/example@2?arch=amd64&distro=debian-12&upstream=source%402")
    assert compare(_sample(a), _sample(b))["counts"] == {"version_changed": 1}
    changed = replace(b, purl=b.purl.replace("upstream=source", "upstream=different"))
    assert compare(_sample(a), _sample(changed))["counts"] == {"added": 1, "removed": 1}
