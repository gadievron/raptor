from packages.sca.sbom_inventory.model import Inventory, Notice, Record


def test_summary_counts_package_and_candidate_gaps_separately():
    inventory = Inventory("test", "a" * 64, file_count=7, records=[
        Record("a", "a", "1", "npm", declarations=["MIT"]),
        Record("b", "b", "1", "npm", scope="source-candidates", notice_status="missing"),
        Record("c", "c", "1", "image", scope="subjects", notice_status="invalid"),
    ], notice_files=[Notice("b" * 64, "NOTICE", "test")])
    assert inventory.summary() == {
        "packages": 1, "source_candidates": 1, "subject_records": 1, "file_records": 7,
        "unresolved_declarations": 0, "notice_assessed_packages": 0, "notice_gap_packages": None,
        "source_candidate_notice_gaps": 1, "retained_notice_records": 1,
    }

    inventory.records[0].notice_status = "captured"
    inventory.records[0].notices = inventory.notice_files.copy()
    assert inventory.summary()["notice_gap_packages"] == 0
    inventory.records.extend([
        Record("d", "d", "1", "npm", notice_status="invalid"),
        Record("e", "e", "1", "npm", notice_status="missing"),
    ])
    counts = inventory.summary()
    assert counts["unresolved_declarations"] == 2
    assert counts["notice_assessed_packages"] == 3
    assert counts["notice_gap_packages"] == 2
