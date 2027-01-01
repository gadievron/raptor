"""Licence distributions over already selected records."""
from types import SimpleNamespace

from packages.sca.sbom_inventory import statistics


def test_repeated_claims_split_once_per_report(monkeypatch):
    split = statistics.split_compound_expression
    calls = []

    def counted_split(expression):
        calls.append(expression)
        return split(expression)

    monkeypatch.setattr(statistics, "split_compound_expression", counted_split)
    inventory = SimpleNamespace(source_sha256="0" * 64, summary=lambda: {"total": 2})
    compound = "(MIT OR Apache-2.0)"
    fallback = " (custom) "
    rows = [
        SimpleNamespace(scope="packages", purl="pkg:pypi/example", declarations=claims,
                        notice_status="not_assessed", declaration_missing=False)
        for claims in [(compound, compound, "MIT", fallback), ("MIT", compound)]
    ]

    for expected_calls in (3, 6):
        report = statistics.statistics(inventory, rows)
        scope = report["selection_scopes"]["packages"]
        assert scope["license_expressions"] == {compound: 2, "MIT": 2, fallback: 1}
        assert scope["license_operands"] == {"Apache-2.0": 2, "MIT": 2, "(custom)": 1}
        assert len(calls) == expected_calls


def test_mixed_scopes_counted_in_one_pass():
    class Records(list):
        passes = 0

        def __iter__(self):
            self.passes += 1
            return super().__iter__()

    def row(scope, purl, claims, status="not_assessed"):
        return SimpleNamespace(scope=scope, purl=purl, declarations=claims,
                               notice_status=status, declaration_missing=not claims)

    inventory = SimpleNamespace(source_sha256="0" * 64, summary=lambda: {"total": 4})
    compound = "MIT OR Apache-2.0"
    records = Records([
        row("subjects", "", ("MIT",)),
        row("packages", "pkg:pypi/example", (compound, "MIT", "MIT")),
        row("source-candidates", "", (), "missing"),
        row("packages", "pkg:npm/example", (), "missing"),
    ])

    scopes = statistics.statistics(inventory, records)["selection_scopes"]

    assert records.passes == 1
    assert list(scopes) == ["packages", "source-candidates", "subjects"]
    assert scopes == {
        "packages": {
            "records": 2,
            "license_expressions": {"MIT": 1, compound: 1, "not declared": 1},
            "license_operands": {"Apache-2.0": 1, "MIT": 1, "not declared": 1},
            "ecosystems": {"npm": 1, "pypi": 1},
            "notice_status": {"missing": 1, "not_assessed": 1},
            "unresolved_declarations": 1,
        },
        "source-candidates": {
            "records": 1,
            "license_expressions": {"not declared": 1},
            "license_operands": {"not declared": 1},
            "ecosystems": {"unidentified": 1},
            "notice_status": {"missing": 1},
            "unresolved_declarations": 1,
        },
        "subjects": {
            "records": 1,
            "license_expressions": {"MIT": 1},
            "license_operands": {"MIT": 1},
            "ecosystems": {"unidentified": 1},
            "notice_status": {"not_assessed": 1},
            "unresolved_declarations": 0,
        },
    }
    for group in scopes.values():
        for key in ("license_expressions", "license_operands", "ecosystems", "notice_status"):
            assert list(group[key]) == sorted(group[key])


def test_empty_declarations_need_no_deduplication(monkeypatch):
    calls = []

    def counted_set(*args):
        calls.append(args)
        return set(*args)

    monkeypatch.setattr(statistics, "set", counted_set, raising=False)
    inventory = SimpleNamespace(source_sha256="0" * 64, summary=lambda: {"total": 2})
    rows = [
        SimpleNamespace(scope="packages", purl="", declarations=[],
                        notice_status="not_assessed", declaration_missing=missing)
        for missing in (True, False)
    ]
    report = statistics.statistics(inventory, rows)
    scope = report["selection_scopes"]["packages"]
    assert scope["license_expressions"] == {"not declared": 2}
    assert scope["license_operands"] == {"not declared": 2}
    assert scope["unresolved_declarations"] == 1
    assert calls == []


def test_single_claim_deduplicates_operands_once_per_report(monkeypatch):
    calls = []

    def counted_operands(parts):
        calls.append(tuple(parts))
        return frozenset(parts)

    monkeypatch.setattr(statistics, "frozenset", counted_operands, raising=False)
    inventory = SimpleNamespace(source_sha256="0" * 64, summary=lambda: {"total": 3})
    claim = "MIT OR MIT"
    rows = [
        SimpleNamespace(scope="packages", purl="", declarations=[claim],
                        notice_status="not_assessed", declaration_missing=False)
        for _ in range(3)
    ]
    report = statistics.statistics(inventory, rows)
    scope = report["selection_scopes"]["packages"]
    assert scope["license_expressions"] == {claim: 3}
    assert scope["license_operands"] == {"MIT": 3}
    assert calls == [("MIT", "MIT")]
