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
