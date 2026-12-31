"""CycloneDX timestamps describe the generation instant in UTC."""

from datetime import datetime

import pytest

from packages.sca.sbom import build_bom
from packages.sca.sbom_import import ImportedBom


@pytest.mark.parametrize("imported", [False, True], ids=["fresh", "imported"])
@pytest.mark.parametrize(
    ("generated_at", "expected"),
    [
        ("2026-01-01T00:15:30+05:30", "2025-12-31T18:45:30Z"),
        ("2025-12-31T23:15:30-04:00", "2026-01-01T03:15:30Z"),
        ("2026-01-01T00:15:30.123+00:00", "2026-01-01T00:15:30Z"),
        ("2026-01-01T00:15:30", "2026-01-01T00:15:30Z"),
    ],
)
def test_generation_timestamp(imported: bool, generated_at: str, expected: str) -> None:
    source = None
    if imported:
        source = ImportedBom(
            document={"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []},
            dependencies=[],
            coverage_gaps=[],
            refs_by_key={},
            component_refs=[],
            license_dependencies=[],
            notices=[],
        )

    bom = build_bom(
        deps=[], generated_at=datetime.fromisoformat(generated_at), source_bom=source,
    )

    assert bom["metadata"]["timestamp"] == expected
