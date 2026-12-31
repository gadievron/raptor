"""UTF-8 input handling for npm JSON files."""

from codecs import BOM_UTF8
from pathlib import Path

import pytest

from packages.sca.parsers import package_json, package_lock_json


@pytest.mark.parametrize(
    ("filename", "parse", "body"),
    [
        ("package.json", package_json.parse, b'{"dependencies":{"demo":"^1.0.0"}}'),
        (
            "package-lock.json",
            package_lock_json.parse,
            b'{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"}}}',
        ),
    ],
)
def test_single_leading_bom(tmp_path: Path, filename, parse, body, caplog) -> None:
    path = tmp_path / filename
    path.write_bytes(body)
    expected = parse(path)
    assert [dep.name for dep in expected] == ["demo"]

    path.write_bytes(BOM_UTF8 + body)
    assert parse(path) == expected
    assert "JSON parse failed" not in caplog.text

    for malformed in (BOM_UTF8 + b"{", BOM_UTF8 * 2 + body, b" " + BOM_UTF8 + body):
        caplog.clear()
        path.write_bytes(malformed)
        assert parse(path) == []
        assert f"JSON parse failed for {path}" in caplog.text
