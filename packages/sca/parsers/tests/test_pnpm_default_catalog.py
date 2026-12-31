"""Default pnpm catalog aliases in workspace and package manifests."""

import json

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers import _pnpm_catalog
from packages.sca.parsers.package_json import parse


@pytest.mark.parametrize("spec", ["catalog:", "catalog:default"])
@pytest.mark.parametrize(
    ("workspace", "expected"),
    [
        ("catalog:\n  widget: ^2.1.0\ncatalogs:\n", "^2.1.0"),
        ("catalogs:\n  default:\n    widget: ^2.1.0\n", "^2.1.0"),
        ("catalog:\n  widget: ^1.0.0\ncatalogs:\n  default:\n    widget: ^2.1.0\n", None),
    ],
    ids=["top-level", "nested", "conflict"],
)
def test_default_catalog(tmp_path, monkeypatch, spec, workspace, expected):
    monkeypatch.setattr(_pnpm_catalog, "_CATALOG_CACHE", {})
    (tmp_path / "pnpm-workspace.yaml").write_text(
        workspace + "  legacy:\n    old-widget: 1.2.3\n", encoding="utf-8",
    )
    member = tmp_path / "app"
    member.mkdir()
    manifest = member / "package.json"
    dependencies = {"widget": spec, "old-widget": "catalog:legacy"}
    manifest.write_text(json.dumps({"dependencies": dependencies}), encoding="utf-8")

    rows = {dep.name: dep for dep in parse(manifest)}
    assert rows["old-widget"].version == "1.2.3"
    catalogs = _pnpm_catalog.get_catalogs(tmp_path)
    assert "default" not in catalogs
    if expected is None:
        assert "" not in catalogs
        assert rows["widget"].pin_style == PinStyle.UNKNOWN
        assert rows["widget"].version is None
    else:
        assert catalogs[""] == {"widget": expected}
        assert rows["widget"].pin_style == PinStyle.CARET
        assert rows["widget"].version == "2.1.0"
