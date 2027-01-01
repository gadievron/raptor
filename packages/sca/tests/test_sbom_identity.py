"""Package identity in CycloneDX inventories."""
import json

from packages.sca.sbom import build_bom
from packages.sca.sbom_import import read_cyclonedx


def _imported(tmp_path, doc):
    path = tmp_path / "input.cdx.json"
    path.write_text(json.dumps(doc))
    return read_cyclonedx(path)


def test_npm_identity_round_trip(tmp_path):
    components = [
        {"type": "library", "name": "café", "bom-ref": ref,
         "purl": f"pkg:npm/{scope}/caf%C3%A9@1.0.0"}
        for ref, scope in [("first", "%40team"), ("second", "%40team"),
                           ("literal", "%2540team")]
    ]
    source = _imported(tmp_path, {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "components": components,
    })
    output = build_bom(deps=source.dependencies, source_bom=source)
    assert output["components"] == components
    for inventory in (source, _imported(tmp_path, output)):
        assert inventory.refs_by_key == {
            "npm:@team/café@1.0.0": ["first", "second"],
            "npm:%40team/café@1.0.0": ["literal"],
        }
