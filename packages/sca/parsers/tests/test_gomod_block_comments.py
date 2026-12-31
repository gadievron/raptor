"""Trailing comments on go.mod directive blocks."""

from pathlib import Path

from packages.sca.models import PinStyle
from packages.sca.parsers.gomod import parse_manifest


def test_commented_block_openers(tmp_path: Path) -> None:
    manifest = tmp_path / "go.mod"
    manifest.write_text(
        """\
module example.org/app

require ( //deps
    example.org/lib v1.2.3
    example.org/util v1.0.0 // indirect
)
require example.org/extra v1.0.0
replace ( // local and remote
    example.org/util v1.0.0 => example.org/fork v1.1.0
    example.org/extra => ../extra
)
""",
        encoding="utf-8",
    )

    deps = parse_manifest(manifest)
    assert [(dep.name, dep.version, dep.direct) for dep in deps] == [
        ("example.org/lib", "v1.2.3", True),
        ("example.org/fork", "v1.1.0", False),
        ("example.org/extra", None, True),
    ]
    assert "example.org/util" in deps[1].parser_confidence.reason
    assert deps[2].pin_style is PinStyle.PATH
    assert "../extra" in deps[2].parser_confidence.reason
