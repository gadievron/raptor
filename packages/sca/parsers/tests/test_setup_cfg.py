"""Offline requirement lists in setuptools configuration."""

from pathlib import Path

import pytest

from packages.sca.parsers.setup_cfg import _split_requirement_list, parse


def test_single_line_pins_keep_order_and_scope(tmp_path: Path) -> None:
    path = tmp_path / "setup.cfg"
    path.write_text(
        "[options]\n"
        "install_requires = first==1; second==2\n"
        "setup_requires = buildone==3;buildtwo==4\n"
        "[options.extras_require]\n"
        "dev = third==5; fourth==6\n",
        encoding="utf-8",
    )
    deps = parse(path)
    assert [(d.name, d.version, d.scope) for d in deps] == [
        ("first", "1", "main"), ("second", "2", "main"),
        ("buildone", "3", "build"), ("buildtwo", "4", "build"),
        ("third", "5", "optional"), ("fourth", "6", "optional"),
    ]
    assert all(d.declared_in == path and d.direct and not d.is_lockfile for d in deps)


@pytest.mark.parametrize("line", [
    'pkg==1; python_version < "3.11"',
    'pkg==1; sys_platform == "a;b"',
    "pkg @ https://example.invalid/pkg.whl;param",
    "pkg==1; python_version <",
    "pkg==1; python_version<3.11",
    "pkg==1; other==2; invalid <",
])
def test_conditional_and_ambiguous_values_stay_intact(line: str) -> None:
    assert _split_requirement_list(line) == [line]


def test_multiline_mode_uses_line_boundaries() -> None:
    assert _split_requirement_list("\nfirst==1; other==2\nthird==3") == [
        "first==1; other==2", "third==3",
    ]


def test_malformed_markers_never_add_runtime_dependencies(tmp_path: Path) -> None:
    path = tmp_path / "setup.cfg"
    path.write_text(
        "[options]\n"
        "install_requires = broken==1; python_version<3.11\n"
        "setup_requires = tool==2; sys_platform\n"
        "[options.extras_require]\n"
        "docs = renderer>=3,<5; theme\n",
        encoding="utf-8",
    )
    deps = parse(path)
    assert [(d.name, d.scope) for d in deps] == [
        ("renderer", "optional"), ("theme", "optional"),
    ]
    assert (deps[0].version_floor, deps[0].version_ceiling) == ("3", "5")


def test_long_value_is_skipped_before_list_parsing(tmp_path: Path) -> None:
    path = tmp_path / "setup.cfg"
    long_value = "first==1;" + "a" * 4096
    path.write_text(
        f"[options]\ninstall_requires = {long_value}\nsetup_requires = tool==1\n",
        encoding="utf-8",
    )
    assert _split_requirement_list(long_value) == [long_value]
    assert [(d.name, d.scope) for d in parse(path)] == [("tool", "build")]


def test_parser_exports_only_parse() -> None:
    from packages.sca.parsers import setup_cfg

    assert setup_cfg.__all__ == ["parse"]
