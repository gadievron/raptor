"""Environment markers in setup.cfg test dependencies."""

from pathlib import Path

from packages.sca.parsers.setup_cfg import parse


def test_tests_require_keeps_both_branches_and_scopes(tmp_path: Path) -> None:
    path = tmp_path / "setup.cfg"
    path.write_text(
        "[options]\n"
        "install_requires = runtime==1.0\n"
        "setup_requires = builder==2.0\n"
        "tests_require =\n"
        '    runner==3.0; python_version < "3.11"\n'
        '    runner==4.0; python_version >= "3.11"\n'
        "[options.extras_require]\n"
        "docs = renderer==5.0\n",
        encoding="utf-8",
    )

    deps = parse(path)

    assert sorted((d.name, d.scope, d.version) for d in deps) == [
        ("builder", "build", "2.0"),
        ("renderer", "optional", "5.0"),
        ("runner", "test", "3.0"),
        ("runner", "test", "4.0"),
        ("runtime", "main", "1.0"),
    ]
    assert all(d.declared_in == path and d.direct and not d.is_lockfile for d in deps)


def test_invalid_marker_does_not_leave_an_unconditional_pin(tmp_path: Path) -> None:
    path = tmp_path / "setup.cfg"
    path.write_text(
        "[options]\n"
        "tests_require =\n"
        "    broken==1.0; python_version <\n"
        '    helper>=2,<4; sys_platform == "win32"\n',
        encoding="utf-8",
    )

    (dep,) = parse(path)

    assert (dep.name, dep.scope, dep.declared_in) == ("helper", "test", path)
    assert (dep.version, dep.version_floor, dep.version_ceiling) == (None, "2", "4")
