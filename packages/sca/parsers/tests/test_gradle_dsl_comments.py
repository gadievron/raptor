"""Comment handling in synthetic Gradle manifests."""

from pathlib import Path

from packages.sca.parsers.gradle_dsl import parse


def test_groovy_comments_and_quoted_markers(tmp_path: Path) -> None:
    script = tmp_path / "build.gradle"
    script.write_text(
        r"""
        // don't parse implementation 'g:line:1' /*
        /* api group: 'g', name: 'block', version: '2'
           // */ implementation 'g:live:3' // api 'g:tail:4'
        def text = '''a ' /* and // in
        a multiline string'''
        def escaped = 'it\'s /* literal'
        testImplementation group: 'g', /* old */ name: 'test', version: '5'
        """,
        encoding="utf-8",
    )
    deps = parse(script)
    assert {(d.name, d.version, d.scope) for d in deps} == {
        ("g:live", "3", "main"), ("g:test", "5", "test"),
    }
    assert all(d.declared_in == script and d.source_extra == {"origin": "gradle_inline"}
               for d in deps)


def test_kotlin_nested_comments_and_raw_strings(tmp_path: Path) -> None:
    script = tmp_path / "build.gradle.kts"
    script.write_text(
        r'''
        val raw = """a " /* literal \"""
        val escaped = "a \" // literal"; api("g:live:1") // implementation("g:line:2")
        /* outer /* nested */ implementation("g:hidden:3")
        */ implementation(/* note */ "g:next:4")
        /* unfinished api("g:end:5")
        ''',
        encoding="utf-8",
    )
    assert [d.name for d in parse(script)] == ["g:live", "g:next"]


def test_settings_comments_exclude_catalog_references(tmp_path: Path) -> None:
    catalog = tmp_path / "gradle" / "libs.versions.toml"
    catalog.parent.mkdir()
    catalog.write_text(
        """
        [versions]
        shared = "1"
        [libraries]
        old = "g:old:2"
        keep = { module = "g:keep", version.ref = "shared" }
        [plugins]
        hidden = { id = "g.hidden", version = "3" }
        """,
        encoding="utf-8",
    )
    script = tmp_path / "settings.gradle.kts"
    script.write_text(
        """
        // alias(libs.plugins.hidden)
        /* api(libs.old) */ implementation(libs.keep)
        """,
        encoding="utf-8",
    )
    dep, = parse(script)
    assert (dep.name, dep.version, dep.declared_in) == ("g:keep", "1", script)
    assert dep.source_extra == {
        "origin": "gradle_catalog_ref",
        "catalog_path": str(catalog),
        "catalog_alias": "keep",
        "version_ref_name": "shared",
    }


def test_quoted_versions_and_line_endings(tmp_path: Path) -> None:
    script = tmp_path / "build.gradle"
    script.write_bytes(
        b"api 'g:first:1//tag' // api 'g:disabled:3'\r"
        b"implementation 'g:second:2/*tag*/' // ignored"
    )
    assert [(d.name, d.version) for d in parse(script)] == [
        ("g:first", "1//tag"), ("g:second", "2/*tag*/"),
    ]


def test_template_expression_keeps_quoted_globs(tmp_path: Path) -> None:
    for filename in ("build.gradle.kts", "build.gradle"):
        script = tmp_path / filename
        script.write_text(
            '''
            val pattern = "${listOf("src/**").first()}"
            // implementation("g:disabled:1")
            dependencies { implementation("g:live:1") }
            '''.replace("val ", "def " if filename == "build.gradle" else "val "),
            encoding="utf-8",
        )
        assert [d.name for d in parse(script)] == ["g:live"]


def test_nested_kotlin_template_and_lambda(tmp_path: Path) -> None:
    script = tmp_path / "build.gradle.kts"
    script.write_text(
        '''
        val paths = """${roots.map { "${it}/**" }}"""
        /* api("g:hidden:1") */
        api("g:visible:2")
        ''',
        encoding="utf-8",
    )
    assert [d.name for d in parse(script)] == ["g:visible"]


def test_groovy_dollar_slashy_glob(tmp_path: Path) -> None:
    script = tmp_path / "build.gradle"
    script.write_text(
        """
        def pattern = $/src/*.java/$
        // implementation("g:disabled:1")
        implementation("g:live:1")
        def other = $/escaped $/$$ and src/*.kt/$
        /* api('g:hidden:2') */
        api('g:visible:2')
        """,
        encoding="utf-8",
    )
    assert [d.name for d in parse(script)] == ["g:live", "g:visible"]


def test_groovy_slashy_assignment_and_adjacent_comments(tmp_path: Path) -> None:
    script = tmp_path / "build.gradle"
    script.write_text(
        r"""
        def pattern = /it's a path\/with\/slashes/
        def setting = /* api('g:hidden:1') */ 1
        implementation(/* api('g:old:2') */ 'g:live:3')
        """,
        encoding="utf-8",
    )
    assert [d.name for d in parse(script)] == ["g:live"]
