"""Filename fnmatch metacharacters affect actual inventory source selection."""
import pytest
from core.inventory.exclusions import match_exclusion_reason, should_exclude
from core.inventory.builder import _process_single_file, build_inventory


@pytest.mark.parametrize("pattern,path", [
    ("module?.py", "module1.py"), ("module?.py", "src/moduleA.py"),
    ("module[12].py", "module1.py"), ("module[12].py", "src/module2.py"),
    ("module[!3].py", "module1.py"), ("module[[]1.py", "src/module[1.py"),
    ("module[]].py", "module].py"), ("MODULE?.PY", "Src/Module1.py"),
])
def test_original_matcher_excludes_matching_filename_patterns(pattern, path):
    assert should_exclude(path, [pattern]) is True
    assert match_exclusion_reason(path, [pattern]) == (True, "pattern_match", pattern)


@pytest.mark.parametrize("pattern,path", [
    ("module?.py", "module12.py"), ("module[12].py", "module3.py"),
    ("module[!3].py", "module3.py"), ("module?.py", "module1.py/real.py"),
    ("module[12].py", "module1.py/deep/real.py"),
    ("src/module?.py", "other/module1.py"),
])
def test_nonmatching_and_basename_patterns_do_not_capture_parent_paths(pattern, path):
    assert should_exclude(path, [pattern]) is False
    assert match_exclusion_reason(path, [pattern]) == (False, None, None)


@pytest.mark.parametrize("pattern,path", [
    ("src/module?.py", "src/module1.py"),
    ("src/module[12].py", "src/module2.py"),
    ("module?/*.py", "module1/deep/real.py"),
    ("*.py", "src/real.py"), ("real.py", "src/real.py"),
    ("module?/", "module1/real.py"), ("module[12]/", "module2/real.py"),
])
def test_existing_path_shapes_star_exact_and_directory_rules_remain(pattern, path):
    # Full-path fnmatch intentionally retains the existing slash-crossing '*'.
    assert should_exclude(path, [pattern]) is True


@pytest.mark.parametrize("literal", ["pkg[unfinished", "pkg[]", "pkg[!]", "[" * 10000])
def test_unclosed_or_empty_character_classes_retain_literal_component_matching(literal):
    assert should_exclude(literal + "/real.py", [literal]) is True
    assert should_exclude("src/" + literal, [literal]) is True
    assert should_exclude("src/other.py", [literal]) is False


@pytest.mark.parametrize("pattern", ["module?.py", "module[12].py"])
def test_original_single_file_processor_stops_before_source_extraction_for_match(tmp_path, pattern):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "module1.py"
    source = "def real():\n    return 1\n"
    path.write_text(source)
    row = _process_single_file(path, target, [pattern], skip_generated=False)
    assert row == {"path": "module1.py", "_excluded": True,
                   "_reason": "pattern_match", "_pattern": pattern}
    assert path.read_text() == source


@pytest.mark.parametrize("pattern", ["module?.py", "module[12].py"])
def test_public_inventory_omits_matching_source_and_keeps_real_neighbor(tmp_path, pattern):
    target = tmp_path / "target"
    target.mkdir()
    for name in ("module1.py", "real.py"):
        (target / name).write_text("def real():\n    return 1\n")
    artifact = build_inventory(str(target), str(tmp_path / "inventory"),
                               extensions={".py"}, exclude_patterns=[pattern],
                               skip_generated=False, parallel=False,
                               treat_exports_as_entries=False)
    assert [row["path"] for row in artifact["files"]] == ["real.py"]
    assert any(item["kind"] == "function" and item["name"] == "real"
               for item in artifact["files"][0]["items"])
    assert artifact["excluded_patterns"] == [pattern]


def test_first_party_exemption_and_root_anchored_defaults_stay_separate(tmp_path):
    pkg = tmp_path / "src" / "build"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    assert should_exclude("src/build/real.py", ["build/"], target_root=tmp_path) is False
    assert should_exclude("docs/real.py", ["docs/"]) is True
    assert should_exclude("src/docs/real.py", ["docs/"]) is False
    assert should_exclude("docs", ["docs/"]) is False
