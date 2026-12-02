"""Real inventory views use only macro facts for their captured TU variants."""
from __future__ import annotations

import json
import pickle

import pytest

from core.build.macro_config import extract_source_macro_configs
from core.inventory import build_inventory


_SOURCE = (
    "#if FEATURE\n"
    "int enabled(void) { return 1; }\n"
    "#else\n"
    "int disabled(void) { return 0; }\n"
    "#endif\n"
)


def _fixture(tmp_path, sources):
    pytest.importorskip("tree_sitter_c")
    root = tmp_path / "source"
    root.mkdir()
    for name, text in sources.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _row(root, name, *flags):
    return {"directory": str(root), "file": name,
            "arguments": ["cc", *flags, "-c", name, "-o", name + ".o"]}


def _database(root, rows):
    (root / "compile_commands.json").write_text(json.dumps(rows))


def _inventory(root, output, *, parallel=False, allow_unreachable=False):
    return build_inventory(str(root), str(output), parallel=parallel,
                           allow_unreachable=allow_unreachable)


def _functions(inventory, name):
    record = next(row for row in inventory["files"] if row["path"] == name)
    return {item["name"] for item in record["items"] if item.get("kind") == "function"}


def test_two_tus_use_their_own_macro_values(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE, "b.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1"), _row(root, "b.c", "-DFEATURE=0")])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled"}
    assert _functions(result, "b.c") == {"disabled"}


def test_missing_macro_fact_does_not_leak_from_sibling(tmp_path):
    source = _SOURCE.replace("#if FEATURE", "#ifdef FEATURE")
    root = _fixture(tmp_path, {"a.c": source, "b.c": source})
    _database(root, [_row(root, "a.c", "-DFEATURE"), _row(root, "b.c")])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled"}
    assert _functions(result, "b.c") == {"enabled", "disabled"}


@pytest.mark.parametrize("second", ["-DFEATURE=0", "-UFEATURE", None])
def test_conflicting_or_absent_tu_variant_retains_both_arms(tmp_path, second):
    root = _fixture(tmp_path, {"a.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1"),
                     _row(root, "a.c", *([second] if second else []))])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled", "disabled"}


def test_unlisted_header_does_not_inherit_tu_flags(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE, "shared.h": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1")])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled"}
    assert _functions(result, "shared.h") == {"enabled", "disabled"}


def test_only_command_change_invalidates_unchanged_source_cache(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1")])
    before = _inventory(root, tmp_path / "inventory")
    _database(root, [_row(root, "a.c", "-DFEATURE=0")])
    after = _inventory(root, tmp_path / "inventory")
    assert before["files"][0]["sha256"] == after["files"][0]["sha256"]
    assert before["parse_fingerprint"] != after["parse_fingerprint"]
    assert _functions(before, "a.c") == {"enabled"}
    assert _functions(after, "a.c") == {"disabled"}


def test_refused_variant_vetoes_only_its_known_tu(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE, "b.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1"),
                     _row(root, "a.c", "-DFEATURE=0", "-fplugin=untrusted"),
                     _row(root, "b.c", "-DFEATURE=0")])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled", "disabled"}
    assert _functions(result, "b.c") == {"disabled"}


def test_unlocatable_variant_never_silently_disappears(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1"), {}])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled", "disabled"}


def test_unknown_options_do_not_authorise_macro_exclusion(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1", "-unknown-preprocessor-control")])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled", "disabled"}


def test_absent_compile_database_preserves_kconfig(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE.replace("FEATURE", "CONFIG_FEATURE")})
    (root / ".config").write_text("CONFIG_FEATURE=y\n")
    assert _functions(_inventory(root, tmp_path / "inventory"), "a.c") == {"enabled"}


def test_isolation_mode_retains_all_configured_arms(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1")])
    result = _inventory(root, tmp_path / "inventory", allow_unreachable=True)
    assert _functions(result, "a.c") == {"enabled", "disabled"}


def test_source_selection_is_picklable_and_detached(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE})
    _database(root, [_row(root, "a.c", "-DFEATURE=1")])
    selected = pickle.loads(pickle.dumps(extract_source_macro_configs(root)))
    config = selected.for_source(root / "a.c")
    assert config.value_of("FEATURE") == "1"
    config.defined.clear()
    assert selected.for_source(root / "a.c").value_of("FEATURE") == "1"
    assert selected.for_source(root / "unknown.h").is_defined("FEATURE") is None


def test_parallel_and_serial_inventory_views_agree(tmp_path):
    sources = {f"unit{i}.c": _SOURCE for i in range(12)}
    root = _fixture(tmp_path, sources)
    _database(root, [_row(root, name, f"-DFEATURE={i % 2}")
                     for i, name in enumerate(sources)])
    serial = _inventory(root, tmp_path / "serial")
    parallel = _inventory(root, tmp_path / "parallel", parallel=True)
    for i, name in enumerate(sources):
        expected = {"enabled" if i % 2 else "disabled"}
        assert _functions(serial, name) == _functions(parallel, name) == expected


@pytest.mark.parametrize(("flag", "expected"), [("-DFEATURE=1", "enabled"), ("-UFEATURE", "disabled")])
def test_agreeing_variants_retain_known_facts(tmp_path, flag, expected):
    root = _fixture(tmp_path, {"a.c": _SOURCE})
    _database(root, [_row(root, "a.c", flag), _row(root, "a.c", flag)])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {expected}


@pytest.mark.parametrize("option", ["-include", "-imacros"])
def test_unknown_forced_header_closure_cannot_prune_branches(tmp_path, option):
    root = _fixture(tmp_path, {"a.c": _SOURCE, "forced.h": "#define FEATURE 0\n"})
    _database(root, [_row(root, "a.c", "-DFEATURE=1", option, "forced.h")])
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled", "disabled"}


def test_malformed_database_does_not_fall_back_to_project_kconfig(tmp_path):
    root = _fixture(tmp_path, {"a.c": _SOURCE.replace("FEATURE", "CONFIG_FEATURE")})
    (root / ".config").write_text("CONFIG_FEATURE=y\n")
    (root / "compile_commands.json").write_text("{broken")
    result = _inventory(root, tmp_path / "inventory")
    assert _functions(result, "a.c") == {"enabled", "disabled"}
