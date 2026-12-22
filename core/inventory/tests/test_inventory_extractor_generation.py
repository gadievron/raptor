"""Original inventory API refreshes legacy graphs once, then reuses new generation."""
import copy
import hashlib

import pytest
from core.inventory import builder, read_checklist, save_checklist
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches

pytest.importorskip("tree_sitter_javascript")


def _build(target, output, allow_unreachable):
    return builder.build_inventory(
        str(target), str(output), extensions={".js"}, skip_generated=False,
        parallel=False, allow_unreachable=allow_unreachable,
        treat_exports_as_entries=False,
    )


@pytest.mark.parametrize("legacy_generation", [None, "source-identities-1"])
@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_build_refreshes_legacy_source_facts_then_reuses_same_generation(tmp_path, monkeypatch, allow_unreachable, legacy_generation):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    output = tmp_path / "inventory"
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)  # Original parser, never a fake backend.
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    first = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert builder._EXTRACTOR_GENERATION == "source-identities-2"
    stamp = "|extractor=" + builder._EXTRACTOR_GENERATION
    assert first["parse_fingerprint"].endswith(stamp)
    first_file = next(file for file in first["files"] if file["path"] == "sample.js")
    assert first_file["sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert first_file["call_graph"]["calls"][0]["receiver_unbound"] is True
    original_stat = path.stat()

    # Data-only legacy compatibility fixture: the original API writes all
    # source/items metadata; omit only the new generation and optional negative
    # marker as pre-change checklists did. This does not substitute a parser.
    legacy = copy.deepcopy(first)
    legacy["parse_fingerprint"] = first["parse_fingerprint"][:-len(stamp)]
    if allow_unreachable:
        assert legacy["parse_fingerprint"].endswith("|unreachable")
    else:
        assert "|unreachable" not in legacy["parse_fingerprint"]
    if legacy_generation is not None:
        legacy["parse_fingerprint"] += "|extractor=" + legacy_generation
    legacy_file = next(file for file in legacy["files"] if file["path"] == "sample.js")
    legacy_file["call_graph"]["calls"][0].pop("receiver_unbound")
    caller_item = next(item for item in legacy_file["items"] if item.get("kind") == "function" and item["name"] == "caller")
    caller_item["checked_by"] = ["legacy-unattested-observation"]
    save_checklist(output, legacy)
    assert read_checklist(output)["parse_fingerprint"] == legacy["parse_fingerprint"]

    parsed.clear()
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]  # Same bytes/stat still require original extraction.
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size
    assert refreshed["parse_fingerprint"] == first["parse_fingerprint"]
    refreshed_file = next(file for file in refreshed["files"] if file["path"] == "sample.js")
    assert refreshed_file["sha256"] == first_file["sha256"]
    assert refreshed_file["call_graph"]["calls"][0]["receiver_unbound"] is True
    refreshed_caller = next(item for item in refreshed_file["items"] if item.get("kind") == "function" and item["name"] == "caller")
    assert refreshed_caller["checked_by"] == ["legacy-unattested-observation"]
    with isolated_reachability_caches():
        result = reach.function_called(refreshed, "dep.run")
        assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()

    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []  # Current generation/content still takes original reuse.
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    reused_file = next(file for file in reused["files"] if file["path"] == "sample.js")
    assert reused_file["call_graph"] == refreshed_file["call_graph"]
    assert reused_file["sha256"] == refreshed_file["sha256"]
    assert path.read_text() == source
