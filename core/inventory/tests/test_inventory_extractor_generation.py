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
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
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


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation2_artifact_rebuilds_once_then_generation3_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior-generation checklist: the ORIGINAL builder/parser/writer
    # emits it under only the historical semantic-generation constant.
    # Do not fabricate a prior graph, alter optional facts, or substitute IO.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-2")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-2")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation3_artifact_rebuilds_once_then_generation4_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen3 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-3")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-3")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation4_artifact_rebuilds_once_then_generation5_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen4 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-4")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-4")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation5_artifact_rebuilds_once_then_generation6_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen5 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-5")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-5")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation6_artifact_rebuilds_once_then_generation7_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen6 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-6")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-6")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation7_artifact_rebuilds_once_then_generation8_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen7 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-7")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-7")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation8_artifact_rebuilds_once_then_generation9_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen8 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-8")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-8")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation9_artifact_rebuilds_once_then_generation10_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen9 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-9")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-9")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation10_artifact_rebuilds_once_then_generation11_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen10 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-10")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-10")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation11_artifact_rebuilds_once_then_generation12_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen11 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-11")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-11")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation12_artifact_rebuilds_once_then_generation13_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen12 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-12")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-12")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation13_artifact_rebuilds_once_then_generation14_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen13 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-13")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-13")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation14_artifact_rebuilds_once_then_generation15_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen14 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-14")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-14")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation15_artifact_rebuilds_once_then_generation16_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen15 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-15")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-15")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation16_artifact_rebuilds_once_then_generation17_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen16 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-16")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-16")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation17_artifact_rebuilds_once_then_generation18_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen17 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-17")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-17")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation18_artifact_rebuilds_once_then_generation19_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen18 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-18")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-18")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation19_artifact_rebuilds_once_then_generation20_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen19 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-19")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-19")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation20_artifact_rebuilds_once_then_generation21_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen20 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-20")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-20")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation21_artifact_rebuilds_once_then_generation22_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen21 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-21")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-21")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation22_artifact_rebuilds_once_then_generation23_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen22 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-22")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-22")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation23_artifact_rebuilds_once_then_generation24_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen23 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-23")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-23")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation24_artifact_rebuilds_once_then_generation25_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen24 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-24")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-24")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation25_artifact_rebuilds_once_then_generation26_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen25 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-25")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-25")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation26_artifact_rebuilds_once_then_generation27_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen26 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-26")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-26")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation27_artifact_rebuilds_once_then_generation28_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen27 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-27")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-27")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation28_artifact_rebuilds_once_then_generation29_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen28 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-28")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-28")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation29_artifact_rebuilds_once_then_generation30_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen29 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-29")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-29")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation30_artifact_rebuilds_once_then_generation31_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen30 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-30")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-30")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation31_artifact_rebuilds_once_then_generation32_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen31 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-31")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-31")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation32_artifact_rebuilds_once_then_generation33_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen32 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-32")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-32")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation33_artifact_rebuilds_once_then_generation34_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen33 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-33")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-33")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation34_artifact_rebuilds_once_then_generation35_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen34 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-34")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-34")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation35_artifact_rebuilds_once_then_generation36_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen35 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-35")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-35")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation36_artifact_rebuilds_once_then_generation37_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen36 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-36")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-36")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation37_artifact_rebuilds_once_then_generation38_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen37 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-37")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-37")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation38_artifact_rebuilds_once_then_generation39_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen38 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-38")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-38")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation39_artifact_rebuilds_once_then_generation40_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen39 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-39")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-39")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation40_artifact_rebuilds_once_then_generation41_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen40 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-40")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-40")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation41_artifact_rebuilds_once_then_generation42_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen41 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-41")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-41")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation42_artifact_rebuilds_once_then_generation43_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen42 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-42")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-42")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size



@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation43_artifact_rebuilds_once_then_generation44_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen43 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-43")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-43")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size


@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_original_generation53_artifact_rebuilds_once_then_reconciled_namespace_reuses(tmp_path, monkeypatch, allow_unreachable):
    target = tmp_path / "target"
    target.mkdir()
    path = target / "sample.js"
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / "inventory"
    assert builder._EXTRACTOR_GENERATION == "source-reconciled-v1"
    # Genuine prior Gen53 artifact: original builder, parser, and writer,
    # selecting only the previous semantic constant. No optional-fact or
    # source/schema bytes are fabricated as a replacement producer.
    with monkeypatch.context() as prior:
        prior.setattr(builder, "_EXTRACTOR_GENERATION", "source-identities-53")
        previous = _build(target, output, allow_unreachable)
        assert previous["parse_fingerprint"].endswith("|extractor=source-identities-53")
        assert read_checklist(output)["parse_fingerprint"] == previous["parse_fingerprint"]
    actual_extract = builder.extract_items
    parsed = []
    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, "extract_items", counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed["parse_fingerprint"].endswith("|extractor=source-reconciled-v1")
    assert refreshed["parse_fingerprint"] != previous["parse_fingerprint"]
    before_file, = previous["files"]
    after_file, = refreshed["files"]
    assert after_file["sha256"] == before_file["sha256"]
    assert after_file["call_graph"] == before_file["call_graph"]
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused["parse_fingerprint"] == refreshed["parse_fingerprint"]
    assert reused["files"][0]["call_graph"] == after_file["call_graph"]
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size
