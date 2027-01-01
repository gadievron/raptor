"""Byte-range matches remain independent from compiler/source identity proof."""
from dataclasses import replace
import hashlib
from core.inventory.compiler_inputs import capture_compiler_inputs
import pytest
from core.inventory import compiler_spans as spans


def _span(path, raw, start, end):
    return spans.ReportedByteRange(path, start, end, hashlib.sha256(raw[start:end]).hexdigest())


def test_spelling_and_expansion_are_separate_captured_coordinates(tmp_path):
    source = b"WRAP()"
    header = b"danger()"
    (tmp_path / "owned.c").write_bytes(source)
    (tmp_path / "macro.h").write_bytes(header)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=("macro.h",), configuration_id="debug")
    record = spans.ReportedCompilerSpan(_span("macro.h", header, 0, 6), _span("owned.c", source, 0, 4))
    result = spans.observe_reported_spans(bundle, (record,))
    observation, = result.observations
    assert observation.spelling.logical_path == "macro.h" and observation.expansion.logical_path == "owned.c"
    assert not result.losses and not result.compiler_authenticated and not result.original_review_identity_verified


def test_wrong_hash_offset_type_and_unadmitted_generated_file_refuse_axes(tmp_path):
    raw = b"WRAP()"
    (tmp_path / "owned.c").write_bytes(raw)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=(), configuration_id="debug")
    valid = _span("owned.c", raw, 0, 4)
    invalid = (replace(valid, start=True), replace(valid, expected_sha256="0" * 64), replace(valid, logical_path="generated.c"), replace(valid, end=999))
    result = spans.observe_reported_spans(bundle, tuple(spans.ReportedCompilerSpan(item, None) for item in invalid))
    assert not result.observations and sum(count for reason, count in result.losses if reason == "reported-span-unmapped") == 4


@pytest.mark.parametrize("corruption", ["record", "range", "path", "offset", "duplicate", "bytes", "hash"])
def test_malformed_reported_data_refuses_without_authority(tmp_path, corruption):
    raw = b"WRAP()"
    (tmp_path / "owned.c").write_bytes(raw)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=(), configuration_id="debug")
    value = _span("owned.c", raw, 0, 4)
    record = spans.ReportedCompilerSpan(value, None)
    records = (record,)
    if corruption == "record":
        records = (None,)
    elif corruption == "range":
        records = (spans.ReportedCompilerSpan(None, {}),)
    elif corruption == "path":
        records = (spans.ReportedCompilerSpan(replace(value, logical_path=[]), None),)
    elif corruption == "offset":
        records = (spans.ReportedCompilerSpan(replace(value, end=True), None),)
    elif corruption == "duplicate":
        bundle = replace(bundle, inputs=(*bundle.inputs, bundle.inputs[0]))
    elif corruption == "bytes":
        bundle = replace(bundle, inputs=(replace(bundle.inputs[0], data="wrong type"),))
    else:
        bundle = replace(bundle, inputs=(replace(bundle.inputs[0], sha256="0" * 64),))
    result = spans.observe_reported_spans(bundle, records)
    assert result.losses and not result.observations
    assert not result.compiler_authenticated and not result.original_review_identity_verified


def test_report_and_range_limits_are_explicit(tmp_path):
    raw = b"WRAP()"
    (tmp_path / "owned.c").write_bytes(raw)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=(), configuration_id="debug")
    record = spans.ReportedCompilerSpan(_span("owned.c", raw, 0, 4), None)
    assert not spans.observe_reported_spans(bundle, (record, record), max_records=1).observations
    assert not spans.observe_reported_spans(bundle, (record,), max_input_bytes=1).observations
    assert not spans.observe_reported_spans(bundle, (record,), max_range_bytes=1).observations


def test_valid_spelling_survives_unadmitted_generated_expansion(tmp_path):
    raw = b"danger()"
    (tmp_path / "owned.c").write_bytes(raw)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=(), configuration_id="debug")
    spelling = _span("owned.c", raw, 0, 6)
    missing = replace(spelling, logical_path="unadmitted-generated.c")
    record = spans.ReportedCompilerSpan(spelling, missing)
    result = spans.observe_reported_spans(bundle, (record,))
    observation, = result.observations
    assert observation.spelling.logical_path == "owned.c" and observation.expansion is None
    assert result.losses == (("reported-range-input-unadmitted", 1),)
    assert not result.original_review_identity_verified


def test_host_mutation_cannot_change_captured_range_or_grant_coverage(tmp_path):
    raw = b"danger()"
    path = tmp_path / "owned.c"
    path.write_bytes(raw)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=("missing.h",), configuration_id="debug")
    path.write_bytes(b"replaced")
    record = spans.ReportedCompilerSpan(_span("owned.c", raw, 0, 6), None)
    result = spans.observe_reported_spans(bundle, (record,))
    observation, = result.observations
    assert observation.spelling.range_sha256 == hashlib.sha256(b"danger").hexdigest()
    assert observation.spelling.input_sha256 == hashlib.sha256(raw).hexdigest()
    assert result.losses == () and not bundle.captured_inputs_complete
    assert not result.compiler_authenticated and not result.original_review_identity_verified
