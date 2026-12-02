"""Renamed occurrences exercise the real producer and conditional-only boundary."""
import json

import pytest

from core.audit.conditional_claim_pipeline import request_schema_for_context
from core.audit.member_copy_observation import member_copy_layout
from core.audit.report import generate_report
from core.audit.tests.test_conditional_claim_pipeline import (
    live,  # noqa: F401 -- maintained fixture
    declaration, intake, review,
    publish,
    run_normal_factory_provider_decode,
    supported,
)


def relocate(c, *, remove_original=True):
    mapping = {"protocol/parser.c": "transport/frame_reader.c",
               "protocol/message.c": "transport/payload_store.c",
               "protocol/message.h": "transport/payload_store.h"}
    for old, new in mapping.items():
        path = c.root / old
        text = path.read_text().replace('"message.h"', '"payload_store.h"')
        text = text.replace("MESSAGE_H", "PAYLOAD_STORE_H").replace("parse_header", "decode_packet")
        # A relocated function starts at a different line, not a fixture offset.
        if old.endswith("parser.c"):
            text = "/* Different caller layout. */\n\n" + text
        destination = c.root / new
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text)
        if remove_original:
            path.unlink()
    text = (c.root / mapping["protocol/parser.c"]).read_text()
    start = next(i for i, line in enumerate(text.splitlines(), 1) if line.startswith("int decode_packet("))
    c.source = "\n".join(text.splitlines()[start - 1:])
    c.ctx = {"file": mapping["protocol/parser.c"], "function": "decode_packet", "line_start": start,
             "source": c.source, "language": "c"}
    return tuple(mapping.values())


def test_renamed_layout_real_producer_retains_exact_conditional_report(live, monkeypatch):  # noqa: F811
    files = relocate(live)
    assert live.ctx["line_start"] != 25
    assert request_schema_for_context(live.ctx) is not None
    shadow = run_normal_factory_provider_decode(live, monkeypatch)
    row, = supported(shadow)
    assert row["supported_obligations"] == ["closed-conditional-pre-copy-size-relation"]
    retained, = (live.out / "conditional-member-results").glob("*.json")
    result = json.loads(retained.read_text())["result"]
    assert result["revision_reference"]["file"] == files[0]
    assert result["revision_reference"]["function"] == "decode_packet"
    assert result["revision_reference"]["line_start"] == live.ctx["line_start"]
    assert tuple(name for name, _ in result["observation"]["source_units"]) == files
    assert {span["file"] for span in result["observation"]["spans"]} == set(files)
    assert live.last.status == "suspicious" and not live.last.claim_refutations
    report = generate_report(live.out)
    record, = report["claim_adjudication"]["conditional_evidence"]["records"]
    assert record["revision_id"] == row["revision_id"]
    assert record["conclusion"]["conditions"] == result["conclusion"]["conditions"]
    assert report["findings"] == []
    assert not supported(publish(live))  # one-use still applies to the renamed occurrence


@pytest.mark.parametrize("repair", ["copy-narrow-count", "wide-allocation", "checked-copy"])
def test_safe_renamed_variants_refuse_conditional_support(live, monkeypatch, repair):  # noqa: F811
    files = relocate(live)
    path = live.root / files[1]
    text = path.read_text()
    if repair == "copy-narrow-count":
        text = text.replace("memcpy(buf, src, copy_len)", "memcpy(buf, src, alloc_len)")
    elif repair == "wide-allocation":
        # Both prototype and definition accept the full-width count instead.
        text = text.replace("uint16_t alloc_len", "uint32_t alloc_len")
        header = live.root / files[2]
        header.write_text(header.read_text().replace("uint16_t alloc_len", "uint32_t alloc_len"))
        caller = live.root / files[0]
        caller.write_text(caller.read_text().replace("alloc_message(out->length,", "alloc_message(hdr.length,"))
        live.source = "\n".join(caller.read_text().splitlines()[live.ctx["line_start"] - 1:])
        live.ctx["source"] = live.source
    else:
        text = text.replace("memcpy(buf, src, copy_len);",
                            "if (copy_len > alloc_len) { free(buf); return NULL; }\n    memcpy(buf, src, copy_len);")
    path.write_text(text)
    shadow = run_normal_factory_provider_decode(live, monkeypatch, expected_support=False)
    assert not supported(shadow)
    assert not list((live.out / "conditional-member-results").glob("*.json"))
    run = live.config.prepared_claim_pipeline._conditional_run
    assert run.phase_diagnostic(live.last)["entry_reasons"] == ["conditional-validator-refused"]
    assert live.last.status == "suspicious" and not live.last.claim_refutations


@pytest.mark.parametrize("file,function,line", [
    ("../reader.c", "decode_packet", 27), ("/reader.c", "decode_packet", 27),
    ("transport/../reader.c", "decode_packet", 27), ("transport\\reader.c", "decode_packet", 27),
    ("reader.c", "decode(packet)", 27), ("reader.c", "decode_packet", True),
])
def test_invalid_layout_occurrences_never_offer_question(file, function, line):
    assert request_schema_for_context({"file": file, "function": function, "line_start": line,
                                       "source": "owned", "language": "c"}) is None


@pytest.mark.parametrize("include", ['"../payload_store.h"', '"/payload_store.h"', '"nested/payload_store.h"'])
def test_layout_include_cannot_escape_sibling_closure(live, include):  # noqa: F811
    files = relocate(live)
    path = live.root / files[0]
    path.write_text(path.read_text().replace('"payload_store.h"', include))
    assert member_copy_layout(live.root, file=files[0], function="decode_packet",
                              line=live.ctx["line_start"]) is None


def test_renamed_layout_source_change_after_intake_withdraws(live, monkeypatch):  # noqa: F811
    files = relocate(live)
    from core.audit import conditional_member_copy
    original = conditional_member_copy.ConditionalMemberValidatorOwner.shadow_inputs
    reached = []
    def changed(owner, *a, **kw):
        result = original(owner, *a, **kw)
        path = live.root / files[2]
        path.write_text(path.read_text() + "\n/* changed during publication */\n")
        reached.append(True)
        return result
    monkeypatch.setattr(conditional_member_copy.ConditionalMemberValidatorOwner, "shadow_inputs", changed)
    run_normal_factory_provider_decode(live, monkeypatch, expected_support=False, expected_pending=1)
    assert reached == [True]
    shadow = json.loads((live.out / "claim-adjudication-shadow.json").read_text())
    assert not supported(shadow)
    assert shadow["preparation_availability"][0]["reason"] == "conditional-retention-or-currentness-unavailable"


@pytest.mark.parametrize("mutate_first", [False, True])
def test_disjoint_layouts_share_final_barrier_without_donating_pins(live, monkeypatch, mutate_first):  # noqa: F811
    from core.audit import orchestrator as orch
    from core.audit import conditional_member_copy
    review(live, [declaration()])
    intake(live)
    original_outcome = live.last
    renamed = relocate(live, remove_original=False)
    def scripted(ctx, config):
        return orch.ReviewOutcome(file=ctx["file"], function=ctx["function"], line=ctx["line_start"],
                                  status="suspicious", body="owned layout control",
                                  review_result={"conditional_verification_requests": [declaration()]})
    live.last = live.runtime.wrap_review(scripted)(live.ctx, live.config)
    intake(live)
    original = conditional_member_copy.ConditionalMemberValidatorOwner.shadow_inputs
    calls = []
    def retain(owner, *args, **kwargs):
        value = original(owner, *args, **kwargs)
        calls.append(kwargs["revision"].file)
        if mutate_first and len(calls) == 2:
            path = live.root / "protocol/message.h"
            path.write_text(path.read_text() + "\n/* first layout changed during second retention */\n")
        return value
    monkeypatch.setattr(conditional_member_copy.ConditionalMemberValidatorOwner, "shadow_inputs", retain)
    shadow = publish(live)
    assert calls == ["protocol/parser.c", renamed[0]]
    rows = supported(shadow)
    assert len(rows) == (1 if mutate_first else 2)
    availability = shadow["preparation_availability"]
    by_file = {row["claim_reference"]["file"]: row for row in availability}
    assert by_file[renamed[0]]["reason"] == "retained-conditional-support"
    assert by_file["protocol/parser.c"]["reason"] == (
        "conditional-final-currentness-unavailable" if mutate_first else "retained-conditional-support")
    result_paths = list((live.out / "conditional-member-results").glob("*.json"))
    assert len(result_paths) == 2  # retention alone never establishes publication authority
    results = [json.loads(path.read_text())["result"] for path in result_paths]
    renamed_result, = [item for item in results if item["revision_reference"]["file"] == renamed[0]]
    assert tuple(name for name, _ in renamed_result["observation"]["source_units"]) == renamed
    assert original_outcome.status == live.last.status == "suspicious"
    assert not supported(publish(live))


def test_unrelated_c_review_does_not_receive_conditional_question():
    assert request_schema_for_context({"file": "transport/unrelated.c", "function": "unrelated",
        "line_start": 8, "language": "c", "source": "int unrelated(void) { return 0; }"}) is None
