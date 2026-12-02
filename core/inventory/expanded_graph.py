"""Pure positive call observations from a run-owned preprocessor snapshot.

Consumers must keep this evidence separate from source-written calls.
No compiler execution, file discovery, persisted trust or absence authority.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Mapping

from core.json import dumps_canonical
from core.inventory.call_graph import extract_call_graph_c, extract_call_graph_cpp
from core.inventory.extractors import extract_items
from core.inventory.compiler_spans import (
    CompilerSpanObservation, CompilerSpanResult, ReportedCompilerSpan, observe_reported_spans,
)

if TYPE_CHECKING:
    from typing import Any; from core.audit.preprocessor_view import ExpandedView
    from core.inventory.extractors import CodeItem


@dataclass(frozen=True)
class ExpansionContext:
    """Optional unverified labels supplied by the observing operation.

    These fields identify that caller's observation, not a verified build.
    Neither these labels nor source hashes authenticate compiler inputs or tools.
    """
    configuration_id: str | None = None
    tool_identity: str | None = None


@dataclass(frozen=True)
class SourceCallerCandidate:
    file: str
    sha256: str
    name: str
    declaration_line: int
    definition_id: str = ""


@dataclass(frozen=True)
class ExpandedCallObservation:
    observation_id: str
    expanded_line: int
    callee_chain: tuple[str, ...]
    expanded_caller: str | None
    origin_file: str | None
    origin_line: int | None
    origin_sha256: str | None
    candidate_source_caller: SourceCallerCandidate | None
    mapping: str
    # A GCC linemarker cannot establish an original byte span or end line.
    expanded_byte_span: tuple[int, int] | None = None
    origin_byte_span: tuple[int, int] | None = None
    confidence: str = "observed"


@dataclass(frozen=True)
class ExpandedGraphObservations:
    status: str
    artifact_id: str
    configuration_id: str | None
    tool_identity: str | None
    source_snapshot_id: str
    observations: tuple[ExpandedCallObservation, ...] = ()
    loss: tuple[tuple[str, int], ...] = ()
    can_establish_absence: bool = False
    build_context_verified: bool = False
    compiler_input_link_verified: bool = False
    reported_tool: str = ""
    reported_fidelity: int | None = None
    captured_bundle_id: str = ""
    captured_input_set_complete: bool = False
    reported_span_observations: tuple[CompilerSpanObservation, ...] = ()



def _observe_captured_expansion(
    view: ExpandedView, *, language: str, context: ExpansionContext,
    source_inventory: dict, bundle, reported_spans: tuple[ReportedCompilerSpan, ...] = (),
) -> ExpandedGraphObservations:
    """Observe from stable captured bytes without authenticating a compiler.

    Capture completeness describes only the explicit admitted input set. A
    successful observation retains line-candidate mapping and cannot establish
    dependency closure, original byte spans, a build or call absence. Reported
    spelling/expansion ranges stay separate unverified byte observations.
    """
    from core.inventory.compiler_inputs import CompilerInputBundle, CapturedCompilerInput, CompilerInputLoss

    def refused(reason: str):
        return ExpandedGraphObservations(
            "refused", "", context.configuration_id, context.tool_identity, "",
            loss=((reason, 1),))

    if not isinstance(bundle, CompilerInputBundle):
        return refused("captured_input_bundle_shape")
    if (not isinstance(bundle.inputs, tuple) or not isinstance(bundle.losses, tuple)
            or len(bundle.losses) > 4098
            or not isinstance(bundle.bundle_id, str) or len(bundle.bundle_id) != 64
            or any(char not in "0123456789abcdef" for char in bundle.bundle_id)
            or not isinstance(bundle.source, str) or len(bundle.source) > 4096
            or not _relative(bundle.source)
            or not isinstance(bundle.configuration_id, str) or not bundle.configuration_id
            or len(bundle.configuration_id) > 256
            or any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF
                   for char in bundle.configuration_id)):
        return refused("captured_input_bundle_shape")
    loss_reasons = {"source-path-invalid", "input-count-limit", "input-path-invalid",
                    "total-byte-limit", "input-unavailable", "input-byte-limit", "input-changed-during-capture"}
    if any(not isinstance(item, CompilerInputLoss) or not isinstance(item.reason, str)
           or item.reason not in loss_reasons
           or (item.logical_path is not None and (not isinstance(item.logical_path, str)
               or len(item.logical_path) > 4096 or not _relative(item.logical_path)))
           for item in bundle.losses):
        return refused("captured_input_loss_shape")
    if context.configuration_id != bundle.configuration_id:
        return refused("captured_configuration_mismatch")
    if len(bundle.inputs) > 64:
        return refused("captured_input_file_budget")
    texts = {}
    total = 0
    for item in bundle.inputs:
        if (not isinstance(item, CapturedCompilerInput)
                or not isinstance(item.logical_path, str) or len(item.logical_path) > 4096
                or not _relative(item.logical_path)
                or item.logical_path in texts
                or not isinstance(item.data, bytes) or len(item.data) > 2 * 1024 * 1024):
            return refused("captured_input_shape")
        total += len(item.data)
        if total > 8 * 1024 * 1024:
            return refused("captured_input_byte_budget")
        if hashlib.sha256(item.data).hexdigest() != item.sha256:
            return refused("captured_input_hash_mismatch")
        try:
            texts[item.logical_path] = item.data.decode("utf-8")
        except UnicodeError:
            return refused("captured_input_encoding")
    if bundle.source not in texts:
        return refused("captured_source_unavailable")
    if bundle.source_sha256 != hashlib.sha256(texts[bundle.source].encode("utf-8")).hexdigest():
        return refused("captured_source_hash_mismatch")
    identity = {"version": 1, "source": bundle.source, "configuration_id": bundle.configuration_id,
                "inputs": [[item.logical_path, item.sha256, len(item.data)] for item in bundle.inputs],
                "losses": [[item.logical_path, item.reason] for item in bundle.losses]}
    if _digest(identity) != bundle.bundle_id:
        return refused("captured_bundle_identity_mismatch")
    result = observe_expanded_graph(view, language=language, context=context,
                                    source_inventory=source_inventory, source_texts=texts)
    spans = (observe_reported_spans(bundle, reported_spans)
             if result.status in ("observed", "partial") else CompilerSpanResult())
    loss = dict(result.loss)
    for reason, count in spans.losses:
        loss[reason] = loss.get(reason, 0) + count
    for input_loss in bundle.losses:
        key = "captured_" + input_loss.reason
        loss[key] = loss.get(key, 0) + 1
    artifact = (_digest({"version": 1, "expanded_artifact": result.artifact_id,
                         "captured_bundle": bundle.bundle_id,
                         "reported_spans": [asdict(item) for item in spans.observations],
                         "range_losses": spans.losses}) if result.artifact_id else "")
    return replace(result, artifact_id=artifact, captured_bundle_id=bundle.bundle_id,
                   captured_input_set_complete=bundle.captured_inputs_complete,
                   reported_span_observations=spans.observations,
                   loss=tuple(sorted(loss.items())),
                   status="partial" if (bundle.losses or spans.losses) and result.status == "observed" else result.status)


def _digest(value: object) -> str:
    return hashlib.sha256(dumps_canonical(value).encode()).hexdigest()


def _relative(value: object) -> bool:
    return (isinstance(value, str) and bool(value) and len(value) <= 4096 and "\\" not in value
            and ":" not in value and all(ord(c) >= 32 and ord(c) != 127 and not 0xD800 <= ord(c) <= 0xDFFF for c in value)
            and not PurePosixPath(value).is_absolute()
            and all(p not in ("", ".", "..") for p in value.split("/")))


def observe_expanded_graph(
    view: ExpandedView,
    *,
    language: str,
    context: ExpansionContext,
    source_inventory: dict,
    source_texts: Mapping[str, str],
) -> ExpandedGraphObservations:
    """Observe already expanded C/C++ text and captured source snapshots.

    All reads are from supplied values. A source caller is projected only when
    both the expanded declaration and call map into the same unique named
    source function. The candidate is not definitive: source #line directives
    can influence linemarkers. Generated/repeated/ambiguous functions remain distinct
    expanded observations, never original review units.
    """
    loss: dict[str, int] = {}

    def lose(reason: str, count: int = 1) -> None:
        loss[reason] = loss.get(reason, 0) + count

    def result(status: str, artifact: str = "", snapshot: str = "", calls=()) -> ExpandedGraphObservations:
        return ExpandedGraphObservations(status, artifact, context.configuration_id,
                                         context.tool_identity, snapshot, tuple(calls),
                                         tuple(sorted(loss.items())),
                                         reported_tool=view.tool[:1024] if isinstance(view.tool, str) else "",
                                         reported_fidelity=view.fidelity if type(view.fidelity) is int else None)

    if language not in ("c", "cpp") or any(
            value is not None and (not isinstance(value, str) or len(value) > 256
                                   or any(0xD800 <= ord(char) <= 0xDFFF for char in value))
            for value in (context.configuration_id, context.tool_identity)):
        lose("unadmitted_context")
        return result("refused")
    if not view.ok or view.errors:
        lose("expanded_view_unavailable")
        return result("unavailable")
    if (not isinstance(view.tool, str) or len(view.tool) > 1024
            or not isinstance(view.file_path, str) or len(view.file_path) > 1024
            or not isinstance(view.text, str) or len(view.text) > 2 * 1024 * 1024
            or len(view.text.encode()) > 2 * 1024 * 1024
            or len(view.line_map) > 32_000 or len(view.source_files) > 64
            or len(source_texts) > 64):
        lose("input_budget")
        return result("refused")
    if len(view.line_map) != view.text.count("\n") + 1:
        lose("line_map_shape")
        return result("refused")
    for origin in view.line_map:
        if origin is not None and (not isinstance(origin, tuple) or len(origin) != 2
                or not isinstance(origin[0], str) or type(origin[1]) is not int or origin[1] <= 0):
            lose("line_map_shape")
            return result("refused")
    if not isinstance(source_inventory, dict):
        lose("source_inventory_shape")
        return result("refused")
    files = source_inventory.get("files") or []
    if not isinstance(files, list) or len(files) > 100_000:
        lose("inventory_budget")
        return result("refused")
    records = {}
    for record in files:
        if not isinstance(record, dict) or not isinstance(record.get("path"), str):
            continue
        if record["path"] in source_texts:
            if record["path"] in records:
                lose("duplicate_source_record")
                return result("refused")
            records[record["path"]] = record
    pins: dict[str, str] = {}
    total = 0
    path: str | None
    for path, text in source_texts.items():
        if not _relative(path) or not isinstance(text, str):
            lose("source_shape")
            return result("refused")
        if len(text) > 1024 * 1024:
            lose("source_budget")
            return result("refused")
        raw = text.encode()
        total += len(raw)
        if len(raw) > 1024 * 1024 or total > 8 * 1024 * 1024:
            lose("source_budget")
            return result("refused")
        sha: str | None; sha = hashlib.sha256(raw).hexdigest()
        if path not in records or records[path].get("sha256") != sha:
            lose("source_snapshot_mismatch")
            return result("refused")
        pins[path] = sha
    snapshot = _digest(sorted(pins.items()))
    # The artifact hash binds line attribution as well as expanded bytes. It is
    # run-local identity, not authentication of arbitrary caller-supplied maps.
    artifact = _digest([view.text, view.line_map, view.tool, view.fidelity, view.file_path, context.configuration_id,
                        context.tool_identity, snapshot])
    source_by_name: dict[tuple[str, str | None], list[dict]] = {}
    for path, record in records.items():
        # Derive ownership from captured bytes, never caller-supplied item metadata.
        source_cache: dict = {}
        items: list[dict] | list[CodeItem] = [item.to_dict() for item in extract_items(
            path, language, source_texts[path], _tree_cache=source_cache)]
        if source_cache.get("tree") is None or source_cache["tree"].root_node.has_error:
            lose("source_parse_incomplete")
            continue
        if not isinstance(items, list) or len(items) > 10_000:
            lose("source_item_budget")
            return result("refused", artifact, snapshot)
        for item in items:
            if isinstance(item, dict) and item.get("kind", "function") == "function":
                if not isinstance(item.get("name"), str) or not isinstance(item.get("definition_id", ""), str):
                    lose("source_item_shape")
                    return result("refused", artifact, snapshot)
                bucket: list[Any]; bucket = source_by_name.setdefault((path, item.get("name")), [])
                if len(bucket) < 65:
                    bucket.append(item)
    tree_cache: dict = {}
    items = extract_items("<expanded>", language, view.text, _tree_cache=tree_cache)
    graph = (extract_call_graph_cpp if language == "cpp" else extract_call_graph_c)(
        view.text, _tree=tree_cache.get("tree"))
    functions: dict[str | None, list] = {}
    for item in items:
        if item.kind == "function":
            bucket = functions.setdefault(item.name, [])
            if len(bucket) < 65:
                bucket.append(item)
    if tree_cache.get("tree") is None or tree_cache["tree"].root_node.has_error:
        lose("expanded_parse_incomplete")
        # Do not use regex fallback to claim exact structural ownership.
        return result("unavailable", artifact, snapshot)
    if graph.indirection:
        lose("expanded_indirection", len(graph.indirection))
    output: list[ExpandedCallObservation] = []
    for index, call in enumerate(graph.calls):
        if index >= 2000:
            lose("observation_budget", len(graph.calls) - index)
            break
        origin = view.origin_of(call.line)
        line: int | None
        path = line = sha = None
        caller = None
        mapping = "external"
        if (isinstance(origin, tuple) and len(origin) == 2 and _relative(origin[0])
                and type(origin[1]) is int and origin[1] > 0 and origin[0] in pins):
            path, line = origin
            sha = pins[path]
            mapping = "line"
            if line > source_texts[path].count("\n") + 1:
                lose("origin_out_of_range")
                path = line = sha = None
                mapping = "unavailable"
            else:
                expanded = functions.get(call.caller, [])
                enclosing = [f for f in expanded if f.line_start <= call.line <= (f.line_end or f.line_start)] if len(expanded) <= 64 else []
                candidates = source_by_name.get((path, call.caller), [])
                candidates = [f for f in candidates if type(f.get("line_start")) is int
                              and type(f.get("line_end")) is int
                              and f["line_start"] <= line <= f["line_end"]] if len(candidates) <= 64 else []
                if len(enclosing) == len(candidates) == 1:
                    declaration_origin = view.origin_of(enclosing[0].line_start)
                    source = candidates[0]
                    if (isinstance(declaration_origin, tuple) and len(declaration_origin) == 2
                            and declaration_origin[0] == path
                            and source["line_start"] <= declaration_origin[1] <= source["line_end"]):
                        caller = SourceCallerCandidate(path, sha, source["name"], source["line_start"],
                                              source.get("definition_id") or "")
                if caller is not None:
                    mapping = "line_candidate"
                else:
                    mapping = "ambiguous_or_generated"
                    lose("caller_projection_unavailable")
        else:
            lose("unadmitted_origin")
        observation_id = _digest([artifact, index, call.line, call.chain, call.caller])
        output.append(ExpandedCallObservation(observation_id, call.line, tuple(call.chain),
                                              call.caller, path, line, sha, caller, mapping))
    return result("partial" if loss else "observed", artifact, snapshot, output)


def merge_expanded_graph(source_graph: dict, observations: ExpandedGraphObservations) -> dict:
    """Attach one bounded operation's envelope separately, preserving source facts.

    A consumer accumulates observations explicitly instead of growing an unbounded
    history in a source graph. Failure envelopes remain visible to readers.
    """
    result = dict(source_graph)
    result["expanded_observations"] = [asdict(observations)]
    return result
