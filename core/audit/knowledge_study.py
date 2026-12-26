"""Typed source-study jobs on the audit's existing study phase and client."""

from __future__ import annotations

from threading import RLock

from contextlib import nullcontext
from dataclasses import dataclass, field, replace
from hashlib import sha256
import logging
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from core.concepts.lang_resolve import LangResolution, include_scope_files, resolve_concept_docs, resolve_identifiers
from core.concepts.model import StudyItem
from core.concepts.subject_study import (
    StudySubject, StudySubjects, SubjectExplanation, SubjectMaterial, SubjectPacket,
)
from core.paths import confine
from core.source import read_contained
from core.source.lines import join_lf_slice

from .knowledge_requests import KnowledgeRequest
from .refutation_source import MAX_SOURCE_BYTES, SourceIdentity, capture_source_identity
from .study_job_ledger import StudyJobDescriptor

if TYPE_CHECKING:
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .orchestrator import OrchestratorConfig, OrchestratorResult

logger = logging.getLogger(__name__)


@dataclass
class _SourcePlan:
    items: list[StudyItem]
    request_items: dict[str, frozenset[str]]
    material_roots: dict[str, str]
    request_context: dict[str, tuple[SubjectMaterial, ...]]
    unavailable: dict[str, str]
    expected: dict[str, SourceIdentity]
    jobs: dict[str, tuple[StudyJobDescriptor, ...]] = field(default_factory=dict)
    material_jobs: dict[str, StudyJobDescriptor] = field(default_factory=dict)
    focus_context: dict[str, tuple[str, ...]] = field(default_factory=dict)


def _matches_identifier(subject: str, item: StudyItem) -> bool:
    """Keep namespace association which the flattened resolver can establish."""
    wanted = subject.replace("::", ".")
    if item.definition_id and item.qualified_name:
        return item.qualified_name == wanted or item.qualified_name.endswith("." + wanted)
    actual = item.name.replace("::", ".")
    if wanted == actual:
        return True
    parts = wanted.split(".")
    # A class qualifier comes from extraction metadata, not a guessed tail.
    # Outer modules/aliases need a richer binding than this resolver provides.
    return len(parts) == 2 and actual == parts[-1] and parts[0] in item.related_items


def _safe_resolve(root: Path, names: list[str], **kwargs) -> LangResolution:
    # The legacy regex fallback stops at its first type/constant match.
    # Resolve each bounded file once so a global-name collision is visible
    # rather than silently choosing whichever file sorted first.
    from core.concepts.lang_resolve import (
        _C_SUFFIXES, STUDY_SUFFIXES, SourceDiscoveryLimitError, _iter_source_files,
        _type_pattern, _const_pattern, language_for_path,
    )
    explicit = kwargs.get("files")
    if explicit is None:
        suffixes = frozenset(STUDY_SUFFIXES | _C_SUFFIXES) if kwargs.get("include_c") else None
        try:
            files = _iter_source_files(Path(kwargs.get("scope") or root), max_files=4001, suffixes=suffixes)
            if len(files) > 4000:
                raise SourceDiscoveryLimitError("directory source candidate limit exceeded")
        except SourceDiscoveryLimitError as error:
            return LangResolution(unresolved=[
                {"name": name, "language": "", "reason": str(error)} for name in names
            ])
    else:
        files = list(explicit)[:4000]
    found = LangResolution()
    for path in files:
        result = resolve_identifiers(root, names, files=[path], include_c=kwargs.get("include_c", False))
        # Also refuse repeated regex-only type/constant declarations within
        # one file: the legacy fallback emits just the first such match.
        try:
            relative = Path(path).relative_to(root).as_posix()
        except ValueError:
            continue
        text = read_contained(root, relative, max_chars=MAX_SOURCE_BYTES, newline="")
        language = language_for_path(path, content=text, include_c=kwargs.get("include_c", False))
        ambiguous = set()
        if text is not None and language:
            for item in result.items:
                if item.definition_id:
                    continue  # exact physical declarations do not use regex recovery
                pattern = (_type_pattern(language, item.name) if item.kind == "struct" else
                           _const_pattern(language, item.name) if item.kind == "macro" else None)
                if pattern is not None and sum(1 for _ in pattern.finditer(text)) > 1:
                    ambiguous.add(item.name)
        found.items.extend(item for item in result.items if item.name not in ambiguous)
        found.unresolved.extend(result.unresolved)
        found.related_docs.extend(result.related_docs)
    associations = {name: [item for item in found.items if _matches_identifier(name, item)] for name in names}
    admitted = {id(item) for matches in associations.values() for item in matches}
    reasons = {row.get("name"): row for row in found.unresolved}
    return LangResolution(
        items=[item for item in found.items if id(item) in admitted],
        unresolved=[reasons.get(name, {"name": name, "language": "", "reason": "qualified source binding unavailable"})
                    for name in names if not associations[name]], related_docs=found.related_docs)


def _material_key(item: StudyItem, label: str) -> tuple:
    return label, item.file, item.line, item.name, item.definition, item.definition_id


def _identifier_job_name(item: StudyItem) -> str | None:
    """Use resolved occurrence metadata, not the spelling of a request alias."""
    if not isinstance(item.name, str) or not item.name.strip():
        return None
    if item.definition_id and item.qualified_name:
        return item.qualified_name
    name = item.name.replace("::", ".")
    if item.kind == "function":
        # lang_resolve's inventory-backed function producer keeps class_name
        # here; calls are a separate field. Multiple possible parents do not
        # establish one canonical occurrence and must not mint an allowance.
        parents = item.related_items
        if (not isinstance(parents, (list, tuple)) or len(parents) > 1
                or any(not isinstance(parent, str) or not parent.strip() for parent in parents)):
            return None
        if parents and "." not in name:
            name = parents[0].replace("::", ".") + "." + name
    return name


def _job_descriptors(
    plan: _SourcePlan, requests: tuple[KnowledgeRequest, ...], *, roots: dict[str, Path],
) -> dict[str, tuple[StudyJobDescriptor, ...]]:
    """Describe already-resolved materials, never refresh their captured stamps.

    Packet numbering, binding IDs, request IDs and question wording are not
    semantic spending identities. Each resolved document retains its own
    lineage so adding a document or splitting a packet cannot renew an old
    document's allowance. Generation changes retain the same lineage budget.
    """
    by_id = {item.id: item for item in plan.items}
    descriptors = {}
    material_jobs = {}
    for request in requests:
        if request.kind != "target_study" or request.request_id in plan.unavailable:
            continue
        required = plan.request_items.get(request.request_id, frozenset())
        if not required:
            continue
        jobs = []
        request_material_jobs = {}
        for item_id in sorted(required):
            item = by_id.get(item_id)
            label = plan.material_roots.get(item_id)
            root = roots.get(label) if label is not None else None
            identity = plan.expected.get(item_id)
            if (item is None or root is None or not isinstance(identity, SourceIdentity)
                    or type(item.line) is not int or item.line < 1
                    or not item.file or not item.kind or not item.definition):
                break
            association: tuple[str, ...]
            if request.resolution == "identifier":
                if not _matches_identifier(request.subject, item):
                    break
                canonical_name = _identifier_job_name(item)
                if canonical_name is None:
                    break
                association = ("identifier", canonical_name)
            elif request.resolution == "concept" and item.kind == "documentation":
                # The concept text is a question about this document, not a
                # new semantic allowance for an identical document occurrence.
                association = ("documentation",)
            else:
                break
            lineage_record = (str(root), label, item.file, item.kind, association)
            lineage = sha256(json.dumps(lineage_record, separators=(",", ":")).encode()).hexdigest()
            generation_record = (
                lineage, item.line, sha256(item.definition.encode()).hexdigest(),
                identity.sha256, identity.version,
            )
            generation = sha256(json.dumps(generation_record, separators=(",", ":")).encode()).hexdigest()
            job = StudyJobDescriptor(lineage, generation)
            jobs.append(job)
            request_material_jobs[item_id] = job
        else:
            descriptors[request.request_id] = tuple(sorted(set(jobs), key=lambda job: (job.lineage, job.generation)))
            material_jobs.update(request_material_jobs)
    plan.material_jobs = material_jobs
    return descriptors


def _packet_job_descriptors(
    plan: _SourcePlan, requests: tuple[KnowledgeRequest, ...], packet: SubjectPacket,
) -> tuple[StudyJobDescriptor, ...] | None:
    """Charge only requested materials actually supplied by this split packet.

    Origin context remains part of the frozen input scope, but cannot stand in
    for a requested declaration/document. Excluded or omitted documents do not
    consume a job admission merely because another part of their request ran.
    """
    if not requests:
        return None
    supplied = {material.source_item_id for material in packet.materials if material.source_item_id}
    jobs = set()
    for request in requests:
        admitted_jobs = plan.jobs.get(request.request_id)
        present = supplied & plan.request_items.get(request.request_id, frozenset())
        if not admitted_jobs or not present:
            return None
        for item_id in present:
            job = plan.material_jobs.get(item_id)
            if job is None or job not in admitted_jobs:
                return None
            jobs.add(job)
    return tuple(sorted(jobs, key=lambda job: (job.lineage, job.generation)))


def _prepare(requests: tuple[KnowledgeRequest, ...], runtime: AuditKnowledgeRuntime,
             config: OrchestratorConfig) -> _SourcePlan:
    from .orchestrator import StudyRequest, _resolve_scoped

    target_root = Path(config.target_path).resolve()
    study_root = Path(config.study_root or config.target_path).resolve()
    label = "target" if target_root == study_root else "study"
    runtime.bindings.register_root(label, study_root)
    plan = _SourcePlan([], {}, {}, {}, {}, {})
    groups: dict[str, list[KnowledgeRequest]] = {}
    origin_cache: dict[tuple, SubjectMaterial | None] = {}
    for request in requests:
        origin = request.origin
        key = (origin.file, origin.function, origin.line_start, origin.line_end, origin.source_identity)
        if key not in origin_cache:
            before = capture_source_identity(target_root, origin.file)
            text = read_contained(target_root, origin.file, max_chars=MAX_SOURCE_BYTES, newline="")
            after = capture_source_identity(target_root, origin.file)
            material = None
            if (origin.source_identity is not None and before == after == origin.source_identity
                    and text is not None and 0 < origin.line_start <= origin.line_end):
                raw = join_lf_slice(text.replace("\r\n", "\n"), origin.line_start - 1, origin.line_end)
                if raw:
                    identity = sha256(repr(key).encode()).hexdigest()[:24]
                    material = SubjectMaterial("origin-" + identity, origin.file, origin.line_start,
                                               origin.function, raw[:800], len(raw) > 800)
            origin_cache[key] = material
        material = origin_cache[key]
        if material is None:
            plan.unavailable[request.request_id] = "source_changed_before_study"
            plan.request_items[request.request_id] = frozenset()
            continue
        plan.request_context[request.request_id] = (material,)
        assert origin.source_identity is not None
        plan.expected[material.material_id] = origin.source_identity
        physical = confine(target_root, origin.file)
        translated = ""
        if physical is not None:
            try:
                translated = physical.resolve().relative_to(study_root).as_posix()
            except ValueError:
                # Corpus targets may be independent full-file copies. The
                # relative origin name is only a candidate: require the same
                # complete bytes and stable original identities on both roots.
                study_before = capture_source_identity(study_root, origin.file)
                target_now = capture_source_identity(target_root, origin.file)
                study_after = capture_source_identity(study_root, origin.file)
                target_after = capture_source_identity(target_root, origin.file)
                if (study_before is not None and study_before == study_after
                        and target_now == target_after == origin.source_identity
                        and study_before.sha256 == origin.source_identity.sha256):
                    translated = origin.file
                    anchor_id = "focus-" + material.material_id
                    anchor = replace(material, material_id=anchor_id, source_root=label)
                    plan.request_context[request.request_id] = (material, anchor)
                    plan.expected[anchor_id] = study_before
                    # Both independently bound full-file identities must stay
                    # current through dispatch and answer admission, including
                    # when resolution selected a definition in another file.
                    plan.focus_context[request.request_id] = (material.material_id, anchor_id)
        groups.setdefault(translated, []).append(request)

    items: dict[tuple, StudyItem] = {}
    all_names = list(dict.fromkeys(r.subject for r in requests if r.resolution == "identifier"))
    resolution_cache: dict[tuple, LangResolution] = {}
    current_files: dict[tuple[str, str], tuple[SourceIdentity, LangResolution]] = {}
    concept_docs: dict[str, list[dict]] = {}

    def resolve(root: Path, names: list[str], **kwargs) -> LangResolution:
        scope = kwargs.get("files")
        key = (str(root), str(kwargs.get("scope") or root),
               None if scope is None else tuple(sorted(str(p) for p in scope)))
        if key not in resolution_cache:
            resolution_cache[key] = _safe_resolve(root, all_names, **kwargs)
        found = resolution_cache[key]
        selected = [item for item in found.items if any(_matches_identifier(name, item) for name in names)]
        return LangResolution(items=selected, unresolved=[row for row in found.unresolved if row["name"] in names],
                              related_docs=found.related_docs)


    def add(item: StudyItem, root_label: str, subject: str | None = None) -> str | None:
        root = target_root if root_label == "target" else study_root
        if not isinstance(item.file, str) or confine(root, item.file) is None or not item.definition:
            return None
        before = capture_source_identity(root, item.file)
        if subject is not None:
            # Re-extract in the current file: a body can stay identical while
            # its enclosing class (and therefore qualified identity) changes.
            file_key = (root_label, item.file)
            if before is None:
                return None
            if file_key not in current_files:
                current_files[file_key] = (before, _safe_resolve(root, all_names, files=[root / item.file], include_c=True))
            cached_identity, current = current_files[file_key]
            if cached_identity != before or not any(
                    _matches_identifier(subject, found)
                    and _material_key(found, root_label) == _material_key(item, root_label)
                    for found in current.items):
                return None
        after = capture_source_identity(root, item.file)
        if before is None or before != after:
            return None
        key = (*_material_key(item, root_label), before)
        if key not in items:
            item_id = "source-" + sha256(repr(key).encode()).hexdigest()[:32]
            items[key] = replace(item, id=item_id)
            plan.material_roots[item_id] = root_label
            plan.expected[item_id] = before
        return items[key].id

    for source_file, group in groups.items():
        identifiers = [r for r in group if r.resolution == "identifier"]
        names = list(dict.fromkeys(r.subject for r in identifiers))
        resolved = LangResolution()
        remaining = names
        if source_file and names:
            origin_path = confine(study_root, source_file)
            focused = [origin_path] if origin_path is not None and origin_path.is_file() else []
            focused.extend(include_scope_files(study_root, source_file))
            if study_root==target_root:
                from .original_glance_members import original_full_focus_files
                for original_request in identifiers:
                    focused.extend(original_full_focus_files(runtime,original_request))
            if focused:
                resolved = resolve(study_root, names, files=list(dict.fromkeys(focused)), include_c=True)
                remaining = [r["name"] for r in resolved.unresolved]
        if remaining:
            views = [StudyRequest(r.subject, source_file, r.origin.function,
                                  priority=r.priority, resolution=r.resolution, context=r.context) for r in identifiers]
            fallback = _resolve_scoped(study_root, remaining, views, resolve, include_c=True)
            resolved.items.extend(fallback.items)
        for request in identifiers:
            candidates = {_material_key(item, label): item for item in resolved.items
                          if _matches_identifier(request.subject, item)}
            if len(candidates) != 1:
                plan.unavailable[request.request_id] = (
                    "ambiguous_identifier_material" if candidates else "source_subject_unresolved_in_bounded_scope")
                plan.request_items[request.request_id] = frozenset()
                continue
            item_id = add(next(iter(candidates.values())), label, request.subject)
            plan.request_items[request.request_id] = frozenset((item_id,)) if item_id else frozenset()
            if item_id is None:
                plan.unavailable[request.request_id] = "source_material_outside_study_root"
        for request in (r for r in group if r.resolution == "concept"):
            if request.subject not in concept_docs:
                concept_docs[request.subject] = resolve_concept_docs(study_root, [request.subject])
            ids = []
            for doc in concept_docs[request.subject]:
                path = Path(doc.get("file", ""))
                try:
                    rel = path.resolve().relative_to(study_root).as_posix()
                except (ValueError, OSError):
                    continue
                text = read_contained(study_root, rel, max_chars=8192, newline="")
                if text:
                    item_id = add(StudyItem("", "documentation", request.subject, rel, line=1,
                                            definition=text.replace("\r\n", "\n")), label)
                    if item_id:
                        ids.append(item_id)
            plan.request_items[request.request_id] = frozenset(ids)
            if not ids:
                plan.unavailable[request.request_id] = "source_concept_documentation_unavailable"
    from .original_glance_members import extend_original_full_source_context
    extend_original_full_source_context(runtime,requests,plan)
    plan.items = list(items.values())
    from .original_glance_members import original_full_request_pending
    if (getattr(runtime, "study_jobs_enabled", False) is True
            or runtime._accounting_config is not None
            and not any(original_full_request_pending(runtime, request) for request in requests)):
        plan.jobs = _job_descriptors(plan, requests, roots={"target": target_root, label: study_root})
    return plan


class _ReplaySubjects(StudySubjects):
    """Retry the original supplied packet, without resolving or rebinding it."""

    def __init__(self, packet: SubjectPacket, *, on_update):
        super().__init__(packet.subjects, on_update=on_update)
        self._original_packet = packet

    def prepare(self, focus, context) -> SubjectPacket:
        if set(self.pending_ids()) != {subject.request_id for subject in self._original_packet.subjects}:
            return SubjectPacket((), ())
        return self._original_packet


def study_batch(batch, runtime: AuditKnowledgeRuntime, config: OrchestratorConfig,
                result: OrchestratorResult, *, checklist: dict,
                should_stop: Callable[[], bool], throttle=None,
                _replay: tuple[_SourcePlan, SubjectPacket] | None = None) -> None:
    """Resolve and explain typed subjects using the run's existing Phase 2."""
    from .orchestrator import _client_class_cost, _run_llm_client
    from core.concepts.study import run_phase2
    from core.concepts.subject_study import SubjectDispatchRefused

    requests = tuple(r for r in batch if isinstance(r, KnowledgeRequest) and r.kind == "target_study")
    from .original_glance_members import original_full_request_pending
    full_requests=tuple(request for request in requests if original_full_request_pending(runtime,request))
    ordinary_requests=tuple(request for request in requests if not original_full_request_pending(runtime,request))
    # Partition exact occurrences BEFORE any ordinary factory registration.
    # Family labels do not grant Full: its private publication reader does.
    if full_requests and ordinary_requests:
        if _replay is not None:
            raise ValueError("original_mixed_family_replay_unavailable")
        study_batch(ordinary_requests,runtime,config,result,checklist=checklist,
                    should_stop=should_stop,throttle=throttle)
        study_batch(full_requests,runtime,config,result,checklist=checklist,
                    should_stop=should_stop,throttle=throttle)
        return
    enabled = getattr(runtime, "study_jobs_enabled", False) is True
    if enabled and _replay is None:
        replays, requests = runtime.source_dispatch_replays(requests)
        for original, packet, prepared in replays:
            if not isinstance(prepared, _SourcePlan) or not isinstance(packet, SubjectPacket):
                runtime.record_source_answers(tuple(SubjectExplanation(
                    request.request_id, "unavailable", "", "source_study_replay_unavailable", (),
                    producer="pipeline") for request in original))
                continue
            study_batch(original, runtime, config, result, checklist=checklist,
                        should_stop=should_stop, throttle=throttle, _replay=(prepared, packet))
    if not requests:
        return
    requested = tuple(StudySubject(r.request_id, r.subject, r.context, r.resolution, r.origin.file) for r in requests)
    notify = getattr(runtime, "notify", None)
    subjects = StudySubjects(requested, on_update=notify)
    tracked = False
    client: Any = None
    before = 0.0

    def unavailable(reason: str) -> None:
        pending = set(subjects.pending_ids())
        if enabled and reason not in {"source_study_stopped", "source_study_interrupted"}:
            pending.difference_update(runtime.transient_source_request_ids())
        subjects.unavailable(SubjectPacket(tuple(s for s in requested if s.request_id in pending), ()), reason)

    try:
        if should_stop():
            unavailable("source_study_stopped")
            return
        plan = _prepare(requests, runtime, config) if _replay is None else _replay[0]
        if _replay is None:
            def original_source_answers(packet,response,answers):
                if runtime._accounting_config is not None:
                    if full_requests:
                        from .original_full_publication import original_full_publication_current
                        if any(original_full_publication_current(runtime,request) is None for request in requests):
                            raise ValueError("original_full_answer_publication_changed_before_binding")
                    from .knowledge_resume_normal import bind_original_source_answers
                    if bind_original_source_answers(runtime,subjects,packet,response,answers) is not True:
                        raise ValueError("original_source_answer_return_binding_unavailable")
            def bind_source_packet(packet):
                # SubjectStudy deduplicates equal context fragments by text,
                # not identity. Restore only our mandatory original anchors
                # before the existing binder checks their captured identities.
                # A selected declaration cannot silently replace that receipt.
                mandatory = {material.material_id: material
                    for subject in packet.subjects
                    for material in plan.request_context.get(subject.request_id, ())
                    if material.material_id in plan.focus_context.get(subject.request_id, ())}
                supplied = {material.source_item_id or material.material_id for material in packet.materials}
                packet = replace(packet, materials=packet.materials + tuple(
                    material for identity, material in mandatory.items() if identity not in supplied))
                bound = runtime.bindings.bind(packet, expected=plan.expected)
                present = {material.source_item_id or material.material_id for material in bound.materials}
                if any(not set(plan.focus_context.get(subject.request_id, ())) <= present
                       for subject in packet.subjects):
                    raise ValueError("source_focus_identity_changed_before_study")
                return bound
            subjects = StudySubjects(requested, bind_packet=bind_source_packet,
                                     request_items=plan.request_items, material_roots=plan.material_roots,
                                     request_context=plan.request_context, on_update=notify,
                                     on_record=(original_source_answers if runtime._accounting_config is not None else None))
        else:
            subjects = _ReplaySubjects(_replay[1], on_update=notify)
        if runtime._accounting_config is not None and _replay is None:
            if full_requests:
                _register_original_full_source(runtime,subjects,requests,plan)
            else:
                _register_original_ordinary_source(runtime,subjects,requests,plan)
        runtime.track_source_job(subjects)
        tracked = True
        for request_id, reason in plan.unavailable.items():
            subjects.unavailable(SubjectPacket(tuple(s for s in requested if s.request_id == request_id), ()), reason)
        if not any(plan.request_items.values()) or should_stop():
            unavailable("source_study_stopped" if should_stop() else "source_subject_unresolved")
            return
        if getattr(config, "llm_budget_client", None) is None:
            unavailable("source_study_budget_client_unavailable")
            return
        client = _run_llm_client(config)
        before = _client_class_cost(client, "study")
        by_id = {r.request_id: r for r in requests}

        class StudyClient:
            def __getattr__(self, name):
                return getattr(client, name)

            def generate_structured(self, *args, **kwargs):
                if runtime._accounting_config is not None:
                    # Original prepared SDK admission owns one nonstreaming completion.
                    kwargs["stream"] = False
                packet = subjects.current_packet()
                submitted = tuple(by_id[s.request_id] for s in packet.subjects if s.request_id in by_id) if packet else ()
                gate = throttle.acquire_sync(low_priority=True) if throttle is not None else nullcontext()
                with gate:
                    if should_stop():
                        raise SubjectDispatchRefused("source_study_stopped")
                    if not submitted or packet is None or len(submitted) != len(packet.subjects):
                        raise SubjectDispatchRefused("source_dispatch_packet_unavailable")
                    if _replay is not None and packet != _replay[1]:
                        raise SubjectDispatchRefused("source_study_replay_packet_changed")
                    from .knowledge_calls import KnowledgeCallRefused, observed_client, owned_call_scope
                    reason = "source_study_admission_refused"
                    lease = None
                    try:
                        if (getattr(runtime, "study_jobs_enabled", False) is True
                                or runtime._accounting_config is not None and not full_requests):
                            jobs = _packet_job_descriptors(plan, submitted, packet)
                            if jobs is None:
                                raise SubjectDispatchRefused("source_study_job_identity_unavailable")
                            begin=(runtime.begin_source_dispatch if runtime._accounting_config is None
                                else lambda **kw:(runtime.begin_original_full_source_dispatch if full_requests
                                    else runtime.begin_original_ordinary_source_dispatch)(subjects=subjects,**kw))
                            lease, reason = begin(
                                requests=submitted, packet=packet, jobs=jobs,
                                owner_id=runtime.source_job_owner(subjects),
                            )
                            if lease is None:
                                if reason == "study_job_dispatch_live":
                                    if not runtime.defer_live_source_dispatch(
                                        requests=submitted, packet=packet, jobs=jobs, replay_context=plan,
                                    ):
                                        reason = "source_study_pending_registration_refused"
                                raise SubjectDispatchRefused(reason)

                        def admit(purpose, method):
                            nonlocal reason
                            if should_stop():
                                reason = "source_study_stopped"
                                return False
                            admitted, reason = runtime.bindings.admit_inputs(packet.materials)
                            if not admitted:
                                return False
                            reason = "source_study_admission_refused"
                            if lease is None:
                                return runtime.admit_source_attempt(submitted)
                            return runtime.admit_source_attempt(submitted, dispatch_lease=lease)

                        def unobserved_attempts():
                            if lease is not None:
                                runtime.mark_source_dispatch_unknown(lease)
                            keys = {(r.origin.file, r.origin.function, r.origin.line_start) for r in submitted}
                            for file, function, line in sorted(keys):
                                runtime.mark_call_count_unknown(
                                    {"file": file, "name": function, "line_start": line},
                                    reason="opaque_study_client_attempts")

                        def dispatch_valid():
                            nonlocal reason
                            if runtime.client_lifetime_valid() is not True:
                                reason = "source_study_stopped"
                                return False
                            try:
                                if runtime.source_dispatch_valid(lease) is not None:
                                    reason = "source_study_dispatch_validity_unavailable"
                                    return False
                            except KnowledgeCallRefused as error:
                                reason = error.reason
                                raise
                            return True

                        def native_dispatch_valid():
                            # Pure locked-SDK validity; original physical source
                            # preflight remains dispatch_valid in actual PRE.
                            return (runtime.client_lifetime_valid() is True
                                and runtime.original_source_study_dispatch_current(submitted,lease))

                        packet_key = json.dumps(sorted({r.request_id for r in submitted}), separators=(",", ":"))
                        with owned_call_scope(
                            admit, work_id=(lease.lease_id if lease is not None else
                                            "study:" + sha256(packet_key.encode()).hexdigest()),
                            beneficiaries=tuple(dict.fromkeys(r.origin.pass_id for r in submitted)),
                            validity=((native_dispatch_valid if runtime._accounting_config is not None else dispatch_valid)
                                if lease is not None else runtime.client_lifetime_valid),
                            preparation_validity=(dispatch_valid if runtime._accounting_config is not None and lease is not None else None),
                            on_unobserved_attempts=unobserved_attempts,
                            attempt_observer_factory=(None if runtime._accounting_config is None else
                                lambda actual_client,scope:_make_original_source_preparation(
                                    runtime,submitted,packet,lease,actual_client,scope)),
                        ):
                            from .knowledge_calls import _current
                            original_call=(_original_full_source_call(runtime,subjects,submitted,packet,lease,client,_current.get())
                                if full_requests and runtime._accounting_config is not None else nullcontext(None))
                            with original_call as actual_full_source:
                                response=observed_client(client,purpose="study").generate_structured(*args,**kwargs)
                                if actual_full_source is not None:
                                    _capture_original_full_source_native_return(actual_full_source,response)
                                if runtime._accounting_config is not None:
                                    from .knowledge_resume_normal import capture_original_source_return
                                    if capture_original_source_return(runtime,subjects,packet,response,lease,_current.get()) is not True:
                                        raise ValueError("original_source_return_capture_unavailable")
                                return response
                    except KnowledgeCallRefused as error:
                        raise SubjectDispatchRefused(reason) from error
                    finally:
                        # This finally belongs to the actual invocation. The
                        # outer study phase can finish while its daemon call
                        # is still alive; finish_source_job is not retirement.
                        if lease is not None:
                            runtime.finish_source_dispatch(lease)

        run_phase2(plan.items, str(config.study_root or config.target_path), StudyClient(),
                   source_root=str(config.study_root or config.target_path), subjects=subjects,
                   should_stop=should_stop)
        unavailable("source_study_stopped" if should_stop() else "source_subject_unresolved")
    except Exception as error:
        from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
        if isinstance(error,(LLMBudgetExceededError,LLMCallAdmissionRefused)):
            raise  # Original source worker typed stop, not optional failure data.
        unavailable("source_study_failed")
        logger.debug("typed source-study batch failed", exc_info=True)
    except BaseException:
        unavailable("source_study_interrupted")
        raise
    finally:
        try:
            spent = max(0.0, _client_class_cost(client, "study") - before) if client is not None else 0.0
            if spent:
                with result._lock:
                    result.total_cost_usd += spent
                result.cost_tracker.record_call("study", cost_usd=spent)
        finally:
            if tracked:
                runtime.finish_source_job(subjects)
            else:
                runtime.record_source_answers(subjects.drain_updates())


_ORDINARY_SOURCE_PRODUCERS: dict[int, _OriginalOrdinarySourceProducer] = {}
_ORDINARY_SOURCE_LOCK=RLock()


@dataclass(frozen=True)
class _OriginalOrdinarySourceProducer:
    runtime_ref: object
    subjects_ref: object
    requests: tuple
    plan: object
    request_pins: tuple

    @property
    def runtime(self):return self.runtime_ref()

    @property
    def subjects(self):return self.subjects_ref()


def _ordinary_request_pin(request):
    origin=request.origin
    identity=origin.source_identity
    return (request.request_id,request.kind,request.subject,request.context,request.resolution,
        origin.pass_id,origin.file,origin.function,origin.line_start,origin.line_end,
        None if identity is None else (identity.sha256,tuple(identity.version)))


def _register_original_ordinary_source(runtime,subjects,requests,plan):
    # Selected only at this module's actual original non-replay constructor
    # site. Generic begin_source_dispatch/Full callers never invoke this site.
    from weakref import ref
    from .original_glance_members import original_full_request_pending
    if any(original_full_request_pending(runtime,request) for request in requests):
        raise ValueError("original_full_requests_require_private_publication")
    if type(subjects) is not StudySubjects:
        raise ValueError("original_ordinary_study_subjects_unavailable")
    with runtime._lock:
        if any(runtime._requests.get(request.request_id) is not request for request in requests):
            raise ValueError("original_ordinary_request_not_issued")
    key=id(subjects)
    def retired(original):
        with _ORDINARY_SOURCE_LOCK:
            previous=_ORDINARY_SOURCE_PRODUCERS.get(key)
            if previous is not None and previous.subjects_ref is original:
                _ORDINARY_SOURCE_PRODUCERS.pop(key,None)
    descriptor=_OriginalOrdinarySourceProducer(ref(runtime),ref(subjects,retired),tuple(requests),plan,
        tuple(_ordinary_request_pin(request) for request in requests))
    with _ORDINARY_SOURCE_LOCK:
        if key in _ORDINARY_SOURCE_PRODUCERS or len(_ORDINARY_SOURCE_PRODUCERS)>=4096:
            raise ValueError("original_ordinary_study_producer_reused")
        _ORDINARY_SOURCE_PRODUCERS[key]=descriptor


def _original_ordinary_source_descriptor(runtime,subjects,requests):
    with _ORDINARY_SOURCE_LOCK:
        descriptor=_ORDINARY_SOURCE_PRODUCERS.get(id(subjects))
        if (descriptor is None or descriptor.runtime is not runtime or descriptor.subjects is not subjects
                or not requests or len({id(value) for value in requests})!=len(requests)
                or any(not any(value is original for original in descriptor.requests) for value in requests)
                or tuple(_ordinary_request_pin(value) for value in descriptor.requests)!=descriptor.request_pins):
            return None
        return descriptor


def _make_original_source_preparation(runtime,requests,packet,lease,client,scope):
    from .knowledge_resume_auxiliary import make_original_source_preparation
    return make_original_source_preparation(runtime,requests,packet,lease,client,scope)


_FULL_SOURCE_PRODUCERS: dict[int, _OriginalFullSourceProducer] = {}
_FULL_SOURCE_LOCK=RLock()

@dataclass(frozen=True,eq=False)
class _OriginalFullSourceProducer:
    runtime_ref: object
    subjects_ref: object
    requests: tuple
    plan: object
    request_pins: tuple
    publication_refs: tuple
    @property
    def publications(self):
        # Preserve every position, including a dead reference (which denies).
        # Runtime-owned private receipts retain the live answer lifetime; this
        # global descriptor must never own Runtime through a publication.
        return tuple(reference() for reference in self.publication_refs)
    @property
    def runtime(self):return self.runtime_ref()
    @property
    def subjects(self):return self.subjects_ref()


def _register_original_full_source(runtime,subjects,requests,plan):
    from weakref import ref
    from .original_full_publication import original_full_publication_current,original_full_publication_identity_current
    if type(subjects) is not StudySubjects or not requests:
        raise ValueError("original_full_study_subjects_unavailable")
    publications=tuple(original_full_publication_current(runtime,request) for request in requests)
    if any(value is None for value in publications):
        raise ValueError("original_full_study_not_privately_published")
    with runtime._lock:
        if any(runtime._requests.get(request.request_id) is not request
                or not original_full_publication_identity_current(runtime,publication,request)
                for request,publication in zip(requests,publications)):
            raise ValueError("original_full_study_currentness_changed")
    key=id(subjects)
    def retired(original):
        with _FULL_SOURCE_LOCK:
            previous=_FULL_SOURCE_PRODUCERS.get(key)
            if previous is not None and previous.subjects_ref is original:
                _FULL_SOURCE_PRODUCERS.pop(key,None)
    descriptor=_OriginalFullSourceProducer(ref(runtime),ref(subjects,retired),tuple(requests),plan,
        tuple(_ordinary_request_pin(request) for request in requests),tuple(ref(value) for value in publications))
    with _FULL_SOURCE_LOCK:
        if key in _FULL_SOURCE_PRODUCERS or len(_FULL_SOURCE_PRODUCERS)>=4096:
            raise ValueError("original_full_study_producer_reused")
        _FULL_SOURCE_PRODUCERS[key]=descriptor


def _original_full_source_descriptor(runtime,subjects,requests):
    from .original_full_publication import original_full_publication_identity_current
    with _FULL_SOURCE_LOCK:
        descriptor=_FULL_SOURCE_PRODUCERS.get(id(subjects))
        if (descriptor is None or descriptor.runtime is not runtime or descriptor.subjects is not subjects
                or not requests or len({id(value) for value in requests})!=len(requests)
                or any(not any(value is original for original in descriptor.requests) for value in requests)
                or tuple(_ordinary_request_pin(value) for value in descriptor.requests)!=descriptor.request_pins):
            return None
    if any(not original_full_publication_identity_current(runtime,publication,request)
            for request,publication in zip(descriptor.requests,descriptor.publications)):
        return None
    return descriptor


from contextvars import ContextVar
from contextlib import contextmanager
_FULL_SOURCE_CALL=ContextVar("original_full_question_source_call",default=None)

@contextmanager
def _original_full_source_call(runtime,subjects,requests,packet,lease,client,scope):
    descriptor=_original_full_source_descriptor(runtime,subjects,requests)
    if (descriptor is None or not runtime.original_full_study_dispatch_current(requests,lease)
            or runtime._source_dispatch_packets.get(lease.lease_id) is not packet):
        raise ValueError("original_full_source_native_factory_unavailable")
    state=[runtime,descriptor,subjects,tuple(requests),packet,lease,client,scope,None]
    token=_FULL_SOURCE_CALL.set(state)
    try:
        yield state
    except BaseException as primary:
        _retain_full_source_unknown(runtime,lease,primary,only_if_consumed=True)
        raise
    finally:
        _FULL_SOURCE_CALL.reset(token)


def _original_full_source_native_delegate(client,scope,method):
    state=_FULL_SOURCE_CALL.get()
    if state is None:return None
    from .knowledge_calls import _current,KnowledgeCallRefused
    from core.llm.client import _original_native_generation_delegate
    from .original_glance_members import _native_result_witness,_NativeReturn,_native_metadata
    from core.llm.providers import StructuredResponse
    from threading import Event
    runtime,descriptor,subjects,requests,packet,lease,original_client,original_scope,_=state
    if (original_client is not client or original_scope is not scope or _current.get() is not scope
            or method!="generate_structured" or state[8] is not None
            or _original_full_source_descriptor(runtime,subjects,requests) is not descriptor
            or not runtime.original_full_study_dispatch_current(requests,lease)):
        raise KnowledgeCallRefused("original_full_source_native_delegate_unavailable")
    bound=_original_native_generation_delegate(client,method)
    def invoke(*args,**kwargs):
        from .knowledge_resume_auxiliary import _OriginalSourcePreparation
        observer=kwargs.get("accounting_attempt_observer")
        if (type(observer) is not _OriginalSourcePreparation or observer.runtime is not runtime
                or observer.client is not client or observer.scope is not scope
                or observer.packet is not packet or observer.lease is not lease):
            raise KnowledgeCallRefused("original_full_source_observer_unavailable")
        response=bound(*args,**kwargs)
        result=object.__getattribute__(response,"result") if type(response) is StructuredResponse else None
        witness=None
        record=_NativeReturn(client,client._attempt_reservation_store,scope,observer,bound,
            method,response,result,witness,Event(),False)
        state[8]=record  # Retain actual returned work even if every check below fails.
        try:
            witness=_native_result_witness(result) if type(result) is dict else None
            metadata=_native_metadata(response)
            current=_original_native_generation_delegate(client,method)
            if (type(response) is not StructuredResponse or type(result) is not dict
                    or current.__func__ is not bound.__func__ or current.__self__ is not client
                    or _FULL_SOURCE_CALL.get() is not state or _current.get() is not scope):
                raise KnowledgeCallRefused("original_full_source_native_return_changed")
            runtime.source_dispatch_valid(lease)  # Outside all semantic SDK locks.
            with runtime._lock:
                if not runtime.original_full_study_dispatch_current(requests,lease):
                    raise KnowledgeCallRefused("original_full_source_return_owner_changed")
            # Frozen DATA witness records success; actual source answer issuing
            # still requires the lexical capture below plus normal settlement.
            state[8]=_NativeReturn(client,record.store,scope,observer,bound,
                method,response,result,witness,record.consumed,True,metadata)
            return response
        except BaseException as primary:
            _retain_full_source_unknown(runtime,lease,primary)
            try:primary._original_native_return=record
            except BaseException:pass
            raise
    return invoke


def _capture_original_full_source_native_return(state,response):
    from core.llm.coerce import structured_result
    from .original_glance_members import _native_result_witness,_native_metadata
    from .knowledge_calls import _current
    from core.llm.client import _original_native_generation_delegate
    if _FULL_SOURCE_CALL.get() is not state:
        raise ValueError("original_full_source_return_occurrence_changed")
    runtime,descriptor,subjects,requests,packet,lease,client,scope,record=state
    if (record is None or not record.valid or record.response is not response or record.scope is not scope
            or record.client is not client or record.store is not client._attempt_reservation_store
            or _current.get() is not scope or record.consumed.is_set()
            or structured_result(response) is not record.result
            or _native_result_witness(record.result)!=record.witness
            or _native_metadata(response)!=record.metadata):
        raise ValueError("original_full_source_return_replaced_or_mutated")
    runtime.source_dispatch_valid(lease)
    current=_original_native_generation_delegate(client,record.method)
    if current.__func__ is not record.delegate.__func__ or current.__self__ is not client:
        raise ValueError("original_full_source_delegate_changed_after_measurement")
    with runtime._lock:
        if not runtime.original_full_study_dispatch_current(requests,lease):
            raise ValueError("original_full_source_return_retired")
        record.consumed.set()


def _retain_full_source_unknown(runtime,lease,primary,*,only_if_consumed=False):
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    failures: list[tuple[BaseException, Any]] = []
    if only_if_consumed:
        try:
            with runtime._lock:
                ledger=runtime._dispatch_ledger(lease)
                original=None if ledger is None else ledger._leases.get(lease.lease_id)
                consumed=(original is not None and original.token is lease and original.counted_admissions>0)
            if not consumed:
                return
        except BaseException as error:
            # Unknown cleanup observation cannot establish no-consumption.
            failures.append((error,BaseException.__traceback__.__get__(error)))
    try:
        with runtime._lock:
            runtime._unknown_calls.update(runtime._source_dispatch_units.get(lease.lease_id,()))
    except BaseException as error:
        failures.append((error,BaseException.__traceback__.__get__(error)))
    try:
        runtime.mark_source_dispatch_unknown(lease)
    except BaseException as error:
        failures.append((error,BaseException.__traceback__.__get__(error)))
    def protected(error):
        return not isinstance(error,Exception) or isinstance(error,(LLMBudgetExceededError,LLMCallAdmissionRefused))
    if not protected(primary):
        chosen=next((value for value in failures if protected(value[0])),None)
        if chosen is not None:
            raise BaseException.with_traceback(chosen[0],chosen[1]) from primary
    for _,_ in failures:
        try:BaseException.add_note(primary,"Independent Full source unknown retention was uncertain")
        except BaseException:pass
