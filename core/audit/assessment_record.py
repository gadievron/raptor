"""Bounded historical callback assessments, separate from live authority.

A wrapper attribution or install-local MAC is not native SDK, billing, source
completion, applicability or verification authority. Reader results are history.
"""
from __future__ import annotations

from core.schema_constants import AuditStatus as _AuditStatus
_AUDIT_STATUS_FINDING = _AuditStatus.FINDING.value
_AUDIT_STATUS_SUSPICIOUS = _AuditStatus.SUSPICIOUS.value
_AUDIT_STATUS_CLEAN = _AuditStatus.CLEAN.value
_AUDIT_STATUS_DORMANT = _AuditStatus.DORMANT.value
_AUDIT_STATUS_DARK = _AuditStatus.DARK.value
_AUDIT_STATUS_ERROR = _AuditStatus.ERROR.value

from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING

from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

from core.atomic_fs import write_bytes_atomically
from core.json import dumps_canonical, loads
from core.source import open_regular_beneath

MAX_BYTES = 128 * 1024
MAX_BODY_BYTES = 64 * 1024
# Three genuine generations of at most sixteen native members. DATA only.
MAX_RECORDS = 48
ROLE = "returned-review-assessment-not-authority"


def _bounded_plain(value):
    """Reject foreign protocols/depth/size before diagnostic serialization."""
    from math import isfinite
    pending = [(value, 0)]
    nodes = text = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > 4096 or depth > 16:
            return False
        kind = type(item)
        if kind is str:
            try:
                text += len(item.encode("utf-8"))
            except UnicodeError:
                return False
            if text > MAX_BYTES:
                return False
        elif item is None or kind is bool:
            continue
        elif kind is int:
            if item.bit_length() > 256:
                return False
        elif kind is float:
            if not isfinite(item):
                return False
        elif kind is dict:
            if len(item) > 1024 or any(type(key) is not str for key in item):
                return False
            pending.extend((key, depth + 1) for key in item)
            pending.extend((child, depth + 1) for child in item.values())
        elif kind in (list, tuple):
            if len(item) > 1024:
                return False
            pending.extend((child, depth + 1) for child in item)
        else:
            return False
    return True


class _BinaryAssessmentInputs:
    """Transient contextual legacy callback inputs, never native authority."""
    def __init__(self, runtime, scope, target, origin, outcome, history, binary_return, attempt_id):
        from weakref import ref
        self.runtime = ref(runtime)
        self.scope, self.target, self.origin, self.outcome = scope, target, origin, outcome
        self.record = dumps_canonical(history.get("binary_inputs"))
        self.view_identity = scope.view_identity
        record = history.get("binary_inputs")
        ctx = scope.view_context
        self.context_owners = tuple((row["context_key"], ctx.get(row["context_key"]))
            for row in record["contexts"])
        from .knowledge_runtime import (_consume_original_binary_archive_return,
                                        _original_binary_archive_return_current)
        self.binary_return = binary_return
        self.producer_current = _original_binary_archive_return_current
        if not _consume_original_binary_archive_return(binary_return,runtime,scope,origin,
                outcome,attempt_id,history,self):
            raise ValueError("binary_assessment_not_actual_callback_return")

    def current(self):
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        from .binary_review_scope import BinaryKnowledgeOrigin, BinaryReviewPublicationScope
        from .binary_context_inputs import binary_context_record_digest
        from .continuation_context import context_spec
        scope, origin, outcome, runtime = self.scope, self.origin, self.outcome, self.runtime()
        def pinned():
            history = (outcome.review_result or {}).get("review_claims")
            from .knowledge_runtime import _original_binary_archive_return_current
            if (self.producer_current is not _original_binary_archive_return_current
                    or not self.producer_current(self.binary_return,scope,origin,outcome,self)):
                return False
            if (runtime is None or runtime._closed or runtime._accounting_config is not None
                    or type(scope) is not BinaryReviewPublicationScope
                    or type(origin) is not BinaryKnowledgeOrigin
                    or outcome.binary_publication_scope is not scope
                    or type(scope.view_context) is not dict or not self.context_owners
                    or any(scope.view_context.get(key) is not owner for key, owner in self.context_owners)
                    or scope.view_identity is not self.view_identity
                    or scope.view_identity != origin.binary_identity
                    or scope.context_digest is None or type(history) is not dict
                    or dumps_canonical(history.get("binary_inputs")) != self.record
                    or binary_context_record_digest(history.get("binary_inputs")) != scope.context_digest
                    or not scope.matches(outcome, {"file": origin.file, "name": origin.function,
                        "line_start": 0, "address": scope.address, "size": scope.size})):
                return False
            review = history.get("review")
            if type(review) is not dict:
                return False
            with runtime._lock:
                owned = runtime._binary_review_scopes.get((origin.pass_id, review.get("attempt_id")))
                return (owned is not None and owned[0] is scope and owned[1] is origin
                        and origin.pass_id not in runtime._live_input_errors)
        try:
            if not pinned():
                return False
            record = loads(self.record)
            def contexts_current():
                return all(context_spec(scope.view_context, kind=row.get("kind"),
                    version=row.get("version")) == row for row in record["contexts"])
            # Physical module/view/current context measurement outside Runtime lock.
            return (contexts_current() and scope.current(self.target)
                    and contexts_current() and pinned())
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except (AttributeError, KeyError, TypeError, ValueError, UnicodeError, OSError,
                RuntimeError, RecursionError, OverflowError):
            return False


class _IntakeOwner:
    """Run-private outcome identity, consumed only by the actual intake caller."""
    def __init__(self, outcome, origin, attempt_id, payload, descriptor, inputs, binary=None):
        from threading import Lock
        self.outcome = outcome
        self.origin = origin
        self.attempt_id = attempt_id
        self.payload = loads(dumps_canonical(payload))
        self.descriptor = dict(descriptor)
        self.inputs = tuple(inputs)
        self.binary = binary
        self.lock = Lock()
        self.consumed = False


def link_assessment_intake(out_dir, outcome, revisions):
    """Bind actual IHV revisions, never reconstruct an owner from a descriptor."""
    from .original_binary_archive import record_original_binary_archive_intake as record_original_binary_archive_intake
    if ((_binary_call_args:=(out_dir,outcome,revisions)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_archive','record_original_binary_archive_intake') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]:
        return
    owner = getattr(outcome, "_returned_assessment_owner", None)
    if out_dir is None or type(owner) is not _IntakeOwner or owner.outcome is not outcome:
        return
    with owner.lock:
        if owner.consumed:
            return
        owner.consumed = True
    from .orchestrator import _extract_all_hypotheses
    from .refutation_source import capture_source_identity
    from .claims import ClaimRevision
    expected = owner.payload["returned_candidates"]
    if (str(Path(out_dir).resolve()) != owner.payload["run_path"]
            or (outcome.file, outcome.function, outcome.line)
            != (owner.origin.file, owner.origin.function, owner.origin.line_start)
            or outcome.body != owner.payload["body"] or _extract_all_hypotheses(outcome) != expected
            or len(revisions) != len(expected)
            or any(type(revision) is not ClaimRevision or revision.hypothesis != candidate
                   or (revision.file, revision.function, revision.line_start)
                   != (owner.origin.file, owner.origin.function, owner.origin.line_start)
                   for revision, candidate in zip(revisions, expected))
            or any(capture_source_identity(item.root, item.file) != item.source_identity for item in owner.inputs)
            or owner.binary is not None and not owner.binary.current()):
        return
    from .record import append_audit_log
    try:
        append_audit_log(Path(out_dir), {"action": "returned_assessment_intake",
            "review_pass_id": owner.origin.pass_id, "attempt_id": owner.attempt_id,
            "assessment_record": owner.descriptor,
            "claims": [{"reference": revision.reference(), "hypothesis": revision.hypothesis}
                       for revision in revisions]})
    except (OSError, ValueError, TypeError, UnicodeError):
        # The missing authenticated edge remains unavailable to the reader.
        return


def retain_assessment(out_dir, outcome, *, origin, attempt_id, history, inputs, observed,
                      binary_runtime=None, binary_scope=None, binary_target=None, binary_return=None):
    """Retain a source-bound wrapper callback result as non-authoritative data.

    ``observed`` is attribution by this call site, never SDK attestation or an
    admission capability. No reader uses this archive to issue live authority.
    """
    unavailable = {"state": "unavailable", "role": ROLE}
    from .knowledge_requests import KnowledgeOrigin
    from .orchestrator import ReviewOutcome
    from .refutation_source import SourceIdentity
    from .review_input_scope import CapturedReviewInput
    from .binary_review_scope import BinaryKnowledgeOrigin, BinaryReviewPublicationScope
    from .knowledge_runtime import AuditKnowledgeRuntime
    binary_origin = type(origin) is BinaryKnowledgeOrigin
    if (type(outcome) is not ReviewOutcome
            or not (type(origin) is KnowledgeOrigin and type(origin.source_identity) is SourceIdentity
                    or binary_origin and origin.source_identity is None
                    and type(binary_runtime) is AuditKnowledgeRuntime
                    and binary_runtime._accounting_config is None
                    and type(binary_scope) is BinaryReviewPublicationScope)
            or type(history) is not dict or type(attempt_id) is not str
            or len(attempt_id) != 32 or any(char not in "0123456789abcdef" for char in attempt_id)
            or type(inputs) not in (tuple, list) or len(inputs) > 32
            or any(type(item) is not CapturedReviewInput for item in inputs)):
        return {**unavailable, "reason": "assessment-input-shape-unavailable"}
    if (not _bounded_plain(history) or type(outcome.review_result) is not dict
            or not _bounded_plain(outcome.review_result)
            or not _bounded_plain({"hypothesis": outcome.hypothesis,
                                   "hypotheses": outcome.hypotheses})):
        return {**unavailable, "reason": "assessment-record-shape-or-bound-unavailable"}
    if observed is not True:
        return {**unavailable, "reason": "unobserved-return"}
    try:
        if type(outcome.body) is not str or len(outcome.body.encode("utf-8")) > MAX_BODY_BYTES:
            return {**unavailable, "reason": "assessment-body-limit"}
    except UnicodeError:
        return {**unavailable, "reason": "assessment-body-encoding"}
    if not isinstance(history.get("review"), dict) or out_dir is None:
        return {**unavailable, "reason": "assessment-review-attribution-unavailable"}
    if ((outcome.file, outcome.function) != (origin.file, origin.function)
            or outcome.line not in (0, origin.line_start)
            or (outcome.review_result or {}).get("status") != outcome.status):
        return {**unavailable, "reason": "return-origin-or-status-mismatch"}
    from .refutation_source import capture_source_identity

    binary = None
    if binary_origin:
        from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
        try:
            binary = _BinaryAssessmentInputs(binary_runtime, binary_scope, binary_target,
                                             origin, outcome, history, binary_return, attempt_id)
        except (LLMBudgetExceededError, LLMCallAdmissionRefused):
            raise
        except (AttributeError, KeyError, TypeError, ValueError, UnicodeError, RecursionError):
            return {**unavailable, "reason": "binary-assessment-inputs-unavailable"}

    def current():
        sources_current = all(capture_source_identity(item.root, item.file) == item.source_identity
                              for item in inputs)
        return sources_current and (binary.current() if binary is not None
                                    else origin.source_identity is not None)

    source_bound = bool(inputs) and any(item.file == origin.file and item.source_identity == origin.source_identity
                                        for item in inputs)
    if (not (binary is not None or source_bound) or not current()):
        return {**unavailable, "reason": "assessment-inputs-unavailable-or-changed"}
    from .orchestrator import _extract_all_hypotheses
    payload = {"schema_version": 1, "role": ROLE, "run_path": str(Path(out_dir).resolve()),
               "origin": asdict(origin), "attempt_id": attempt_id, "status": outcome.status,
               "body": outcome.body, "hypothesis": outcome.hypothesis,
               "hypotheses": outcome.hypotheses, "returned_candidates": _extract_all_hypotheses(outcome),
               "declared_class": {key: outcome.review_result[key] for key in ("cwe", "cwe_class")
                                  if key in outcome.review_result},
               "source_inputs": history.get("source_inputs"),
               **({"binary_inputs": history.get("binary_inputs")} if binary is not None else {}),
               "delivered_context": outcome.review_result.get("external_context_delivery", []),
               "authoritative": False, "native_sdk_attested": False}
    if not _bounded_plain(payload):
        return {**unavailable, "reason": "assessment-record-shape-or-bound-unavailable"}
    try:
        raw = dumps_canonical(payload).encode("utf-8")
        if len(raw) > MAX_BYTES:
            return {**unavailable, "reason": "assessment-record-limit"}
        relative = "review-assessments/" + attempt_id + ".json"
        write_bytes_atomically(Path(out_dir) / relative, raw, root=out_dir, replace=False, mode=0o600)
        stream = open_regular_beneath(out_dir, relative, "rb")
        if stream is None:
            return {**unavailable, "reason": "assessment-readback-unavailable"}
        with stream:
            if stream.read(MAX_BYTES + 1) != raw:
                return {**unavailable, "reason": "assessment-readback-mismatch"}
        if not current():
            return {**unavailable, "reason": "assessment-inputs-changed-after-retention"}
    except (OSError, ValueError, TypeError, UnicodeError):
        return {**unavailable, "reason": "assessment-retention-unavailable"}
    descriptor = {"state": "recorded", "role": ROLE, "path": relative, "sha256": sha256(raw).hexdigest()}
    setattr(outcome, "_returned_assessment_owner", _IntakeOwner(
        outcome, origin, attempt_id, payload, descriptor, inputs, binary))
    return descriptor


def load_record(out_dir, descriptor, review):
    """Read an exactly linked saved record; never establish live source currentness."""
    unavailable = {"state": "unavailable", "reason": "assessment-record-unavailable"}
    if not isinstance(descriptor, dict) or descriptor.get("role") != ROLE:
        return unavailable
    if descriptor.get("state") != "recorded":
        return {"state": "unavailable", "reason": descriptor.get("reason", "assessment-record-unavailable")}
    attempt = review.get("attempt_id")
    if (not isinstance(attempt, str) or len(attempt) != 32
            or any(c not in "0123456789abcdef" for c in attempt)
            or descriptor.get("path") != "review-assessments/" + attempt + ".json"):
        return unavailable
    try:
        stream = open_regular_beneath(out_dir, descriptor["path"], "rb")
        if stream is None:
            return unavailable
        with stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES or sha256(raw).hexdigest() != descriptor.get("sha256"):
            return unavailable
        payload = loads(raw)
        if (not isinstance(payload, dict) or payload.get("schema_version") != 1
                or payload.get("role") != ROLE or payload.get("authoritative") is not False
                or payload.get("native_sdk_attested", False) is not False or not _bounded_plain(payload)
                or payload.get("run_path") != str(Path(out_dir).resolve())
                or payload.get("origin") != review.get("origin") or payload.get("attempt_id") != attempt
                or not isinstance(payload.get("body"), str)
                or len(payload["body"].encode("utf-8")) > MAX_BODY_BYTES):
            return unavailable
        return {"state": "recorded", "artifact": descriptor["path"], "native_sdk_attested": False, **payload}
    except (OSError, ValueError, TypeError, UnicodeError):
        return unavailable


def _load_assessment_records(out_dir):
    """Join saved contributors to same-run MAC journal AND actual return events."""
    from core.coverage import journal_mac
    from core.coverage.journal import entry_producer, load_entries_checked
    from .record import load_verified_audit_log
    from .review_claims import read_history

    events = load_verified_audit_log(out_dir)
    from .check_trace import _admit_claim_events
    from .claim_observations import index_claim_observations
    admitted, _, _ = _admit_claim_events(events)
    definitions = {row["claim_reference"]["revision_id"]: row["definition_sha256"]
                   for row in index_claim_observations(admitted, [])["claims"]}
    issued = {}
    conflicts = set()
    intake_links = {}
    for row in events:
        if (row.get("action") == "returned_assessment_intake"
                and isinstance(row.get("review_pass_id"), str) and isinstance(row.get("attempt_id"), str)):
            key = (row["review_pass_id"], row["attempt_id"])
            value = dumps_canonical({"assessment_record": row.get("assessment_record"), "claims": row.get("claims")})
            intake_links.setdefault(key, set()).add(value)
        event = row.get("knowledge_event", {})
        if (row.get("action") == "audit_knowledge" and isinstance(event, dict)
                and event.get("event") == "review_assessment"
                and isinstance(event.get("pass_id"), str) and isinstance(event.get("attempt_id"), str)):
            key = (event["pass_id"], event["attempt_id"])
            descriptor = event.get("assessment_record")
            if key in issued and issued[key] != descriptor:
                conflicts.add(key)
            issued[key] = descriptor
    loaded = load_entries_checked(out_dir, fresh=True)
    records, seen = [], set()
    omitted = 0
    for entry in loaded.entries:
        if (entry_producer(entry) != "audit" or journal_mac.entry_provenance(entry) != journal_mac.ROW_VERIFIED
                or entry.run_path != str(Path(out_dir).resolve()) or entry.run_id != Path(out_dir).resolve().name):
            continue
        history = read_history(entry.review_claims)
        if history is None:
            continue
        contributors = [(intake.get("review", history.get("review")), intake["claims"])
                        for intake in history["intakes"]]
        if not any(review == history.get("review") for review, _ in contributors):
            contributors.insert(0, (history.get("review"), []))
        for review, claims in contributors:
            if not isinstance(review, dict) or "assessment_record" not in review:
                continue
            origin = review.get("origin", {})
            if (not isinstance(origin, dict) or not isinstance(origin.get("pass_id"), str)
                    or not isinstance(review.get("attempt_id"), str)):
                if len(records) >= MAX_RECORDS:
                    omitted += 1
                else:
                    records.append({"state": "unavailable", "reason": "malformed-assessment-origin", "authoritative": False})
                continue
            key = (origin.get("pass_id"), review.get("attempt_id"))
            # A repeated top-level descriptor must not hide its actual intake.
            identity = (key, dumps_canonical(claims))
            if identity in seen:
                continue
            if len(records) >= MAX_RECORDS:
                omitted += 1
                continue
            # Keep deduplication bounded to retained records. Repeated retained
            # contributors do not represent additional omitted assessments.
            seen.add(identity)
            descriptor = review["assessment_record"]
            valid = ((origin.get("file"), origin.get("function"), origin.get("line_start"))
                     == (entry.file, entry.function, entry.line_start)
                     and issued.get(key) == descriptor and key in issued and key not in conflicts)
            record = load_record(out_dir, descriptor, review) if valid else {
                "state": "unavailable", "reason": "assessment-owner-or-occurrence-unavailable"}
            if record["state"] == "recorded" and claims:
                expected = record.get("returned_candidates")
                link = dumps_canonical({"assessment_record": descriptor, "claims": claims})
                from .claim_observations import _definition
                if (intake_links.get(key) != {link}
                        or not isinstance(expected, list) or len(claims) != len(expected)
                        or any(not _definition(claim.get("reference"), claim.get("hypothesis"))
                               or claim["hypothesis"] != candidate
                               or definitions.get(claim["reference"].get("revision_id")) != sha256(
                                   dumps_canonical({"definition": claim["reference"], "hypothesis": claim["hypothesis"]}).encode()).hexdigest()
                               or (claim["reference"].get("file"), claim["reference"].get("function"),
                                   claim["reference"].get("line_start"))
                               != (origin.get("file"), origin.get("function"), origin.get("line_start"))
                               for claim, candidate in zip(claims, expected))):
                    record = {"state": "unavailable", "reason": "assessment-intake-material-mismatch"}
            records.append({**record, "claims": claims, "selected_assessment": False,
                            "history_complete": history["complete"], "history_omissions": history["omissions"],
                            "currentness": "historical-only-not-revalidated", "authoritative": False})
    return {"role": ROLE, "authoritative": False, "records": records, "omitted": omitted,
            "journal_complete": loaded.complete}


def load_assessment_records(out_dir):
    """Malformed historical diagnostics cannot abort report or export."""
    try:
        projection=_load_assessment_records(out_dir)
        from .original_binary_archive import load_original_binary_archives
        extra,extra_omitted=load_original_binary_archives(out_dir)
        existing={row.get('artifact') for row in projection['records'] if type(row) is dict and type(row.get('artifact')) is str}
        extra=[row for row in extra if row.get('artifact') not in existing]
        available=max(0,MAX_RECORDS-len(projection['records']))
        projection['records'].extend(extra[:available])
        projection['omitted']+=extra_omitted+max(0,len(extra)-available)
        panel=load_returned_panel_assessments(out_dir)
        for member in [*panel['records'],*panel['unadopted']]:
            if 'source_inputs' not in member:continue
            if len(projection['records'])>=MAX_RECORDS:
                projection['omitted']+=1
                continue
            projection['records'].append({'state':'recorded','role':'original-panel-returned-source-data',
                'origin':{'pass_id':member['record_id'],'file':member['occurrence'][0],
                    'function':member['occurrence'][1],'line_start':member['occurrence'][2]},
                'status':member['status'],'body':member['body'],'hypothesis':member['hypothesis'],
                'model':member['model'],'source_inputs':member['source_inputs'],
                'claims':[],'history_complete':True,'history_omissions':[],
                'currentness':'historical-only-not-revalidated','selected_assessment':False,
                'native_sdk_attested':False,'authoritative':False})
        return projection
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return {"role": ROLE, "authoritative": False, "records": [
            {"state": "unavailable", "reason": "assessment-history-unavailable", "authoritative": False}],
            "omitted": 0, "journal_complete": False}


def assessment_record_blocks(report):
    from core.reporting.document import Block
    data = report.get("returned_reviewer_assessments")
    if not isinstance(data, dict) or data.get("role") != ROLE or not data.get("records"):
        return []
    rows = data.get("records")
    if type(rows) is not list or len(rows) > MAX_RECORDS:
        return [Block("paragraph", text="Returned assessment history unavailable: malformed record bounds.")]
    children = [Block("paragraph", text="Historical returned reviewer assessments, separate from the selected verdict and claim authority. Source currentness is not revalidated by this report; all assumptions and incomplete-history disclosures still apply. Retention does not attest native SDK execution, billing or correctness.")]
    for row in rows:
        if type(row) is not dict or not _bounded_plain(row):
            children.append(Block("paragraph", text="Returned assessment unavailable: malformed record."))
            continue
        if row.get("state") != "recorded":
            reason = row.get("reason")
            children.append(Block("paragraph", text="Returned assessment unavailable: " +
                                  (reason if type(reason) is str else "unavailable")))
            continue
        origin, body = row.get("origin"), row.get("body")
        claims, omissions = row.get("claims"), row.get("history_omissions")
        if (type(origin) is not dict or type(origin.get("pass_id")) is not str
                or len(origin["pass_id"]) > 128 or type(body) is not str
                or len(body.encode("utf-8")) > MAX_BODY_BYTES
                or type(claims) is not list or len(claims) > 64
                or type(omissions) is not list or any(type(item) is not str for item in omissions)
                or row.get("authoritative") is not False or row.get("native_sdk_attested", False) is not False):
            children.append(Block("paragraph", text="Returned assessment unavailable: malformed record."))
            continue
        children.append(Block("section", title="Returned assessment " + origin["pass_id"], children=[
            # Keep every retained character below renderer per-block limits.
            *[Block("paragraph", text=body[start:start + 8000])
              for start in range(0, len(body), 8000)],
            *([Block("paragraph",text="Recorded binary integer ABI assumptions; conditional, not verification evidence."),
                *[Block("paragraph",text=dumps_canonical(row['binary_initial_inputs'])[start:start+8000])
                  for start in range(0,len(dumps_canonical(row['binary_initial_inputs'])),8000)]]
                if type(row.get('binary_initial_inputs')) is dict
                and _bounded_plain(row['binary_initial_inputs']) else []),
            Block("paragraph", text="Contributing intake claims: " + dumps_canonical(claims)),
            Block("paragraph", text="History omissions: " + ", ".join(omissions))]))
    return [Block("section", title="Returned reviewer assessments (historical; not authoritative)", children=children)]



_PANEL_HISTORY_ROLE = 'original-returned-panel-history-not-authority'
_PANEL_HISTORY_FLAGS = {'authoritative': False, 'native_sdk_attested': False,
    'current_source_authority': False, 'mechanical_proof': False}
_PANEL_MEMBER_ACTION = 'original_panel_member_returned'
_PANEL_SELECTION_ACTION = 'original_panel_canonical_selection_snapshot'


def _panel_history_occurrence(value):
    return (type(value) is list and len(value)==3
        and type(value[0]) is str and 0<len(value[0])<=1024
        and type(value[1]) is str and 0<len(value[1])<=512
        and type(value[2]) is int and 0<value[2]<=1_000_000_000)


def _panel_history_id(value):
    return (type(value) is str and len(value)==32
        and all(char in '0123456789abcdef' for char in value))


def _panel_history_member(value):
    """Closed historical DATA only. No read path returns a live capability."""
    from math import isfinite
    if (type(value) is not dict or not _bounded_plain(value)
            or (set(value)-{'source_inputs','configured_width'})!= {'schema_version','role','flags','record_id','generation',
                'occurrence','source_identity','slot','model','status','body','hypothesis',
                'reported_attempts','cost_usd'}
            or type(value['schema_version']) is not int or value['schema_version']!=1
            or type(value['role']) is not str or value['role']!=_PANEL_HISTORY_ROLE
            or type(value['flags']) is not dict or set(value['flags'])!=set(_PANEL_HISTORY_FLAGS)
            or any(value['flags'][name] is not False for name in _PANEL_HISTORY_FLAGS)
            or not _panel_history_id(value['record_id']) or not _panel_history_id(value['generation'])
            or not _panel_history_occurrence(value['occurrence'])
            or type(value['slot']) is not int or not 0<=value['slot']<16
            or type(value['model']) is not str or not 0<len(value['model'])<=512
            or type(value['status']) is not str
            or value['status'] not in (_AUDIT_STATUS_FINDING,_AUDIT_STATUS_SUSPICIOUS,_AUDIT_STATUS_CLEAN,_AUDIT_STATUS_DORMANT,_AUDIT_STATUS_DARK,_AUDIT_STATUS_ERROR)
            or type(value['body']) is not str or len(value['body'].encode('utf-8'))>MAX_BODY_BYTES
            or type(value['hypothesis']) is not str or len(value['hypothesis'].encode('utf-8'))>16384):
        return False
    if 'configured_width' in value and (type(value['configured_width']) is not int
            or not 2<=value['configured_width']<=16 or value['slot']>=value['configured_width']):
        return False
    if 'source_inputs' in value:
        from .review_context_inputs import context_inputs_record_digest
        if context_inputs_record_digest(value['source_inputs']) is None:return False
    source=value['source_identity']
    if (type(source) is not dict or set(source)!= {'sha256','version'}
            or type(source['sha256']) is not str or len(source['sha256'])!=64
            or any(char not in '0123456789abcdef' for char in source['sha256'])
            or type(source['version']) is not list or not 0<len(source['version'])<=16
            or any(type(item) is not int for item in source['version'])):
        return False
    attempts=value['reported_attempts']
    if type(attempts) is not list or not 0<len(attempts)<=8:return False
    ids=[]
    for attempt in attempts:
        if (type(attempt) is not dict or set(attempt)!= {'attempt_id','call_id','provider',
                'model','cost_usd','tokens_in','tokens_out','tokens_total'}
                or not _panel_history_id(attempt['attempt_id'])
                or any(type(attempt[name]) is not str or not 0<len(attempt[name])<=512
                    for name in ('call_id','provider','model'))
                or type(attempt['cost_usd']) not in (int,float)
                or not isfinite(attempt['cost_usd']) or attempt['cost_usd']<0
                or any(type(attempt[name]) is not int or not 0<=attempt[name]<=1_000_000_000
                    for name in ('tokens_in','tokens_out','tokens_total'))
                or attempt['tokens_total']!=attempt['tokens_in']+attempt['tokens_out']):
            return False
        ids.append(attempt['attempt_id'])
    cost=value['cost_usd']
    return (len(set(ids))==len(ids) and type(cost) in (int,float) and isfinite(cost)
        and cost>=0 and cost==sum(attempt['cost_usd'] for attempt in attempts))


def _panel_retained_disposition(value):
    """Closed signed historical disclosure, never a live issuance reader."""
    from math import isfinite
    return (type(value) is dict and _bounded_plain(value)
        and (set(value)-{'observed_bindings'})=={'schema_version','role','flags','occurrence','reason',
            'prior_generation','prior_record_ids','fresh_known_spend_usd','limitation'}
        and type(value['schema_version']) is int and value['schema_version']==1
        and type(value['role']) is str and value['role'] in (
            'original-caller-retained-historical-DATA','original-study-retained-historical-DATA')
        and type(value['flags']) is dict and set(value['flags'])==set(_PANEL_HISTORY_FLAGS)
        and all(value['flags'][name] is False for name in _PANEL_HISTORY_FLAGS)
        and _panel_history_occurrence(value['occurrence'])
        and type(value['reason']) is str and value['reason'] in (
            'reservation_source_changed_after_live_ack','owner_superseded_after_live_ack',
            'original_study_known_work_failed_before_ACK','original_study_known_work_failed_after_ACK','original_study_partial_work_failed_before_ACK')
        and _panel_history_id(value['prior_generation'])
        and type(value['prior_record_ids']) is list and 2<=len(value['prior_record_ids'])<=16
        and all(_panel_history_id(identity) for identity in value['prior_record_ids'])
        and len(set(value['prior_record_ids']))==len(value['prior_record_ids'])
        and type(value['fresh_known_spend_usd']) in (int,float)
        and isfinite(value['fresh_known_spend_usd']) and value['fresh_known_spend_usd']>=0
        and ((value['role']=='original-caller-retained-historical-DATA'
              and value['reason'] in ('reservation_source_changed_after_live_ack','owner_superseded_after_live_ack')
              and 'observed_bindings' not in value
              and value['limitation']=='Prior model concern retained as historical DATA after caller context or owner changed; no current source authority.')
             or (value['role']=='original-study-retained-historical-DATA'
              and value['reason'] in ('original_study_known_work_failed_before_ACK','original_study_known_work_failed_after_ACK','original_study_partial_work_failed_before_ACK')
              and type(value.get('observed_bindings')) is list and 1<=len(value['observed_bindings'])<=64
              and all(type(item) is dict and set(item)=={'commit_id','row_sha256'}
                and _panel_history_id(item['commit_id']) and type(item['row_sha256']) is str
                and len(item['row_sha256'])==64 and all(char in '0123456789abcdef' for char in item['row_sha256'])
                for item in value['observed_bindings'])
              and len({(item['commit_id'],item['row_sha256']) for item in value['observed_bindings']})==len(value['observed_bindings'])
              and value['limitation']=='Original prior and failed study work retained as historical DATA; no current source authority.')))


def _panel_history_selection(value):
    if (type(value) is not dict or not _bounded_plain(value)
            or (set(value)-{'committed_generations','retained_dispositions','publication_bindings'})!= {'schema_version','role','flags','selections','omitted_outcomes'}
            or type(value['schema_version']) is not int or value['schema_version']!=1
            or type(value['role']) is not str or value['role']!=_PANEL_HISTORY_ROLE
            or type(value['flags']) is not dict or set(value['flags'])!=set(_PANEL_HISTORY_FLAGS)
            or any(value['flags'][name] is not False for name in _PANEL_HISTORY_FLAGS)
            or type(value['selections']) is not list or len(value['selections'])>MAX_RECORDS
            or type(value['omitted_outcomes']) is not int or value['omitted_outcomes']<0):
        return False
    if 'committed_generations' in value:
        histories=value['committed_generations']
        if type(histories) is not list or len(histories)>2*MAX_RECORDS:return False
        identities=[]
        for generation in histories:
            single={name:child for name,child in value.items() if name not in ('committed_generations','retained_dispositions','publication_bindings')}
            single['selections']=[generation]
            if not _panel_history_selection(single):return False
            identities.append((tuple(generation['occurrence']),generation['generation']))
        if len(set(identities))!=len(identities):return False
    retained=value.get('retained_dispositions',[])
    if (type(retained) is not list or len(retained)>MAX_RECORDS
            or any(not _panel_retained_disposition(row) for row in retained)):
        return False
    for row in retained:
        if not any(selected=={'occurrence':row['occurrence'],'generation':row['prior_generation'],
                'record_ids':row['prior_record_ids']} for selected in value['selections']):return False
    if len({tuple(row['occurrence']) for row in retained})!=len(retained):return False
    bindings=value.get('publication_bindings',[])
    if type(bindings) is not list or len(bindings)>MAX_RECORDS:return False
    bound_sites=[]
    for binding in bindings:
        if (type(binding) is not dict or set(binding)!= {'occurrence','generation','record_ids','commit_id','row_sha256'}
                or not _panel_history_occurrence(binding['occurrence'])
                or not _panel_history_id(binding['generation'])
                or type(binding['record_ids']) is not list or not 0<len(binding['record_ids'])<=16
                or any(not _panel_history_id(identity) for identity in binding['record_ids'])
                or len(set(binding['record_ids']))!=len(binding['record_ids'])
                or not _panel_history_id(binding['commit_id'])
                or type(binding['row_sha256']) is not str or len(binding['row_sha256'])!=64
                or any(char not in '0123456789abcdef' for char in binding['row_sha256'])
                or not any(selected=={name:binding[name] for name in ('occurrence','generation','record_ids')}
                    for selected in value['selections'])):return False
        bound_sites.append(tuple(binding['occurrence']))
    if len(set(bound_sites))!=len(bound_sites):return False
    sites=[]
    for selected in value['selections']:
        if (type(selected) is not dict or set(selected)!= {'occurrence','generation','record_ids'}
                or not _panel_history_occurrence(selected['occurrence'])
                or not _panel_history_id(selected['generation'])
                or type(selected['record_ids']) is not list or not 0<len(selected['record_ids'])<=16
                or any(not _panel_history_id(identity) for identity in selected['record_ids'])
                or len(set(selected['record_ids']))!=len(selected['record_ids'])):
            return False
        sites.append(tuple(selected['occurrence']))
    return len(set(sites))==len(sites)


def append_original_panel_history(out_dir, payload, *, selection=False):
    """Persist already-closed advisory DATA; never issue native/ACK authority.

    The original panel producer owns source/return/adoption correspondence.
    This install-local audit-log signature attests stored bytes and run binding.
    """
    if type(selection) is not bool:raise ValueError('panel_history_selection_shape')
    validator=_panel_history_selection if selection else _panel_history_member
    if not validator(payload):raise ValueError('panel_history_payload_shape_or_bound')
    from .record import append_audit_log
    # Canonical roundtrip makes the retained report payload detached DATA.
    closed=loads(dumps_canonical(payload))
    append_audit_log(Path(out_dir), {'action':_PANEL_SELECTION_ACTION if selection else _PANEL_MEMBER_ACTION,
        'panel_history':closed})


def load_returned_panel_assessments(out_dir):
    """Historical return/selection projection. JSON grants no live authority."""
    from .record import load_verified_audit_log
    members={};selection=None;invalid=0;omitted=0
    for row in load_verified_audit_log(Path(out_dir)):
        if type(row) is not dict:continue
        action=row.get('action')
        if action not in (_PANEL_MEMBER_ACTION,_PANEL_SELECTION_ACTION):continue
        payload=row.get('panel_history')
        try:
            valid=(_panel_history_selection(payload) if action==_PANEL_SELECTION_ACTION
                else _panel_history_member(payload))
        except (UnicodeError,ValueError,TypeError,OverflowError,RecursionError):
            valid=False
        if not valid:
            invalid+=1
            continue
        if action==_PANEL_SELECTION_ACTION:
            selection=payload
        else:
            identity=payload['record_id']
            # Duplicate differing record DATA is unavailable, never rebaselined.
            existing=members.get(identity)
            if existing is not None and existing!=payload:
                members[identity]=None
                invalid+=1
            elif identity not in members:
                if len(members)>=MAX_RECORDS:
                    members.pop(next(iter(members)))
                    omitted+=1
                members[identity]=payload
    ordered=[value for value in members.values() if value is not None]
    selected_ids=set();records=[]
    if selection is not None:
        for selected in [*selection.get('committed_generations',[]),*selection['selections']]:
            expected=[]
            for identity in selected['record_ids']:
                member=members.get(identity)
                if (member is None or member['generation']!=selected['generation']
                        or member['occurrence']!=selected['occurrence']):
                    expected=[]
                    invalid+=1
                    break
                expected.append(member)
            if expected and all(any(item is member for item in ordered) for member in expected):
                records.extend(item for item in expected if item['record_id'] not in selected_ids)
                selected_ids.update(item['record_id'] for item in expected)
    # Signed original member returns remain DATA if a sibling fails or keeps
    # an unknown hold. No missing member, total invoice, ACK or current G is
    # reconstructed from this advisory grouping. Legacy rows lack width and
    # therefore cannot establish a partial configured-member partition.
    groups={}
    for member in ordered:
        if 'configured_width' not in member:continue
        key=(tuple(member['occurrence']),member['generation'])
        groups.setdefault(key,[]).append(member)
    partial=[]
    for (occurrence,generation),members_in_group in groups.items():
        widths={member['configured_width'] for member in members_in_group}
        if len(widths)!=1:continue
        width=next(iter(widths));slots=[member['slot'] for member in members_in_group]
        if len(set(slots))!=len(slots) or not 0<len(slots)<width:continue
        partial.append({'occurrence':list(occurrence),'generation':generation,
            'configured_width':width,'returned_record_ids':[member['record_id'] for member in members_in_group],
            'returned_slots':sorted(slots),'known_returned_cost_usd':sum(member['cost_usd'] for member in members_in_group),
            'billing_complete':False,'missing_member_billing':'not-reconstructed',
            'grants_aggregate_acknowledgement':False,'current_source_authority':False,
            'limitation':'Only original signed returned members are retained; missing or unknown work remains unresolved.'})
    omitted_outcomes=0 if selection is None else selection['omitted_outcomes']
    projection={'schema_version':1,'role':_PANEL_HISTORY_ROLE,'flags':dict(_PANEL_HISTORY_FLAGS),
        'state':'partial' if invalid or omitted or omitted_outcomes else 'recorded',
        'records':records,'unadopted':[item for item in ordered if item['record_id'] not in selected_ids],
        'selection_snapshot_available':selection is not None,'partial_generations':partial,
        'omitted_records':omitted,'invalid_records':invalid,
        'omitted_outcomes':omitted_outcomes}
    if selection is not None and 'committed_generations' in selection:
        projection['selected_generations']=selection['selections']
    if selection is not None and 'retained_dispositions' in selection:
        # Only a final signed selection carrying the original pre-close typed
        # capture supplies disclosure. An earlier pending event is insufficient.
        projection['retained_dispositions']=selection['retained_dispositions']
    # Exact selected commit identity is historical DATA, independently joined
    # to the admitted whole signed row. No live G/source/owner is reconstructed.
    projection['publication_bindings']=[]
    projection['publication_binding_state']='legacy-unbound' if selection is None or 'publication_bindings' not in selection else 'unavailable'
    if selection is not None and 'publication_bindings' in selection:
        from core.coverage import journal
        from core.coverage.ordinary_commit import descriptor,signed_row_sha256,_raw_snapshot
        admitted={}
        for entry in journal.load_entries_checked(out_dir,fresh=True).entries:
            packet=descriptor(entry)
            if packet is not None:
                admitted[(packet['commit_id'],signed_row_sha256(_raw_snapshot(entry)))]=packet
        for binding in selection['publication_bindings']:
            packet=admitted.get((binding['commit_id'],binding['row_sha256']))
            selected_members=[members.get(identity) for identity in binding['record_ids']]
            if (packet is None or packet['occurrence']!=binding['occurrence']
                    or packet['attempt_id'] not in binding['record_ids']
                    or any(member is None or member['generation']!=binding['generation']
                        or member['occurrence']!=binding['occurrence']
                        or not any(contributor.get('kind')=='actual-native-panel-member'
                            and contributor.get('attempt_id')==member['record_id']
                            and contributor.get('occurrence')==member['occurrence']
                            and contributor.get('model')==member['model']
                            and contributor.get('slot')==member['slot']
                            and contributor.get('reported_attempts')==member['reported_attempts']
                            for contributor in packet['contributors']) for member in selected_members)):
                projection['invalid_records']+=1;projection['state']='partial'
                continue
            projection['publication_bindings'].append(binding)
        if len(projection['publication_bindings'])==len(selection['selections']):
            projection['publication_binding_state']='recorded'
    # Signed canonical-attempt history is descriptive. It never filters G
    # admission, changes statistics, or mints a native completion from JSON.
    from .original_panel_publication import load_publication_history
    publications=load_publication_history(out_dir)
    projection['publication_history']=publications
    if publications['publication_unavailable']:projection['state']='partial'
    # Descriptor pass_id names the first participant, whereas returned
    # history generation names the aggregate. Join their actual member and
    # signed invoice identities, never either generation namespace alone.
    committed_members=[]
    for publication in publications['records']:
        if (type(publication) is not dict
                or any(type(key) is not str for key in publication)
                or publication.get('state')!='committed'):continue
        descriptor=publication.get('descriptor')
        contributors=(descriptor.get('contributors') if type(descriptor) is dict
            and all(type(key) is str for key in descriptor) else None)
        site=publication.get('occurrence')
        if (not _panel_history_occurrence(site) or type(contributors) is not list
                or not 1<=len(contributors)<=48):
            projection['invalid_records']+=1;projection['state']='partial'
            continue
        for contributor in contributors:
            if (type(contributor) is not dict or not _bounded_plain(contributor)
                    or type(contributor.get('kind')) is not str):
                projection['invalid_records']+=1;projection['state']='partial'
                continue
            if contributor['kind']!='actual-native-panel-member':continue
            if (not _panel_history_id(contributor.get('attempt_id'))
                    or not _panel_history_occurrence(contributor.get('occurrence'))
                    or type(contributor.get('model')) is not str
                    or type(contributor.get('slot')) is not int
                    or type(contributor.get('reported_attempts')) is not list):
                projection['invalid_records']+=1;projection['state']='partial'
                continue
            committed_members.append((site,contributor))
    formerly=[];mismatched=set()
    for member in [*projection['records'],*projection['unadopted']]:
        candidates=[(site,contributor) for site,contributor in committed_members
            if member['record_id']==contributor['attempt_id']]
        if not candidates:continue
        if any(member['occurrence']==site==contributor['occurrence']
                and member['model']==contributor['model']
                and member['slot']==contributor['slot']
                and member['reported_attempts']==contributor['reported_attempts']
                for site,contributor in candidates):
            if member in projection['unadopted']:formerly.append(member)
        else:
            # A known published member with changed DATA is unavailable, not a
            # new baseline. Preserve its body in unadopted historical records.
            mismatched.add(member['record_id'])
    if mismatched:
        projection['invalid_records']+=len(mismatched)
        projection['state']='partial'
        rejected=[row for row in projection['records'] if row['record_id'] in mismatched]
        projection['records']=[row for row in projection['records'] if row['record_id'] not in mismatched]
        projection['unadopted']=[*rejected,*projection['unadopted']]
    if formerly:
        chosen=projection['records']
        room=max(0,MAX_RECORDS-len(chosen))
        kept=formerly[:room]
        projection['omitted_records']+=len(formerly)-len(kept)
        projection['records']=[*kept,*chosen]
        identities={row['record_id'] for row in kept}
        projection['unadopted']=[row for row in projection['unadopted'] if row['record_id'] not in identities]
        if selection is not None:projection['selected_generations']=selection['selections']
        if len(formerly)>len(kept):projection['state']='partial'
    return projection


def returned_panel_assessment_blocks(report):
    """Bounded Markdown over historical DATA, without changing adjudication."""
    from core.reporting.document import Block
    projection=report.get('returned_panel_assessments')
    if type(projection) is not dict or projection.get('role')!=_PANEL_HISTORY_ROLE:return []
    flags=projection.get('flags')
    if (type(flags) is not dict or not frozenset(map(id,map(type,dict.keys(flags)))).issubset((id(str),))
            or set(flags)!=set(_PANEL_HISTORY_FLAGS)
            or any(flags[name] is not False for name in _PANEL_HISTORY_FLAGS)):
        return []
    records=projection.get('records');unadopted=projection.get('unadopted')
    if (type(records) is not list or len(records)>MAX_RECORDS
            or type(unadopted) is not list or len(unadopted)>MAX_RECORDS):return []
    chosen=projection.get('selected_generations')
    if chosen is not None:
        if type(chosen) is not list or len(chosen)>MAX_RECORDS or not _bounded_plain(chosen):return []
        if any(type(row) is not dict or type(row.get('generation')) is not str for row in chosen):return []
    sections=[]
    binding_state=projection.get('publication_binding_state','legacy-unbound')
    if type(binding_state) is not str or binding_state not in ('recorded','legacy-unbound','unavailable'):return []
    retained=projection.get('retained_dispositions',[])
    if (type(retained) is not list or len(retained)>MAX_RECORDS
            or any(not _panel_retained_disposition(row) for row in retained)):return []
    for row in retained:
        if row['reason']=='original_study_partial_work_failed_before_ACK':
            sections.append(Block('paragraph',text='Partial native return history does not establish a complete aggregate or complete billing. Any unresolved holds remain held; no aggregate acknowledgment or current source authority is granted.'))
        sections.append(Block('paragraph',text=row['limitation']
            +' Refusal: '+row['reason']+'. Fresh known spend (USD): '
            +str(row['fresh_known_spend_usd'])+'. Prior generation: '+row['prior_generation']
            +'. Prior returned record IDs: '+', '.join(row['prior_record_ids'])+'.'))
    publication=projection.get('publication_history')
    if publication is not None:
        if (type(publication) is not dict or publication.get('role')!='original-panel-canonical-history-not-authority'
                or publication.get('authoritative') is not False
                or type(publication.get('records')) is not list or len(publication['records'])>64):return []
        if (type(publication.get('publication_unavailable')) is not bool
                or any(type(publication.get(name)) is not int or not 0<=publication[name]<=65536
                    for name in ('invalid_records','omitted_records'))):return []
        if publication['publication_unavailable']:
            sections.append(Block('paragraph',text='Canonical publication history is pending, unavailable, or conflicting. No retry or current authority is implied.'))
        for row in publication['records']:
            if (type(row) is not dict or not frozenset(map(id,map(type,dict.keys(row)))).issubset((id(str),))
                    or row.get('authoritative') is not False or type(row.get('state')) is not str
                    or row['state'] not in ('pending','aborted','committed','unavailable','conflict')
                    or any(type(row.get(name)) is not str or len(row[name])!=size
                        or any(char not in '0123456789abcdef' for char in row[name])
                        for name,size in (('attempt_id',32),('commit_id',32)))
                    or not (type(row.get('signed_row_sha256')) is str and len(row['signed_row_sha256'])==64
                        and all(char in '0123456789abcdef' for char in row['signed_row_sha256'])
                        or row.get('signed_row_sha256') is None and row['state'] in ('pending','unavailable'))):return []
            sections.append(Block('paragraph',text='Historical canonical publication state: '+row['state']
                +'. Attempt '+row['attempt_id']+'; G commit '+row['commit_id']
                +'. This disposition is advisory history, not current source authority or native completion.'))
    omitted=projection.get('omitted_records',0)
    invalid=projection.get('invalid_records',0)
    omitted_outcomes=projection.get('omitted_outcomes',0)
    if any(type(value) is not int or value<0 for value in (omitted,invalid,omitted_outcomes)):return []
    if omitted or invalid or omitted_outcomes:
        sections.append(Block('paragraph',text=f'Bounded history omitted {omitted} returned records and {omitted_outcomes} canonical outcomes; {invalid} malformed or unmatched records were unavailable.'))
    if binding_state!='recorded':
        sections.append(Block('paragraph',text='Exact selected publication commit binding unavailable; historical DATA only.'))
    for selected,items in ((True,records),(False,unadopted)):
        for item in items[:MAX_RECORDS]:
            if not _panel_history_member(item):continue
            file,function,line=item['occurrence']
            children=[Block('paragraph',text=(
                ('Previously committed historical model assessment; a later generation is selected.'
                    if selected and 'selected_generations' in projection and not any(
                        type(row) is dict and row.get('generation')==item['generation']
                        for row in projection['selected_generations']) else
                 'Historical returned model assessment. Selected at the recorded canonical export boundary.')
                if selected else 'Historical returned model assessment; no canonical adoption recorded.')),
                Block('paragraph',text='This record is advisory history, not live source authority, native completion, or mechanical proof.'),
                Block('table',columns=['Attribute','Recorded value'],rows=[
                    ['Occurrence',f'{file}:{line} {function}'],['Model / slot',f"{item['model']} / {item['slot']}"],
                    ['Returned status',item['status']],['Generation',item['generation']],
                    ['Source SHA256',item['source_identity']['sha256']]])]
            if item['hypothesis']:children.append(Block('paragraph',text=item['hypothesis']))
            children.extend(Block('paragraph',text=item['body'][start:start+8000])
                for start in range(0,len(item['body']),8000))
            sections.append(Block('section',title='Returned panel assessment',children=children))
    return [Block('section',title='Returned panel assessments (historical advisory data)',children=sections)] if sections else []
