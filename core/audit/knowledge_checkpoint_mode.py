"""SOURCE CANDIDATE: typed checkpoint requirement, not model/owner authority.

AUTO preserves the existing caller-managed review_fn API only before any
checkpoint factory starts and only when no SDK or typed state is present.
No claim is made that an arbitrary callback is offline or incurs no cost.
The caller retains its existing responsibility. REQUIRED can only strengthen
requirements; there is deliberately no OFF bypass.
"""
import os
import hashlib
from pathlib import Path

_TYPED_ACTIONS=frozenset({"knowledge_checkpoint_commit","knowledge_resume_event",
    "knowledge_resume_root","knowledge_resume_frontier","knowledge_resume_custody",
    "knowledge_resume_response","knowledge_resume_auxiliary_attempt","llm_attempt_accounting"})
_TYPED_PREFIXES=("knowledge-checkpoint","knowledge-resume-",".knowledge-resume-")


def _positively_absent_typed_checkpoint(out_dir,*,deadline_monotonic):
    """No keys/MAC/auth attempt: even a claimed partial anchor requires refusal.

    A MAC is not needed to choose the stricter route. Any typed filename or
    claimed action, including unsigned/corrupt state, disables AUTO fallback.
    Complete physical line/contiguous shard checks prevent missing root bytes
    or a truncated trail from looking empty. Coherent erasure of ALL local
    history cannot be detected by a local absence check; no such claim is made.
    Caller-managed output remains subject to its existing exclusive-run API.
    """
    from . import knowledge_checkpoint as data
    data._check_commit_deadline(deadline_monotonic)
    from . import record
    from core.source import open_regular_beneath
    out=Path(out_dir)
    try:before=out.stat()
    except FileNotFoundError:
        data._check_commit_deadline(deadline_monotonic)
        return True  # No original typed run is restored.
    if not out.is_dir():raise ValueError("checkpoint_output_not_directory")
    names=data._directory_names(out)
    if any(name.startswith(_TYPED_PREFIXES) for name in names):return False
    paths=record.audit_log_paths(out)
    if any(record._AUDIT_LOG_SHARD_RE.fullmatch(name) for name in names) and record.AUDIT_LOG_FILENAME not in names:
        raise ValueError("checkpoint_absence_base_audit_missing")
    if any(record._AUDIT_LOG_SHARD_RE.fullmatch(name) and name not in {p.name for p in paths} for name in names):
        raise ValueError("checkpoint_absence_noncontiguous_trail")
    total=rows=0;observed_files={}
    for path in paths:
        if path.name not in names:continue
        stream=open_regular_beneath(out,path.name,"rb")
        if stream is None:raise ValueError("checkpoint_absence_trail_unreadable")
        with stream:
            first=os.fstat(stream.fileno());remaining=first.st_size;total+=remaining;hasher=hashlib.sha256()
            if total>512*1024*1024:raise ValueError("checkpoint_absence_trail_byte_budget")
            while remaining:
                data._check_commit_deadline(deadline_monotonic)
                raw=stream.readline(min(remaining,record._AUDIT_LOG_MAX_LINE_BYTES+1))
                if not raw or not raw.endswith(b"\n") or len(raw)>record._AUDIT_LOG_MAX_LINE_BYTES:
                    raise ValueError("checkpoint_absence_trail_partial")
                remaining-=len(raw);rows+=1;hasher.update(raw)
                if rows>1000000:raise ValueError("checkpoint_absence_trail_row_budget")
                if not raw.strip():continue  # Native journal permits blank physical lines.
                value=data.loads(raw,max_bytes=record._AUDIT_LOG_MAX_LINE_BYTES,object_pairs_hook=data._unique)
                if type(value) is not dict:raise ValueError("checkpoint_absence_trail_row_invalid")
                action=value.get("action")
                if type(action) is not str:raise ValueError("checkpoint_absence_action_invalid")
                if action in _TYPED_ACTIONS:return False
            last=os.fstat(stream.fileno())
        stamp=lambda value:(value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        named=open_regular_beneath(out,path.name,"rb")
        if named is None:raise ValueError("checkpoint_absence_trail_name_changed")
        with named:
            if stamp(first)!=stamp(last) or stamp(os.fstat(named.fileno()))!=stamp(last):
                raise ValueError("checkpoint_absence_trail_changed")
        observed_files[path.name]=(stamp(last),hasher.hexdigest())
    # Earlier in-place writes do not change the directory stamp. Independently
    # re-open and verify ALL observed file versions+contents before absence may
    # select legacy compatibility. This is bounded validation, not an OS lock
    # against arbitrary later writers or coherent whole-history rollback.
    revalidated_bytes=0
    for name,(expected_version,expected_digest) in observed_files.items():
        data._check_commit_deadline(deadline_monotonic)
        stream=open_regular_beneath(out,name,"rb")
        if stream is None:raise ValueError("checkpoint_absence_final_trail_unreadable")
        with stream:
            first=os.fstat(stream.fileno());remaining=first.st_size
            if stamp(first)!=expected_version:raise ValueError("checkpoint_absence_final_trail_changed")
            hasher=hashlib.sha256();read=0
            while remaining:
                data._check_commit_deadline(deadline_monotonic)
                raw=stream.read(min(remaining,65536))
                if not raw:raise ValueError("checkpoint_absence_final_trail_short_read")
                remaining-=len(raw);read+=len(raw);revalidated_bytes+=len(raw)
                if revalidated_bytes>512*1024*1024:raise ValueError("checkpoint_absence_final_trail_budget")
                hasher.update(raw)
            last=os.fstat(stream.fileno())
        named=open_regular_beneath(out,name,"rb")
        if named is None:raise ValueError("checkpoint_absence_final_trail_name_changed")
        with named:
            if (stamp(first)!=stamp(last) or stamp(os.fstat(named.fileno()))!=expected_version
                    or hasher.hexdigest()!=expected_digest):
                raise ValueError("checkpoint_absence_final_trail_changed")
    after=out.stat()
    if (before.st_dev,before.st_ino,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError("checkpoint_absence_directory_changed")
    if data._directory_names(out)!=names:raise ValueError("checkpoint_absence_names_changed")
    data._check_commit_deadline(deadline_monotonic)
    return True


def select_original_checkpoint_requirement(config,*,deadline_monotonic):
    from . import knowledge_checkpoint as data
    data._check_commit_deadline(deadline_monotonic)
    requirement=getattr(config,"_knowledge_checkpoint_requirement","auto")
    if type(requirement) is not str or requirement not in {"auto","required"}:
        raise ValueError("checkpoint_requirement_invalid")
    if requirement=="required":return "required"
    # Presence of ANY provided client is not repaired/ignored on error. The
    # real original factory must validate its lifecycle/store/caps or refuse.
    if config.llm_budget_client is not None or config.llm_client is not None:return "required"
    if config.out_dir is not None and not _positively_absent_typed_checkpoint(config.out_dir,deadline_monotonic=deadline_monotonic):
        return "required"
    # Existing config.resume is verdict/journal semantics, not a request to
    # deserialize typed requests/counter owners. Do not silently redefine it.
    data._check_commit_deadline(deadline_monotonic)
    return "caller_managed_checkpoint_unavailable"
