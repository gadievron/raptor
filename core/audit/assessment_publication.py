"""Current-owner publication of reasoned concerns, without proof promotion."""
from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from pathlib import Path
from typing import Any


_RUN_OWNER_LOCK = RLock()

POLICY_VERSION = "reasoned-concern-publication-v1"


@dataclass(frozen=True)
class AssessmentOwner:
    registry: AssessmentOwners
    occurrence: tuple[str, str, int]
    generation: int
    pass_id: str
    attempt_id: str
    config: Any
    target_root: Path
    out_dir: Path
    primary_input_required: bool = False

    def __deepcopy__(self, memo):
        return self


class AssessmentOwners:
    """Run-local exact capabilities; a newer start invalidates every old return."""
    def __init__(self):
        self.lock = RLock()
        self.active = True
        self.primary_completions: dict[tuple[str, str, int], object] = {}
        self.primary_processing: dict[tuple[str, str, int], object] = {}
        self.primary_publications: dict[tuple[str, str, int], object] = {}
        self.published: dict[tuple[str, str, int], tuple[AssessmentOwner, object, str, object]] = {}
        self.applied: dict[tuple[str, str, int], tuple[AssessmentOwner, object, str | None]] = {}
        self.current: dict[tuple[str, str, int], AssessmentOwner] = {}

    def begin(self, origin, attempt_id, config, *, primary_input_required=False):
        # Obtain original plain instance state and perform every path operation
        # OUTSIDE semantic owner locks. A two-phase identity CAS refuses drift.
        state=vars(config)
        if type(state) is not dict:
            return None
        target_value=state.get("target_path")
        out_value=state.get("out_dir")
        if target_value is None or out_value is None:
            return None
        key=origin.file,origin.function,origin.line_start
        pass_id=origin.pass_id
        with _RUN_OWNER_LOCK,self.lock:
            if (not self.active
                    or object.__getattribute__(config,"__dict__") is not state
                    or state.get("target_path") is not target_value
                    or state.get("out_dir") is not out_value):
                return None
            # Distinct first reviews share this plain metadata container before
            # path resolution releases the lock. It grants no owner authority;
            # the per-occurrence currentness CAS below still mints each owner.
            owners=state.get("_assessment_publication_owners")
            if owners is None:
                owners={}
                state["_assessment_publication_owners"]=owners
                absent=False
            elif type(owners) is dict:
                absent=False
            else:
                return None
            previous=self.current.get(key)
            previous_slot=owners.get(key)
            if previous_slot is not previous:
                return None
            if previous is not None and (type(previous) is not AssessmentOwner
                    or previous.registry is not self or previous.config is not config
                    or type(previous.generation) is not int or previous.generation<1):
                return None
            generation=1 if previous is None else previous.generation+1
        target_root=Path(target_value).resolve()
        out_dir=Path(out_value).resolve()
        with _RUN_OWNER_LOCK,self.lock:
            if (not self.active or self.current.get(key) is not previous
                    or owners.get(key) is not previous_slot
                    or object.__getattribute__(config,"__dict__") is not state
                    or state.get("target_path") is not target_value
                    or state.get("out_dir") is not out_value
                    or (state.get("_assessment_publication_owners") is not None if absent
                        else state.get("_assessment_publication_owners") is not owners)):
                return None
            token=AssessmentOwner(self,key,generation,pass_id,attempt_id,config,
                target_root,out_dir,primary_input_required is True)
            self.published.pop(key, None)
            retired=self.primary_completions.pop(key,None)
            self.primary_processing.pop(key,None)
            self.primary_publications.pop(key,None)
            self.current[key]=token
            owners[key]=token
            state["_assessment_publication_owners"]=owners
        self._retire_primary_completion(retired)
        return token

    @staticmethod
    def _retire_primary_completion(completion):
        if completion is not None and getattr(completion.outcome, "_primary_completion", None) is completion:
            delattr(completion.outcome, "_primary_completion")

    def close(self):
        # Deactivation revokes every grant that demands liveness, and the
        # transient maps are cleared here. primary_completions survives —
        # like the current-owner map it is membership custody, and the
        # final-status rejournal pass re-proves its corrective appends
        # against it after this normal close. retire_primary_completions()
        # (called when that pass finishes) performs the deferred clear.
        with _RUN_OWNER_LOCK,self.lock:
            self.active=False
            self.primary_processing.clear()
            self.primary_publications.clear()
            self.published.clear()

    def retire_primary_completions(self):
        with _RUN_OWNER_LOCK,self.lock:
            retired=tuple(self.primary_completions.values())
            self.primary_completions.clear()
        for completion in retired:
            self._retire_primary_completion(completion)

