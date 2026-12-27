"""Original initial journal-root selection, with retirement before return.

No invocation argument, environment spelling, PID marker or restored JSON
object chooses the config location. The fixed local-account backend and
operator enrollment remain conditional trusted-installation/account policy.
This source does not admit its own OS operations or prove backend grants.
"""

from __future__ import annotations

from core.config._journal_account_location import select_local_account_location
from core.config._journal_root_store import RetainedRootStore, RootStoreRefused
from core.security._retirement_exception import exception_state
from core.security._journal_refusal import JournalProtectionRefused, loaded_original_module
from core.startup._journal_initial_origin import (
    _begin_original_selection, _publish_original_selection,
)




def select_original_record_owner():
    """Return the configured Path only after bootstrap validation/all close.

    The Path is an initial selection, not a live FD capability, freshness
    receipt or authenticated complete history. Both original reader and later
    writers must explicitly use this SAME invocation-local selection. No
    resource from this function survives through command ACK.
    """
    # Original terminal class, not a name/message classifier or request field.
    # This leaf's import closure still needs the actual entry-source review.
    from core.llm.budget_errors import LLMBudgetExceededError

    invocation = _begin_original_selection()
    account = select_local_account_location(budget_type=LLMBudgetExceededError)
    store = RetainedRootStore(account.home, account.uid, owner_gid=account.gid)
    selected = None
    origin_fields = None
    primary = None
    faults = []
    try:
        if store.acquire() is not None:
            raise RootStoreRefused("original bootstrap acquisition refused")
        selected = store.selected_data_home
        origin_fields = store.initial_policy_origin
    except BaseException as error:
        primary = error
    try:
        if store.require_current() is not None:
            raise RootStoreRefused("original bootstrap validation refused")
    except BaseException as error:
        faults.append(error)
    try:
        errors = store.close_owned()
        if type(errors) is not list or any(not isinstance(error, BaseException) for error in errors):
            raise RootStoreRefused("original bootstrap retirement refused")
        faults.extend(errors)
    except BaseException as error:
        faults.append(error)

    # Store cleanup completes before callback-free builtin metadata capture.
    primary = exception_state(primary) if primary is not None else None
    faults = [exception_state(error) for error in faults]

    def protected(error):
        return not isinstance(error, Exception) or isinstance(error, LLMBudgetExceededError)

    terminal = primary
    if primary is None or not protected(primary[0]):
        terminal = next((item for item in faults if protected(item[0])),
                        primary or (faults[0] if faults else None))
    if terminal is not None:
        if primary is not None and terminal[0] is primary[0]:
            raise BaseException.with_traceback(terminal[0], terminal[1])
        raise BaseException.with_traceback(terminal[0], terminal[1]) from (primary[0] if primary else None)
    _publish_original_selection(invocation, origin_fields)
    return selected


class OriginalRecordPreconditionRefused(JournalProtectionRefused):
    """Original strict entry lacks current source/owner/custody conditions."""


def require_original_record_source_preconditions():
    """Require current original entry/custody before either strict CLI gate.

    This is no future launch approval or caller receipt. Each later original
    strict DATA/material/writer operation must establish its own actual-FD
    admission, and every child dispatch still owns its implemented original
    native lifetime. Unsupported routes retain their independent refusal.
    Private original-source identity assumes a trusted interpreter.
    """
    import os
    import sys
    from pathlib import Path
    from types import FunctionType

    from core.security import mac_key, _private_key_store as private_store
    from core.security import _journal_native_route as native_route
    from core.security._journal_child_descriptors import active_scope
    from core.security._journal_refusal import original_journal_protection_check
    from core.startup._journal_initial_origin import (
        _initial_journal_origin_if_present, require_initial_journal_origin,
    )

    with original_journal_protection_check():
        mac_key._normal_denial_process()  # PID before copied NORMAL locks.
        caller = sys._getframe(1)
        script = os.path.abspath(os.fspath(Path(__file__).parents[2] / "libexec/raptor-audit"))
        name = caller.f_code.co_name
        function = caller.f_globals.get(name)
        if (name not in ("main", "cmd_record") or type(function) is not FunctionType
                or function.__globals__ is not caller.f_globals
                or function.__code__ is not caller.f_code
                or os.path.abspath(caller.f_code.co_filename) != script
                or os.path.abspath(os.fspath(caller.f_globals.get("__file__", ""))) != script):
            raise OriginalRecordPreconditionRefused("original record CLI entry required")
        origin = _initial_journal_origin_if_present()
        if origin is None or sys.platform != "linux":
            raise OriginalRecordPreconditionRefused("original Linux record selection required")
        credentials = mac_key._normal_launch_credentials()
        if credentials[0] == 0:
            raise OriginalRecordPreconditionRefused("strict record requires the supported non-root owner")
        # Preflight checks no key payload/retained-reader consistency. A live
        # or uncertain scope must retire at its actual owner before CLI entry.
        module = loaded_original_module("core.coverage.journal_mac")
        if (tuple(mac_key._RETAINED_KEYS) or active_scope() is not None
                or mac_key._NORMAL_DENIAL_ACTIVE is not None
                or mac_key._NORMAL_MATERIAL_CUSTODY.get() is not None
                or mac_key._NORMAL_PARENT_DATA.get() is not None
                or mac_key._NORMAL_DENIAL_IMPORT_PENDING or mac_key._NORMAL_DENIAL_PREPARING
                or mac_key._NORMAL_DENIAL_CALLBACK is not None or mac_key._NORMAL_DENIAL_FAILURE
                or native_route._PREPARATION.get() is not None or native_route._ROUTE.get() is not None
                or (module is not None and (module._EXISTING_VERIFICATION.get() is not None
                                           or module._JOURNAL_MATERIAL.get() is not None))):
            raise OriginalRecordPreconditionRefused("original record entry requires retired material and launch scopes")
        bound_root = (caller.f_locals["expected_data_home"] if name == "cmd_record"
                      else caller.f_locals["selected_root"])
        registration = require_initial_journal_origin(bound_root)
        # Actual installed metadata owner validates original credentials,
        # root/registration association, all retained descriptor identities,
        # directory/leaf permissions and inventory stamps. No payload reads.
        with mac_key._original_normal_custody():
            if _initial_journal_origin_if_present() is not origin:
                raise OriginalRecordPreconditionRefused("original record selection changed")
            private_store.require_private_store_exclusions()
            if private_store._STORE.registration != registration:
                raise OriginalRecordPreconditionRefused("original record registration changed")
            # Missing current models is optional DATA absence, never create or
            # a future child grant; present/unsafe/raced objects strictly fail.
            mac_key._normal_register_models_configuration()
            if mac_key._NORMAL_DENIAL_FAILURE:
                raise OriginalRecordPreconditionRefused("original record metadata custody is uncertain")
            for denial in mac_key._NORMAL_DENIAL_RECORDS.values():
                denial.require_current()  # Metadata only; not retained key.require_current().
            private_store.require_private_store_exclusions()
            if (_initial_journal_origin_if_present() is not origin
                    or mac_key._normal_launch_credentials() != credentials):
                raise OriginalRecordPreconditionRefused("original record entry owner changed")
    # NORMAL context/reset/release retirement completed before returning. No
    # marker, permission value or root is exported; later scopes enforce again.
