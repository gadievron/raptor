"""Original source-native Linux route; no caller policy constructor.

Cooperative original-module provenance only, never hostile in-process
authentication. Generic launch guards do not consult this route.
"""
from __future__ import annotations

from contextvars import ContextVar
from functools import wraps
from types import CodeType, FunctionType
import subprocess
import sys

from core.llm.budget_errors import LLMBudgetExceededError
from core.security import mac_key as _mac
from core.security._journal_execution_policy import (
    OriginalJournalExecutionUnsupported,
    refuse_unsupported_original_journal_execution,
)
from core.security._journal_refusal import (
    JournalProtectionRefused, loaded_original_module, original_journal_protection_check,
)

_ROUTE = ContextVar("original_source_native_route", default=None)
_PREPARATION = ContextVar("original_source_context_preparation", default=None)
_BOUND = None
_BODY = None
_TRACE = BaseException.__dict__["__traceback__"].__get__


def _origin_if_present():
    module = loaded_original_module("core.startup._journal_initial_origin")
    return None if module is None else module._initial_journal_origin_if_present()


def _canonical_binding():
    module = sys.modules.get("core.sandbox._spawn")
    if module is None or getattr(module, "run_sandboxed", None) is not _BOUND:
        raise OriginalJournalExecutionUnsupported("original native callable binding changed")


def _fresh_selected_origin(origin):
    _canonical_binding()
    if sys.platform != "linux" or _origin_if_present() is not origin:
        raise OriginalJournalExecutionUnsupported("original Linux native invocation required")
    module = loaded_original_module("core.coverage.journal_mac")
    if module is not None and (
            module._EXISTING_VERIFICATION.get() is not None
            or module._JOURNAL_MATERIAL.get() is not None):
        # Existing negative boundary does not validate/reread key bytes.
        refuse_unsupported_original_journal_execution()
    if tuple(_mac._RETAINED_KEYS):
        raise OriginalJournalExecutionUnsupported("fresh native route refuses retained key readers")
    credentials = _mac._normal_launch_credentials()
    if credentials[0] == 0:
        raise OriginalJournalExecutionUnsupported("original native route requires non-root own IDs")
    from core.security._private_key_store import require_private_store_exclusions
    require_private_store_exclusions()
    return origin


def enter_original_linux_native_body():
    """One-shot entry called only at the original native body's first seam.

    No argument, snapshot, caller flag, function name or root enrolls a route.
    Every other endpoint continues to use the unchanged generic refusal.
    """
    route = _ROUTE.get()
    if route is None:
        refuse_unsupported_original_journal_execution()
        return
    if (route["wrapper"] is not _BOUND or route["body"] is not _BODY
            or route["phase"] != "ready"):
        raise OriginalJournalExecutionUnsupported("original native route phase unavailable")
    _fresh_selected_origin(route["origin"])
    _mac._normal_key_launch_exclusions(route["epoch"])
    route["phase"] = "entered"


def _select_original_native_error(primary, cleanup):
    """Preserve first-error/protected priority without exception truth hooks.

    Call only after all route retirement attempts. This selects an exception;
    it establishes no origin, launch authority, or cleanup completion proof.
    """
    protected = lambda error: (not isinstance(error, Exception)
                               or isinstance(error, LLMBudgetExceededError))
    if primary is not None and protected(primary):
        return primary
    fallback = primary if primary is not None else (cleanup[0] if cleanup else None)
    return next((error for error in cleanup if protected(error)), fallback)


def bind_original_linux_native_body(execute):
    """Applied once in original _spawn source, not a generic callback grant.

    The installed module's actual callable identity is checked on use. This
    requires trusted original source/module state; it authenticates no hostile
    code running in the same interpreter.
    """
    global _BOUND, _BODY
    ordinary = _mac._guard_key_launch(execute)
    canonical = sys.modules.get("core.sandbox._spawn")
    if (type(execute) is not FunctionType or canonical is None
            or execute.__globals__ is not canonical.__dict__):
        # Private alias-module source loads retain generic behavior. They
        # cannot consume canonical registration or admit selected execution.
        return ordinary
    if _BOUND is not None:
        raise OriginalJournalExecutionUnsupported("one original native source binding required")

    @wraps(execute)
    def native(*args, **kwargs):
        with original_journal_protection_check():
            origin = _origin_if_present()
        if origin is None:
            if _PREPARATION.get() is not None:
                raise OriginalJournalExecutionUnsupported("prepared origin cannot demote to unowned")
            # Unowned captured references/spies keep the original contract.
            return ordinary(*args, **kwargs)
        _canonical_binding()
        # No JMAC reader validation or retained-key reread before this gate.
        with original_journal_protection_check():
            _fresh_selected_origin(origin)
        preparation = _PREPARATION.get()
        if preparation is not None:
            _check_original_preparation(preparation)
            if preparation["phase"] != "native-ready":
                raise OriginalJournalExecutionUnsupported("original prepared dispatch required")
        if (_ROUTE.get() is not None or (_mac._NORMAL_DENIAL_ACTIVE is not None
                and (preparation is None or _mac._NORMAL_DENIAL_ACTIVE is not preparation["epoch"]))):
            raise OriginalJournalExecutionUnsupported("one original native route required")
        route = {"origin": origin, "wrapper": native, "body": execute,
                 "phase": "preparing", "epoch": None}
        token = _ROUTE.set(route)
        lease = None
        entered = False
        primary = None
        cleanup = []
        result = None
        try:
            if preparation is None:
                lease = _mac.normal_key_launch_epoch()
                route["epoch"] = lease.__enter__()
                entered = True
            else:
                route["epoch"] = preparation["epoch"]  # Borrow; only original context closes.
                preparation["phase"] = "native-dispatching"
            # CompletedProcess is never all-descendant terminal authority.
            from core.security import _normal_launch_retirement
            _normal_launch_retirement.note_non_native_execution()
            _mac._NORMAL_DENIAL_SEALED = True
            route["phase"] = "ready"
            result = execute(*args, **kwargs)
            if route["phase"] != "entered":
                raise OriginalJournalExecutionUnsupported("original native body did not enter")
            _fresh_selected_origin(origin)
            _mac._normal_key_launch_exclusions(route["epoch"])
            # Native setup statuses are returned rather than raised. Consume
            # the original source's channel observation, never target stdout
            # or its return code as a substitute for setup/exec confirmation.
            if type(result) is not subprocess.CompletedProcess:
                raise OriginalJournalExecutionUnsupported("original native result type changed")
            # No attribute lookup on an untrusted/non-original result object.
            observation = getattr(result, "_setup_status_observation", None)
            if (type(result.returncode) is not int
                    or getattr(result, "_setup_status", "missing") is not None
                    or type(observation) is not tuple or len(observation) != 4
                    or observation[0] is not None
                    or type(observation[1]) is not str
                    or observation[1] != "read-eof"
                    or type(observation[2]) is not int or observation[2] != 2
                    or observation[3] is not True):
                raise OriginalJournalExecutionUnsupported("selected native setup was not confirmed")
            # G: plus EOF is the original source-channel indication only;
            # it is not independent kernel exec attestation. Selected would-
            # block observations refuse rather than inheriting legacy tolerance.
            # Preserve genuine target exits, including nonzero and signals.
            # They authorize no fallback and do not clear process sealing.
        except BaseException as error:
            primary = error
        # All retirement attempts precede foreign exception metadata access.
        route["phase"] = "retiring"
        if entered:
            try:
                lease.__exit__(None, None, None)
            except BaseException as error:
                cleanup.append(error)
        route["epoch"] = None
        route["phase"] = "closed"
        try:
            _ROUTE.reset(token)
        except BaseException as error:
            cleanup.append(error)
        selected = _select_original_native_error(primary, cleanup)
        if preparation is not None:
            preparation["phase"] = "native-failed" if selected is not None else "dispatched"
        if selected is not None:
            if not isinstance(selected, Exception) or isinstance(
                    selected, (LLMBudgetExceededError, JournalProtectionRefused)):
                raise BaseException.with_traceback(selected, _TRACE(selected))
            # Failure-only transport: ordinary native/setup/cleanup failures
            # cannot be mistaken for a backend that may fall back.
            raise OriginalJournalExecutionUnsupported("selected original native route failed") from selected
        return result

    _BODY = execute
    _BOUND = native
    return native

def _context_module():
    module = sys.modules.get("core.sandbox.context")
    if module is None:
        raise OriginalJournalExecutionUnsupported("original context source unavailable")
    return module


def _context_code(qualified_name):
    """Mechanical original-code identity; no supplied callback is admitted."""
    module = _context_module()
    root = module.sandbox.__wrapped__
    if type(root) is not FunctionType or root.__globals__ is not module.__dict__:
        raise OriginalJournalExecutionUnsupported("original context factory changed")
    found = []
    pending = [root.__code__]
    while pending:
        code = pending.pop()
        if code.co_qualname == qualified_name:
            found.append(code)
        pending.extend(value for value in code.co_consts if type(value) is CodeType)
    if len(found) != 1:
        raise OriginalJournalExecutionUnsupported("one original context code required")
    return found[0]


def _validate_original_context_options(values):
    """Finite supported shape only. This check grants no origin or launch."""
    if (values["block_network"] is not True or values["restrict_reads"] is not True
            or type(values["profile"]) is not str or values["profile"] != "full"
            or any(type(values[name]) is not str or not values[name]
                   for name in ("target", "output"))):
        raise OriginalJournalExecutionUnsupported("selected context requires explicit full private read restriction")
    for name in ("readable_paths", "writable_paths"):
        value = values[name]
        if value is not None and (type(value) not in (list, tuple)
                                  or any(type(path) is not str for path in value)):
            raise OriginalJournalExecutionUnsupported("selected context paths require original text vectors")
    if not values["readable_paths"]:
        raise OriginalJournalExecutionUnsupported("selected context requires explicit read grants")
    if values["limits"] is not None and type(values["limits"]) is not dict:
        raise OriginalJournalExecutionUnsupported("selected context limits require a plain mapping")
    module = _context_module()
    state = module.state
    if (state._cli_sandbox_profile not in (None, "full")
            or state._cli_sandbox_disabled or state._cli_sandbox_audit
            or state._cli_sandbox_audit_verbose or state._cli_sandbox_readable_paths
            or state._cli_sandbox_tool_paths):
        raise OriginalJournalExecutionUnsupported("unsupported ambient selected context configuration")
    source = module.run
    names = source.__code__.co_varnames[:source.__code__.co_argcount]
    defaults = dict(zip(names[-len(source.__defaults__):], source.__defaults__))
    permitted = {"block_network", "target", "output", "profile", "restrict_reads",
                 "readable_paths", "writable_paths", "limits"}
    for name, default in defaults.items():
        if name in permitted:
            continue
        value = values[name]
        if name == "fake_home" and value is False:
            continue
        if value is not default:
            raise OriginalJournalExecutionUnsupported("unsupported selected context preparation option: " + name)
    for name in ("strict_env", "require_fresh_procfs"):
        if name in values["kwargs"] and values["kwargs"][name] is not True:
            raise OriginalJournalExecutionUnsupported("selected context cannot weaken " + name)
    allowed = {"strict_env", "require_fresh_procfs", "env", "cwd", "timeout", "capture_output", "text", "input", "stdin",
               "stdout", "stderr", "pass_fds", "max_capture_bytes", "encoding", "errors",
               "universal_newlines", "start_new_session", "restore_signals"}
    if set(values["kwargs"]) - allowed:
        raise OriginalJournalExecutionUnsupported("unsupported selected context subprocess option")


def _check_original_preparation(preparation):
    if (type(preparation) is not dict or _PREPARATION.get() is not preparation
            or preparation["origin"] is not _origin_if_present()):
        raise OriginalJournalExecutionUnsupported("original context preparation unavailable")
    _fresh_selected_origin(preparation["origin"])
    _mac._normal_key_launch_exclusions(preparation["epoch"])
    return preparation


def _finish_original_context_error(primary, cleanup):
    selected = _select_original_native_error(primary, cleanup)
    if selected is None:
        return
    if not isinstance(selected, Exception) or isinstance(
            selected, (LLMBudgetExceededError, JournalProtectionRefused)):
        raise BaseException.with_traceback(selected, _TRACE(selected))
    raise OriginalJournalExecutionUnsupported("selected original context preparation failed") from selected

class _OriginalContextPreparation:
    """One original one-shot lexical lifetime, including context retirement.

    Source identities are cooperative provenance inside a trusted interpreter,
    not hostile in-process authentication or a callback/receipt constructor.
    """
    def __init__(self, frame):
        self.frame = frame
        self.preparation = self.lease = self.token = None
        self.entered = False

    def __enter__(self):
        frame, self.frame = self.frame, None
        with original_journal_protection_check():
            origin = _origin_if_present()
        if origin is None:
            refuse_unsupported_original_journal_execution()
            return None
        with original_journal_protection_check():
            module = _context_module()
            if (type(module.run) is not FunctionType or frame.f_globals is not module.__dict__
                    or frame.f_code is not module.run.__code__):
                raise OriginalJournalExecutionUnsupported("original one-shot caller required")
            _mac._normal_denial_process()  # PID before copied mutexes.
            _validate_original_context_options(frame.f_locals)
            from core.sandbox import _spawn
            if _spawn.run_sandboxed is not _BOUND:
                raise OriginalJournalExecutionUnsupported("original native endpoint unavailable")
            _fresh_selected_origin(origin)
        if (_PREPARATION.get() is not None or _ROUTE.get() is not None
                or _mac._NORMAL_DENIAL_ACTIVE is not None):
            raise OriginalJournalExecutionUnsupported("one selected context lifetime required")
        preparation = {"origin": origin, "phase": "preparing", "epoch": None, "call": None}
        self.preparation = preparation
        self.token = _PREPARATION.set(preparation)
        primary = None
        cleanup = []
        try:
            self.lease = _mac.normal_key_launch_epoch()
            preparation["epoch"] = self.lease.__enter__()
            self.entered = True
            from core.security import _normal_launch_retirement
            _normal_launch_retirement.note_non_native_execution()
            _mac._NORMAL_DENIAL_SEALED = True
            preparation["phase"] = "ready"
        except BaseException as error:
            primary = error
        if primary is not None:
            self._retire(cleanup)
            _finish_original_context_error(primary, cleanup)
        return None

    def _retire(self, cleanup):
        preparation = self.preparation
        preparation["phase"] = "retiring"
        if self.entered:
            self.entered = False
            try:
                self.lease.__exit__(None, None, None)
            except BaseException as error:
                cleanup.append(error)
        preparation["epoch"] = preparation["call"] = None
        preparation["phase"] = "closed"
        token, self.token = self.token, None
        try:
            _PREPARATION.reset(token)
        except BaseException as error:
            cleanup.append(error)
        self.lease = self.preparation = None

    def __exit__(self, kind, value, traceback):
        if self.preparation is None:
            return False
        primary = value
        cleanup = []
        if primary is None:
            try:
                preparation = _check_original_preparation(self.preparation)
                if preparation["phase"] != "call-returned":
                    raise OriginalJournalExecutionUnsupported("original native context did not dispatch exactly once")
            except BaseException as error:
                primary = error
        # Original run/ExitStack retirement finishes before owning epoch and
        # ContextVar retirement, and before foreign exception metadata access.
        self._retire(cleanup)
        _finish_original_context_error(primary, cleanup)
        return False


def original_context_preparation():
    """No argument/callback/token selects this original source lifetime."""
    return _OriginalContextPreparation(sys._getframe(1))


def _enter_context_stage(expected, next_phase, qualified_name):
    preparation = _PREPARATION.get()
    if preparation is None:
        refuse_unsupported_original_journal_execution()
        return False
    preparation = _check_original_preparation(preparation)
    caller = sys._getframe(2)  # Actual source, behind one public entry helper.
    code = (_context_module().run.__code__ if qualified_name == "run"
            else _context_code(qualified_name))
    if (caller.f_globals is not _context_module().__dict__ or caller.f_code is not code
            or preparation["phase"] != expected):
        raise OriginalJournalExecutionUnsupported("original context source phase changed")
    preparation["phase"] = next_phase
    return True


def enter_original_context_one_shot():
    return _enter_context_stage("ready", "one-shot", "run")


def enter_original_context_construction():
    return _enter_context_stage("one-shot", "construction", "sandbox")


def enter_original_context_call():
    return _enter_context_stage("call-ready", "call-entered", "sandbox.<locals>.run")


def enter_original_context_native_dispatch():
    selected = _enter_context_stage("call-entered", "native-ready",
                                   "sandbox.<locals>.run.<locals>._run_spawn_backend")
    if selected and sys._getframe(1).f_locals["skip_mount"] is not False:
        raise OriginalJournalExecutionUnsupported("selected context refuses mountless retry")
    # Route bookkeeping only; actual namespace terminal proof remains required.
    caller = sys._getframe(1)
    expected = "sandbox.<locals>.run.<locals>._run_spawn_backend"
    if (caller.f_code.co_qualname == expected
            and caller.f_globals is _context_module().__dict__
            and caller.f_code is _context_code(expected)):
        from core.security import _normal_launch_retirement
        _normal_launch_retirement.note_original_native_context_entry()
    return selected


def guard_original_context_call(execute):
    ordinary = _mac._guard_key_launch(execute)
    preparation = _PREPARATION.get()
    if preparation is None:
        return ordinary
    preparation = _check_original_preparation(preparation)
    module = _context_module()
    original = getattr(execute, "__wrapped__", None)
    if (preparation["phase"] != "construction" or preparation["call"] is not None
            or type(execute) is not FunctionType or type(original) is not FunctionType
            or execute.__globals__ is not module.__dict__ or original.__globals__ is not module.__dict__
            or execute.__code__ is not _context_code("sandbox.<locals>._own_input_spools.<locals>.owned")
            or original.__code__ is not _context_code("sandbox.<locals>.run")):
        raise OriginalJournalExecutionUnsupported("original input-spool/run source required")

    @wraps(execute)
    def guarded(*args, **kwargs):
        current = _check_original_preparation(preparation)
        if current["phase"] != "construction" or current["call"] is not guarded:
            raise OriginalJournalExecutionUnsupported("one original prepared call required")
        current["phase"] = "call-ready"
        result = execute(*args, **kwargs)
        _check_original_preparation(current)
        if current["phase"] != "dispatched":
            raise OriginalJournalExecutionUnsupported("original context did not return native dispatch")
        current["phase"] = "call-returned"
        return result

    preparation["call"] = guarded
    return guarded


def _context_primary_native_code():
    """Select only the first original direct checked native lambda constant.

    Original source emits its primary attempt before NPROC retry lambdas.
    Repeated matching shapes are not interchangeable: identity is that first
    CodeType object, with unique increasing source positions. This mechanical
    lookup grants no origin/phase/epoch or hostile-interpreter authentication.
    """
    run = _context_code("sandbox.<locals>.run")
    matches = tuple(code for code in run.co_consts
                    if type(code) is CodeType and code.co_name == "<lambda>"
                    and code.co_qualname == "sandbox.<locals>.run.<locals>.<lambda>"
                    and code.co_argcount == code.co_posonlyargcount == code.co_kwonlyargcount == 0
                    and code.co_freevars == ("_run_spawn_backend", "_spawn_without_mount")
                    and code.co_names == ()
                    and code.co_consts in ((("skip_mount",),), (None, ("skip_mount",))))
    positions = tuple(code.co_firstlineno for code in matches)
    if (not matches or len(set(positions)) != len(positions)
            or positions != tuple(sorted(positions))):
        raise OriginalJournalExecutionUnsupported("unambiguous original primary native lambda required")
    return matches[0]


def _require_original_native_floor_executor(caller):
    """Check real original source and closure; not a callback permission API."""
    parent = caller.f_back
    executor = caller.f_locals["executor"]
    if (type(executor) is not FunctionType
            or executor.__globals__ is not _context_module().__dict__
            or executor.__code__ is not _context_primary_native_code()
            or caller.f_locals["lane"] != "mount-ns spawn"
            or parent is None or parent.f_globals is not _context_module().__dict__
            or parent.f_code is not _context_code("sandbox.<locals>.run")
            or parent.f_locals["_spawn_without_mount"] is not False):
        raise OriginalJournalExecutionUnsupported("only original checked mount-native dispatch is supported")
    # Function closure cells are real immutable-layout CPython cells. They
    # must refer to this actual enclosing source backend and False skip state,
    # not another callback with a name or matching bytes.
    cells = executor.__closure__
    if cells is None or len(cells) != 2:
        raise OriginalJournalExecutionUnsupported("original native lambda closure unavailable")
    try:
        bound = dict(zip(executor.__code__.co_freevars, (cell.cell_contents for cell in cells)))
    except ValueError as error:
        raise OriginalJournalExecutionUnsupported("original native lambda cell is empty") from error
    backend = bound["_run_spawn_backend"]
    if (type(backend) is not FunctionType or backend.__globals__ is not _context_module().__dict__
            or backend.__code__ is not _context_code("sandbox.<locals>.run.<locals>._run_spawn_backend")
            or backend is not parent.f_locals["_run_spawn_backend"]
            or bound["_spawn_without_mount"] is not False):
        raise OriginalJournalExecutionUnsupported("original native lambda bindings changed")


def enter_original_context_floor_dispatch():
    selected = _enter_context_stage("call-entered", "floor-checking",
                                   "sandbox.<locals>.run.<locals>._dispatch_floor_check")
    if selected:
        _require_original_native_floor_executor(sys._getframe(1))
    return selected


def enter_original_context_floor_execution():
    selected = _enter_context_stage("floor-checking", "call-entered",
                                   "sandbox.<locals>.run.<locals>._dispatch_floor_check")
    if selected:
        # Called by the ORIGINAL floor checker immediately before executor(),
        # after all unchanged tier/floor/job checks; revalidate actual closure.
        _require_original_native_floor_executor(sys._getframe(1))
    return selected
