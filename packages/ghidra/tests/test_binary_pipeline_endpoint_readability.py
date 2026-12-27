"""Compare readable endpoint statements with the frozen original expression.

Only extracted AST statements execute, in synthetic namespaces. The product,
endpoint registry, key machinery and backend are never imported by this file.
The frozen expression comes from the original module-seal call; the callback
expression has the same AST after substituting its arguments and endpoint name.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import sys
from types import FunctionType, ModuleType, SimpleNamespace
from typing import Any

import pytest

_PRODUCT = Path(__file__).resolve().parents[1] / "binary_pipeline.py"

# Keep the original tuple/list evaluation order as an independent oracle.
# Adjacent literals wrap its original source without changing any AST node.
_LEGACY_EXPRESSION = (
    "((_binary_call_args:=(_endpoint_arguments)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input',_endpoint_name)"
    ' if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is '
    '_BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id, map(type, '
    'dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and '
    "_BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and "
    'type(_binary_ib[7]) is dict and frozenset(map(id, map(type, '
    "dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is "
    '_binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id, map(type, '
    'dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and '
    'dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is '
    '_binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in '
    "_binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0]"
    ' and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and '
    '_binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else '
    '(_ for _ in '
    "()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs)"
    ' if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is '
    'tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4])'
    ' is dict and frozenset(map(id, map(type, dict.keys(_binary_pr[4])))).issubset((id(str),)) and '
    '(_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id, map(type, '
    'dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is '
    '_binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and '
    'len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id, map(type, '
    'dict.keys(_binary_pr[6])))).issubset((id(str),)) and '
    'all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is '
    '_binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or '
    '(len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for '
    '_binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is '
    'dict and frozenset(map(id, map(type, dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and '
    "dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is "
    '_binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is '
    '_binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is '
    '_binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in '
    "()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]"
)


_CALLBACK_CURRENTNESS = """
if (not module.current() or not read.current()
        or not original_read.current() or not _definitions_current()
        or not copy_module.current() or not backend.current()):
    raise ValueError("binary pipeline changed during consumer callback")
"""


def _current_statements(site: str) -> list[ast.stmt]:
    tree = ast.parse(_PRODUCT.read_text())
    if site == "seal":
        start = next(i for i, n in enumerate(tree.body)
                     if isinstance(n, ast.ImportFrom)
                     and any(a.name == "seal_original_binary_producer" for a in n.names)) + 1
        end = next(i for i in range(start, len(tree.body))
                   if isinstance(tree.body[i], (ast.FunctionDef, ast.ClassDef)))
        return deepcopy(tree.body[start:end])
    name = "original_raw_binary_cache" if site == "callback" else "_run_native_binary_audit_in_operation"
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    if site == "callback":
        container = next(n for n in ast.walk(function) if isinstance(n, ast.With)
                         and any(isinstance(c, ast.ImportFrom)
                                 and any(a.name == "original_binary_pipeline" for a in c.names)
                                 for c in n.body))
        start = next(i for i, n in enumerate(container.body)
                     if isinstance(n, ast.ImportFrom)
                     and any(a.name == "original_binary_pipeline" for a in n.names)) + 1
        end = next(i for i in range(start, len(container.body))
                   if isinstance(container.body[i], ast.With)) + 2
        return deepcopy(container.body[start:end])
    outer = next(n for n in function.body if isinstance(n, ast.With))
    start = next(i for i, n in enumerate(outer.body)
                 if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "_binary_call_args" for t in n.targets))
    end = next(i for i, node in enumerate(outer.body)
               if i >= start and isinstance(node, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "selected" for t in node.targets)) + 1
    return deepcopy(outer.body[start:end])


def _legacy_statements(site: str) -> list[ast.stmt]:
    expression = ast.parse(_LEGACY_EXPRESSION.replace(
        "(_binary_call_kwargs:={})", "(_binary_call_kwargs:=_endpoint_kwargs)"
    ), mode="eval").body
    if site == "seal":
        return [ast.Expr(value=expression)]
    if site == "snapshot":
        return [ast.Assign(targets=[ast.Name(id="selected", ctx=ast.Store())], value=ast.Subscript(
            value=ast.Subscript(value=expression, slice=ast.Constant(5), ctx=ast.Load()),
            slice=ast.Constant(0), ctx=ast.Load(),
        ))]
    return [ast.With(items=[ast.withitem(context_expr=expression)], body=[ast.Expr(
        value=ast.Yield(value=ast.Tuple(elts=[ast.Name(id="module", ctx=ast.Load()),
                                             ast.Name(id="read", ctx=ast.Load())], ctx=ast.Load()))
    )]), *ast.parse(_CALLBACK_CURRENTNESS).body]


class _EndpointError(RuntimeError):
    pass


class _ProfileKey(str):
    label: str
    state: dict[str, Any]

    def __new__(cls, label: str, state: dict[str, Any]):
        instance = super().__new__(cls, "endpoint")
        instance.label = label
        instance.state = state
        return instance

    def __hash__(self) -> int:
        self.state["events"].append(("profile", self.label))
        if self.state.get("profile_error") == self.label:
            raise _EndpointError("profile evaluation")
        return super().__hash__()


class _CurrentValue(str):
    state: dict[str, Any]

    def __new__(cls, label, state):
        instance = super().__new__(cls, label)
        instance.state = state
        return instance

    def current(self):
        value = self.state.get("drift") != self
        self.state["events"].append(("current", str(self), value))
        return value


class _RecordingContext:
    def __init__(self, state):
        self.state = state

    def __enter__(self):
        self.state["events"].append(("enter",))
        if self.state.get("enter_error") is not None:
            raise self.state["enter_error"]
        return self

    def __exit__(self, kind, value, traceback):
        self.state["events"].append(("exit", kind.__name__ if kind else None,
                                    value is self.state.get("body_error") if value else False))
        if self.state.get("cleanup_error") is not None:
            raise self.state["cleanup_error"]
        return self.state.get("suppress", False)


def _accessor(state):
    module = ModuleType("synthetic.endpoint_registry")
    namespace = vars(module)
    namespace["_frame"] = sys._getframe
    exec(compile("""
def factory(state):
    def get_original_endpoint(module_name, endpoint_name, unused=None, *, flag=None):
        state['events'].append(('accessor', endpoint_name, _frame(1).f_code.co_name))
        if state.get('accessor_error') is not None:
            raise state['accessor_error']
        return state['profiles']
    return get_original_endpoint
""", "<synthetic accessor>", "exec"), namespace)
    function = namespace["factory"](state)
    namespace["get_original_endpoint"] = function
    registry = {module.__name__: module}
    closure = function.__closure__
    return (function, function.__code__, namespace, function.__defaults__, function.__kwdefaults__,
            module, module.__name__, {"modules": registry}, registry, closure,
            tuple(id(cell.cell_contents) for cell in closure))


def _profile(state, label):
    module = ModuleType("synthetic.endpoint." + label)
    namespace = vars(module)
    namespace["_frame"] = sys._getframe
    exec(compile("""
def factory(state):
    def endpoint(first=None, *args, flag=None, **kwargs):
        state['events'].append(('endpoint', _frame(1).f_code.co_name, (first, *args), tuple(kwargs.items())))
        if state.get('endpoint_error') is not None:
            raise state['endpoint_error']
        return state['context']
    return endpoint
""", "<synthetic endpoint>", "exec"), namespace)
    function = namespace["factory"](state)
    function.__wrapped__ = "original wrapped " + label
    closure = function.__closure__
    return ({"endpoint": function}, _ProfileKey(label, state), function, function.__code__, namespace,
            function.__defaults__, function.__kwdefaults__, tuple(function.__kwdefaults__.items()),
            closure, tuple(cell.cell_contents for cell in closure), function.__wrapped__)


def _replace(items, index, value):
    changed = list(items)
    changed[index] = value
    return tuple(changed)

def _mutate(state, scenario):
    binding, profile = state["binding"], state["profiles"][0]
    accessor, endpoint = binding[0], profile[2]
    if scenario == "valid":
        return
    if scenario.startswith("accessor_slot_"):
        slot = int(scenario.rsplit("_", 1)[1])
        values = {0: object(), 1: object(), 2: {}, 3: (), 4: {}, 5: ModuleType("wrong"),
                  6: "wrong", 7: {}, 8: {}, 9: (), 10: ()}
        state["binding"] = _replace(binding, slot, values[slot])
    elif scenario in ("accessor_list", "accessor_short"):
        state["binding"] = list(binding) if scenario == "accessor_list" else binding[:-1]
    elif scenario in ("accessor_namespace_key", "accessor_system_key", "accessor_registry_key"):
        binding[{"accessor_namespace_key": 2, "accessor_system_key": 7,
                 "accessor_registry_key": 8}[scenario]][1] = None
    elif scenario == "accessor_rebound":
        binding[2]["get_original_endpoint"] = object()
    elif scenario == "accessor_code":
        accessor.__code__ = endpoint.__code__
    elif scenario == "accessor_defaults":
        accessor.__defaults__ = (object(),)
    elif scenario == "accessor_kwdefaults":
        accessor.__kwdefaults__ = {"flag": object()}
    elif scenario == "accessor_kwdefault_contents":
        # Original accessor validation retains the mapping identity only.
        accessor.__kwdefaults__["flag"] = object()
    elif scenario == "accessor_closure":
        accessor.__closure__[0].cell_contents = {}
    elif scenario == "accessor_error":
        state["accessor_error"] = _EndpointError("accessor")
    elif scenario in ("profiles_empty", "profiles_list", "profiles_large"):
        state["profiles"] = {"profiles_empty": (), "profiles_list": [profile],
                             "profiles_large": (profile,) * 17}[scenario]
    elif scenario in ("profile_list", "profile_short"):
        state["profiles"] = (list(profile) if scenario == "profile_list" else profile[:-1],)
    elif scenario.startswith("profile_slot_"):
        slot = int(scenario.rsplit("_", 1)[1])
        values = {0: [], 2: object(), 3: object(), 4: {}, 5: (), 6: {}, 7: (),
                  8: (), 9: (), 10: object()}
        state["profiles"] = (_replace(profile, slot, values[slot]),)
    elif scenario == "profile_no_export_binding":
        state["profiles"] = (_replace(profile, 0, None),)
    elif scenario == "profile_namespace_key":
        profile[0][1] = None
    elif scenario == "profile_rebound":
        profile[0]["endpoint"] = object()
    elif scenario == "profile_globals_key":
        profile[4][1] = None
    elif scenario == "profile_attribute_key":
        endpoint.__dict__[1] = None
    elif scenario == "profile_code":
        endpoint.__code__ = accessor.__code__
    elif scenario == "profile_defaults":
        endpoint.__defaults__ = (object(),)
    elif scenario == "profile_kwdefaults":
        endpoint.__kwdefaults__ = {"flag": None}
    elif scenario == "profile_kwdefault_value":
        endpoint.__kwdefaults__["flag"] = object()
    elif scenario == "profile_kwdefault_key":
        endpoint.__kwdefaults__[1] = object()
    elif scenario == "profile_kwdefault_snapshot":
        state["profiles"] = (_replace(profile, 7, (object(),)),)
    elif scenario == "profile_closure":
        endpoint.__closure__[0].cell_contents = {}
    elif scenario == "profile_wrapped":
        endpoint.__wrapped__ = object()
    elif scenario in ("eager_profiles", "eager_profile_error"):
        state["profiles"] = (_replace(profile, 3, object()), _profile(state, "second"))
        if scenario == "eager_profile_error":
            state["profile_error"] = "second"
    elif scenario == "valid_profiles":
        state["profiles"] = (profile, _profile(state, "second"))
    else:
        raise AssertionError("unknown scenario: " + scenario)


def _namespace(site, scenario):
    state: dict[str, Any] = {"events": []}
    state["context"] = ((0, 1, 2, 3, 4, ("selected backend",))
                        if site == "snapshot" else _RecordingContext(state))
    state["profiles"] = (_profile(state, "first"),)
    state["binding"] = _accessor(state)
    _mutate(state, scenario)
    arguments = {"seal": ("original generator", ("definitions",), ("bindings",)),
                 "callback": ("module", "copy", "original read", "read", "backend"),
                 "snapshot": ("resolved binary",)}[site]
    namespace = {
        "__name__": "synthetic.binary_pipeline", "_BinaryFunctionType": FunctionType,
        "_BinaryModuleType": ModuleType, "_BINARY_ACCESSOR_BINDING": state["binding"],
        "_endpoint_arguments": arguments,
        "_endpoint_kwargs": {"files": []} if site == "snapshot" else {},
        "_endpoint_name": {"seal": "seal_original_binary_producer",
                           "callback": "original_binary_pipeline",
                           "snapshot": "binary_dependency_snapshot"}[site],
        "original_raw_binary_cache": SimpleNamespace(__wrapped__="original generator"),
        "_DEFINITIONS": ("definitions",), "_BINDINGS": ("bindings",),
        "module": SimpleNamespace(resolved_path="resolved binary") if site == "snapshot" else "module",
        "copy_module": "copy", "original_read": "original read", "read": "read",
        "backend": "backend", "_events": state["events"],
    }
    if site == "callback":
        for name in ("module", "copy_module", "original_read", "read", "backend"):
            namespace[name] = _CurrentValue(str(namespace[name]), state)

        def definitions_current():
            state["events"].append(("current", "definitions", True))
            return True

        namespace["_definitions_current"] = definitions_current
    return namespace, state


def _execute(site, scenario, *, legacy, fault="none"):
    namespace, state = _namespace(site, scenario)
    if fault in ("endpoint", "enter", "cleanup"):
        state[fault + "_error"] = _EndpointError(fault)
    if fault in ("body", "body_cleanup", "suppress_body", "interrupt"):
        state["body_error"] = KeyboardInterrupt("body") if fault == "interrupt" else _EndpointError("body")
    if fault == "body_cleanup":
        state["cleanup_error"] = _EndpointError("cleanup")
    if fault == "suppress_body":
        state["suppress"] = True
    statements = _legacy_statements(site) if legacy else _current_statements(site)
    if site != "seal":
        if site == "callback":
            statements.append(ast.parse("_events.append(('after',))").body[0])
        else:
            statements.append(ast.parse("_events.append(('selected', selected))").body[0])
        statements = [ast.FunctionDef(
            name="original_raw_binary_cache" if site == "callback" else "_run_native_binary_audit_in_operation",
            args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
            body=statements, decorator_list=[],
        )]
    module = ast.fix_missing_locations(ast.Module(body=statements, type_ignores=[]))
    error = None
    try:
        exec(compile(module, "<extracted binary endpoint>", "exec"), namespace)
        if site == "snapshot":
            namespace["_run_native_binary_audit_in_operation"]()
        elif site == "callback":
            with contextmanager(namespace["original_raw_binary_cache"])() as value:
                state["events"].append(("body", value))
                if fault == "drift":
                    state["drift"] = "module"
                if state.get("body_error") is not None:
                    raise state["body_error"]
    except BaseException as caught:
        error = caught
    return (
        tuple(state["events"]), type(error).__name__ if error is not None else None,
        str(error) if error is not None else None,
        type(error.__context__).__name__ if error is not None and error.__context__ is not None else None,
        tuple(key for key in ("accessor_error", "endpoint_error", "enter_error", "body_error", "cleanup_error")
              if error is not None and error is state.get(key)),
    )

_SCENARIOS = (
    "valid", "accessor_list", "accessor_short", "accessor_namespace_key",
    "accessor_system_key", "accessor_registry_key", "accessor_rebound",
    "accessor_code", "accessor_defaults", "accessor_kwdefaults",
    "accessor_kwdefault_contents", "accessor_closure", "accessor_error",
    "profiles_empty", "profiles_list", "profiles_large", "profile_list", "profile_short",
    "profile_no_export_binding", "profile_namespace_key", "profile_rebound",
    "profile_globals_key", "profile_attribute_key", "profile_code", "profile_defaults",
    "profile_kwdefaults", "profile_kwdefault_value", "profile_kwdefault_key",
    "profile_kwdefault_snapshot", "profile_closure", "profile_wrapped",
    "eager_profiles", "eager_profile_error", "valid_profiles",
    *("accessor_slot_" + str(slot) for slot in range(11)),
    *("profile_slot_" + str(slot) for slot in (0, 2, 3, 4, 5, 6, 7, 8, 9, 10)),
)
_SITES = ("seal", "callback", "snapshot")


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("scenario", _SCENARIOS)
def test_endpoint_statements_match_original_expression(site, scenario):
    assert _execute(site, scenario, legacy=False) == _execute(site, scenario, legacy=True)


@pytest.mark.parametrize("site", _SITES)
def test_original_endpoint_caller_frame_and_argument_order_are_preserved(site):
    result = _execute(site, "valid", legacy=False)
    expected_frame = {"seal": "<module>", "callback": "original_raw_binary_cache",
                      "snapshot": "_run_native_binary_audit_in_operation"}[site]
    assert result[1] is None
    assert result[0][0][2] == expected_frame
    endpoint = next(event for event in result[0] if event[0] == "endpoint")
    assert endpoint[1] == expected_frame
    assert endpoint[2] == {
        "seal": ("original generator", ("definitions",), ("bindings",)),
        "callback": ("module", "copy", "original read", "read", "backend"),
        "snapshot": ("resolved binary",),
    }[site]
    expected_keywords = (("files", []),) if site == "snapshot" else ()
    assert endpoint[3] == expected_keywords
    if site == "callback":
        assert [event[0] for event in result[0]] == [
            "accessor", "profile", "endpoint", "enter", "body", "exit",
            "current", "current", "current", "current", "current", "current", "after",
        ]
    elif site == "snapshot":
        assert result[0][-1] == ("selected", "selected backend")


@pytest.mark.parametrize("site", _SITES)
def test_profile_checks_remain_eager_even_when_an_earlier_profile_fails(site):
    result = _execute(site, "eager_profiles", legacy=False)
    assert [event for event in result[0] if event[0] == "profile"] == [
        ("profile", "first"), ("profile", "second"),
    ]
    assert result[1:3] == ("ValueError", "original_binary_endpoint_definition_changed")
    assert not any(event[0] == "endpoint" for event in result[0])


@pytest.mark.parametrize("fault", [
    "endpoint", "enter", "body", "cleanup", "body_cleanup", "suppress_body", "interrupt", "drift",
])
def test_original_callback_exception_identity_and_retirement_order_are_preserved(fault):
    assert _execute("callback", "valid", legacy=False, fault=fault) == _execute(
        "callback", "valid", legacy=True, fault=fault,
    )


@pytest.mark.parametrize("site", ["seal", "snapshot"])
def test_original_noncontext_endpoint_exception_identity_is_preserved(site):
    assert _execute(site, "valid", legacy=False, fault="endpoint") == _execute(
        site, "valid", legacy=True, fault="endpoint",
    )


class _OriginalNames(ast.NodeTransformer):
    def visit_Name(self, node):
        return ast.copy_location(ast.Name(id={
            "_binary_accessor": "_binary_ib", "_binary_profile": "_binary_pr",
        }.get(node.id, node.id), ctx=node.ctx), node)


@pytest.mark.parametrize("site", _SITES)
def test_refactor_retains_the_original_accessor_and_profile_predicate_asts(site):
    original = ast.parse(_LEGACY_EXPRESSION, mode="eval")
    expected = [n.test for n in ast.walk(original) if isinstance(n, ast.IfExp)]
    expected.sort(key=lambda node: "_binary_ib" not in ast.dump(node))
    actual = [n.test.operand for n in _current_statements(site)
              if isinstance(n, ast.If) and isinstance(n.test, ast.UnaryOp)
              and isinstance(n.test.op, ast.Not)
              and any(name in ast.dump(n.test)
                      for name in ("_binary_accessor", "_binary_profiles"))]
    assert len(actual) == len(expected) == 2
    for current, legacy in zip(actual, expected):
        assert ast.dump(_OriginalNames().visit(current), include_attributes=False) == ast.dump(
            legacy, include_attributes=False,
        )


def test_callback_preserves_original_post_consumer_currentness_guard():
    actual = _current_statements("callback")[-1]
    expected = ast.parse(_CALLBACK_CURRENTNESS).body[0]
    assert ast.dump(actual, include_attributes=False) == ast.dump(expected, include_attributes=False)
