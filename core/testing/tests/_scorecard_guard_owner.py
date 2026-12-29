from pathlib import Path
import ast, builtins, hashlib, json, sys
from types import ModuleType, SimpleNamespace
from typing import overload
import pytest
root = Path(sys.argv[1]).resolve()
mode = sys.argv[2]
assert mode in {"normal", "error", "interrupt", "override"}
output = Path(sys.argv[3]).resolve()
assert not output.exists() and output.parent.is_dir()
source = root / "core/llm/tests/conftest.py"
data = source.read_bytes()
# This reader approves the full fixture independently of the launch catalogue.
assert hashlib.sha256(data).hexdigest() == "e4cc140039f5e772c20e97e30d7330bc2c9e05e27de83a352f0ea7dc304f127e"
aggregation_source = root / "core/llm/tests/test_scorecard_flush_aggregation.py"
aggregation_data = aggregation_source.read_bytes()
assert hashlib.sha256(aggregation_data).hexdigest() == "2dc23870f5f0aba904bc8dbfeac1033226b94dd07bde7b575555884715046565"
client_source = root / "core/llm/client.py"
client_tree = ast.parse(client_source.read_bytes())
client_class = next(n for n in client_tree.body if isinstance(n, ast.ClassDef) and n.name == "LLMClient")
# Pin the exercised component, not unrelated client-module edits.
flush_source = next(n for n in client_class.body if isinstance(n, ast.FunctionDef) and n.name == "flush_usage_to_scorecard")
assert hashlib.sha256(ast.dump(flush_source, include_attributes=False).encode()).hexdigest() == "dd66c42b40b50e2eba2427000e3dc46887d4562eea625f3934255edb08429835"
assert not client_class.bases and not client_class.keywords and not client_class.decorator_list
# Approve only the two typing declarations immediately before the cache
# method. All executable methods retain the restricted decorator check.
cache_positions = [
    i for i, member in enumerate(client_class.body)
    if isinstance(member, ast.FunctionDef) and member.name == "_get_cached_response"
]
first, second, implementation = cache_positions
assert first + 1 == second and second + 1 == implementation
type_stubs = ast.parse("""
@overload
def _get_cached_response(self, cache_key: str, *, with_metadata: Literal[False] = False) -> str | None: ...
@overload
def _get_cached_response(self, cache_key: str, *, with_metadata: Literal[True]) -> LLMResponse | None: ...
""").body
# Class attributes must not shadow the approved decorator bindings.
decorators = {"property", "staticmethod", "overload"}
for position, node in enumerate(client_class.body):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        assert node.name not in decorators
        assert all(isinstance(value, ast.Constant) for value in node.args.defaults + [v for v in node.args.kw_defaults if v is not None])
        if position in (first, second):
            assert ast.dump(node) == ast.dump(type_stubs[position - first])
            continue
        assert all(isinstance(d, ast.Name) and d.id in {"property", "staticmethod"} for d in node.decorator_list)
    elif isinstance(node, ast.Assign):
        assert all(isinstance(t, ast.Name) and t.id not in decorators for t in node.targets)
        assert isinstance(node.value, ast.Constant)
    elif isinstance(node, ast.AnnAssign):
        assert isinstance(node.target, ast.Name) and node.target.id not in decorators
        assert node.value is None or isinstance(node.value, ast.Constant)
    else:
        assert isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
future = ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)
client_namespace = {"__name__": "owned_source_client_declaration", "overload": overload}
exec(compile(ast.fix_missing_locations(ast.Module(body=[future, client_class], type_ignores=[])), str(client_source), "exec"), client_namespace)
client = ModuleType("owned_source_client")
vars(client)["LLMClient"] = client_namespace["LLMClient"]
original = client.LLMClient.flush_usage_to_scorecard
fixture_tree = ast.parse(data)
node = next(n for n in fixture_tree.body if isinstance(n, ast.FunctionDef) and n.name == "_isolate_scorecard")
node.decorator_list = []
wrapper = next(n for n in fixture_tree.body if isinstance(n, ast.FunctionDef) and n.name == "monkeypatch")
wrapper.decorator_list = []
lookups: list[str] = []
imports: list[str] = []


class _LoadedClient:
    def get(self, name):
        assert name == "core.llm.client"
        lookups.append(name)
        return client


# Exercise the preloaded branch inside an isolated registry. The real
# interpreter's client binding and finder list are never patched.
prior_finder = object()
finders = [prior_finder]
fixture_sys = SimpleNamespace(modules=_LoadedClient(), meta_path=finders)


def importing(name, globals=None, locals=None, fromlist=(), level=0):
    assert level == 0
    imports.append(name)
    if name == "sys":
        assert not fromlist
        return fixture_sys
    if name == "types":
        assert not fromlist
        return sys.modules[name]
    assert name == "importlib._bootstrap" and tuple(fromlist) == ("_ModuleLockManager",)
    return sys.modules[name]


namespace = {"pytest": pytest, "__builtins__": dict(vars(builtins), __import__=importing)}
exec(compile(ast.Module(body=[node, wrapper], type_ignores=[]), str(source), "exec"), namespace)
isolate = namespace["_isolate_scorecard"]
patch_body = namespace["monkeypatch"]
assert callable(isolate) and callable(patch_body)
forbidden: list[str] = []
def audit(event, args):
    if event.startswith(("subprocess.", "socket.", "ctypes.")) or event in {"os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.exec", "os.kill", "os.killpg"}:
        forbidden.append(event)
        raise AssertionError("forbidden action: " + event)
sys.addaudithook(audit)
aggregation_tree = ast.parse(aggregation_data)
aggregation = next(n for n in aggregation_tree.body if isinstance(n, ast.FunctionDef) and n.name == "_reset_registry")
aggregation.decorator_list = []
vars(client)["_SCORECARD_FLUSH_CLIENTS"] = []
vars(client)["_SCORECARD_ATEXIT_ARMED"] = False
registry_before = client._SCORECARD_FLUSH_CLIENTS
armed_before = client._SCORECARD_ATEXIT_ARMED
aggregation_namespace = {"client_mod": client, "LLMClient": client.LLMClient, "_REAL_FLUSH": original}
exec(compile(ast.Module(body=[aggregation], type_ignores=[]), str(aggregation_source), "exec"), aggregation_namespace)
reset_registry = aggregation_namespace["_reset_registry"]
assert callable(reset_registry)
# Acquire the body stack first to exercise explicit owner ordering.
body = pytest.MonkeyPatch()
fixture = body_scope = None
try:
    fixture = isolate()
    assert next(fixture) is None
    guard = client.LLMClient.flush_usage_to_scorecard
    assert guard is not original and lookups == ["core.llm.client"]
    assert imports == ["sys", "types", "importlib._bootstrap"]
    assert len(finders) == 2 and finders[1] is prior_finder
    body_scope = patch_body(None, None, body)
    assert next(body_scope) is body
    if mode == "override":
        reset_registry(body)
        assert client.LLMClient.flush_usage_to_scorecard is original
        assert client._SCORECARD_FLUSH_CLIENTS is not registry_before
        assert client._SCORECARD_ATEXIT_ARMED is True
    else:
        body.undo()
        assert client.LLMClient.flush_usage_to_scorecard is guard
    failure = RuntimeError("owned fixture body error") if mode == "error" else KeyboardInterrupt("owned fixture body interrupt") if mode == "interrupt" else None
    caught = None
    try:
        if failure is not None:
            raise failure
    except (RuntimeError, KeyboardInterrupt) as error:
        caught = error
    assert caught is failure
    assert client.LLMClient.flush_usage_to_scorecard is (original if mode == "override" else guard)
    # Run the exact wrapper teardown before the exact private owner teardown.
    try:
        next(body_scope)
    except StopIteration:
        pass
    else:
        raise AssertionError("body wrapper yielded twice")
    body_scope = None
    survived = client.LLMClient.flush_usage_to_scorecard is guard
    assert survived
    assert client._SCORECARD_FLUSH_CLIENTS is registry_before and client._SCORECARD_ATEXIT_ARMED is armed_before
    try:
        next(fixture)
    except StopIteration:
        pass
    else:
        raise AssertionError("fixture yielded twice")
    fixture = None
    assert fixture_sys.meta_path is finders and finders == [prior_finder]
    assert lookups == ["core.llm.client"]
    assert client.LLMClient.flush_usage_to_scorecard is original
    body.undo()
    assert client.LLMClient.flush_usage_to_scorecard is original
    assert not forbidden
    payload = {"mode": mode, "guard_survives_body_undo": survived, "expected_body_outcome_preserved": True, "deliberate_body_override_supported": True, "body_wrapper_drained_before_owner_exit": True, "late_body_undo_keeps_original": True, "guard_original_restored_before_rescue": True, "borrowed_registry_identity_preserved": True, "actual_source_class_declaration": True, "client_constructor_or_method_never_called": True, "forbidden_attempts": forbidden}
finally:
    if body_scope is not None:
        body_scope.close()
    body.undo()
    if fixture is not None:
        fixture.close()
    client.LLMClient.flush_usage_to_scorecard = original
    vars(client)["_SCORECARD_FLUSH_CLIENTS"] = registry_before
    vars(client)["_SCORECARD_ATEXIT_ARMED"] = armed_before
assert client.LLMClient.flush_usage_to_scorecard is original
payload["independent_class_binding_rescue_complete"] = True
with output.open("x") as stream:
    json.dump(payload, stream)
