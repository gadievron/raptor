from pathlib import Path
import ast, hashlib, json, logging, sys
from contextlib import ExitStack, contextmanager
from types import FunctionType, ModuleType, SimpleNamespace
import pytest
root = Path(sys.argv[1]).resolve()
mode = sys.argv[2]
assert mode in {"root", "named", "child", "root_disabled"}
output = Path(sys.argv[3]).resolve()
assert not output.exists() and output.parent.is_dir()


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate reviewed source field")
    return result


# Trust the review data beside this isolated script, never a supplied source root.
data = Path(__file__).resolve().with_name("data")
fixtures = json.loads(
    (data / "logging_fixture_sources.json").read_text(encoding="utf-8"),
    object_pairs_hook=_unique_fields,
)
launch = json.loads(
    (data / "cli_launch_contracts.json").read_text(encoding="utf-8"),
    object_pairs_hook=_unique_fields,
)["sources"]
fixture_name = "core/testing/tests/test_remaining_log_owners.py"
helper_name = "core/testing/logging_state.py"
producer_name = "core/logging/__init__.py"
sources: dict[str, bytes] = {}
for name, digest in (
    (fixture_name, fixtures[fixture_name]),
    (helper_name, launch[helper_name]),
    (producer_name, fixtures[producer_name]),
):
    raw = (root / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == digest
    sources[name] = raw

source = root / fixture_name
tree = ast.parse(sources[fixture_name])
node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "private_logs")
node.decorator_list = []
helper_source = root / helper_name
helper_tree = ast.parse(sources[helper_name])
producer = ast.parse(sources[producer_name])
constant = next(n for n in producer.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id == "NOISY_THIRD_PARTY_LOGGERS")
assert constant.value is not None
helper = ModuleType("owned_logging_state")
vars(helper).update({"__file__": str(helper_source), "logging": logging, "NOISY_THIRD_PARTY_LOGGERS": ast.literal_eval(constant.value), "ExitStack": ExitStack, "contextmanager": contextmanager})
functions: list[ast.stmt] = [n for n in helper_tree.body if isinstance(n, ast.FunctionDef)]
exec(compile(ast.Module(body=functions, type_ignores=[]), str(helper_source), "exec"), vars(helper))
namespace = {"logging": logging, "logging_state": helper, "pytest": pytest, "ExitStack": ExitStack, "SimpleNamespace": SimpleNamespace, "io": __import__("io")}
exec(compile(ast.Module(body=[node], type_ignores=[]), str(source), "exec"), namespace)
forbidden: list[str] = []
def audit(event, args):
    if event.startswith(("subprocess.", "socket.", "ctypes.")) or event in {"os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.exec", "os.kill", "os.killpg"}:
        forbidden.append(event)
        raise AssertionError("forbidden action: " + event)
sys.addaudithook(audit)


def _level_cache(logger: logging.Logger) -> dict[int, bool]:
    """Return the original mutable stdlib cache so identity checks stay meaningful."""
    value: object = getattr(logger, "_cache")
    assert isinstance(value, dict)
    return value


manager = logging.Logger.manager
caller_name = "owned-caller-cache-sentinel"
assert caller_name not in manager.loggerDict
registry_before = dict(manager.loggerDict)
existing = [logging.root] + [item for item in registry_before.values() if isinstance(item, logging.Logger)]
rescue_caches = [(logger, _level_cache(logger), dict(_level_cache(logger))) for logger in existing]
disable_before = manager.disable
threshold = logging.CRITICAL if mode == "root_disabled" else 0
logging.disable(threshold)
caller = manager.getLogger(caller_name)
caller.isEnabledFor(logging.DEBUG)
caller.isEnabledFor(logging.WARNING)
cache = _level_cache(caller)
before = dict(cache)
assert set(before) == {logging.DEBUG, logging.WARNING}
registry = dict(manager.loggerDict)
work = output.parent / "fixture-root"
work.mkdir(mode=0o700)
generator = None
try:
    with pytest.MonkeyPatch.context() as patch:
        factory = namespace["private_logs"]
        assert isinstance(factory, FunctionType)
        generator = factory(patch, work)
        state = next(generator)
        assert _level_cache(caller) is cache and cache == before
        owned = [state.root, *state.loggers.values()]
        shapes = [(item, item.name, item.parent, item.propagate) for item in owned]
        assert state.loggers["core.sandbox.proxy"].parent is state.loggers["core.sandbox"]
        assert state.loggers["jailfix_guard_walk_test.child"].parent is state.loggers["jailfix_guard_walk_test"]
        assert state.loggers["jailfix_guard_walk_test.child"].propagate is False
        own_manager = state.root.manager
        assert own_manager is not manager and own_manager.root is state.root
        assert all(item.manager is own_manager for item in owned)
        assert own_manager.disable == threshold
        handler = logging.NullHandler()
        state.instrument(handler)
        with helper.isolated_cli_logging(logger_names=tuple(state.loggers)):
            state.root.addHandler(handler)
            for item in owned:
                item.isEnabledFor(logging.DEBUG)
                assert logging.DEBUG in item._cache
            target = state.root if mode.startswith("root") else state.loggers["core.sandbox"] if mode == "named" else state.loggers["jailfix_guard_walk_test.child"]
            target.setLevel(logging.DEBUG)
            invalidated = all(not item._cache for item in owned)
            assert invalidated
            filtering = target.isEnabledFor(logging.DEBUG) is (threshold < logging.DEBUG)
            assert filtering
            assert _level_cache(caller) is cache and cache == before
        assert _level_cache(caller) is cache and cache == before
        state.verify()
        assert all((item.name, item.parent, item.propagate) == (name, parent, propagate) for item, name, parent, propagate in shapes)
        assert all(item.level == logging.ERROR for item in owned)
        closed = all(stream.closed for _, stream in state.created)
        assert closed
        generator.close()
        generator = None
    assert helper.logging is logging
    assert logging.Logger.manager is manager and manager.disable == threshold
    assert _level_cache(caller) is cache and cache == before
    assert manager.loggerDict.keys() == registry.keys()
    assert all(manager.loggerDict[name] is value for name, value in registry.items())
    payload = {"mode": mode, "borrowed_cache_preserved_before_rescue": True, "borrowed_cache_object_same": True, "private_caches_invalidated": invalidated, "disable_filtering_preserved": filtering, "private_shapes_preserved": True, "owned_streams_closed_by_source": closed, "owned_helper_restored": True, "forbidden_attempts": forbidden}
finally:
    if generator is not None:
        generator.close()
    manager.disable = disable_before
    for logger, original, contents in rescue_caches:
        assert _level_cache(logger) is original
        original.clear()
        original.update(contents)
    assert manager.loggerDict.get(caller_name) is caller
    del manager.loggerDict[caller_name]
    assert manager.loggerDict.keys() == registry_before.keys()
    assert all(manager.loggerDict[name] is value for name, value in registry_before.items())
    for file in work.iterdir():
        assert file.name == "owned-0.log" and file.is_file()
        file.unlink()
    work.rmdir()
payload["independent_identity_preserving_rescue_complete"] = True
with output.open("x") as stream:
    json.dump(payload, stream)
