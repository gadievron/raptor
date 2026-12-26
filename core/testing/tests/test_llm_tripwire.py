"""Real subprocess proofs of the opt-in CI LLM tripwire."""

import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from core.testing.llm_tripwire import Listener

ROOT = Path(__file__).resolve().parents[3]


def test_plugin_import_does_not_initialize_sdk_or_console_handlers():
    code = '''
import logging, sys
sys.path.insert(0, sys.argv[1])
import core.testing.llm_tripwire
assert 'core.llm.client' not in sys.modules
assert 'core.logging' not in sys.modules
assert not logging.getLogger('raptor').handlers
from core.llm.model_brokers import BROKER_REGISTRY_ERROR, MODEL_BROKERS
assert BROKER_REGISTRY_ERROR is None, BROKER_REGISTRY_ERROR
assert MODEL_BROKERS == ()
assert 'core.llm.client' not in sys.modules
'''
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code, str(ROOT)],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_listener_records_bounded_body_and_joins(tmp_path):
    journal = tmp_path / "requests.jsonl"
    listener = Listener(journal, "unit")
    listener.active = "test-owned-node"
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(Request(listener.url + "/chat/completions",
                            data=b"x" * 70000), timeout=3)
        assert error.value.code == 400
        row = json.loads(journal.read_text())
        assert row["active_test"] == "test-owned-node"
        assert len(row["body_excerpt"]) == 4096
        assert row["path"] == "/v1/chat/completions"
    finally:
        listener.close()
    assert not listener.thread.is_alive()


@pytest.mark.parametrize("workers", [0, 2])
@pytest.mark.parametrize("leak", [False, True])
@pytest.mark.wall_budget(30)  # Starts real nested pytest/xdist processes.
def test_swallowed_child_request_fails_session(tmp_path, workers, leak):
    """A child catches HTTPError and its test passes; CI must still fail."""
    if workers:
        pytest.importorskip("xdist")
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_child.py").write_text('''
import json, os, subprocess, sys
def test_child_request():
    if os.environ['MAKE_LEAK'] == '0':
        return
    code = """
import json, os
from urllib.request import Request, urlopen
from urllib.error import HTTPError
config = json.load(open(os.environ['RAPTOR_CONFIG']))
endpoint = config['models'][0]['api_base']
try:
    urlopen(Request(endpoint + '/chat/completions',
                    data=b'{"messages":[{"content":"tripwire proof"}]}'), timeout=3)
except HTTPError as error:
    assert error.code == 400
"""
    subprocess.run([sys.executable, '-I', '-c', code], check=True, timeout=10)
''')
    evidence = tmp_path / "evidence"
    bootstrap = (
        "import sys;sys.path.insert(0,sys.argv.pop(1));"
        "import pytest;raise SystemExit(pytest.main(sys.argv[1:]))"
    )
    env = dict(os.environ, MAKE_LEAK=str(int(leak)), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    for key in ("PYTEST_ADDOPTS", "PYTEST_XDIST_WORKER", "PYTEST_XDIST_WORKER_COUNT",
                "PYTEST_XDIST_TESTRUNUID", "RAPTOR_TEST_LIVE_LLM"):
        env.pop(key, None)
    result = subprocess.run(
        [sys.executable, "-c", bootstrap, str(ROOT), "-q", "-p",
         "core.testing.llm_tripwire", "--llm-tripwire-dir", str(evidence),
         *(["-p", "xdist.plugin", "-n", str(workers)] if workers else []),
         str(tmp_path / "test_child.py")],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == int(leak), result.stdout + result.stderr
    rows = [json.loads(line) for p in evidence.glob("*/*.jsonl")
            for line in p.read_text().splitlines()]
    assert len(rows) == int(leak)
    if leak:
        assert rows[0]["active_test"].endswith("test_child.py::test_child_request")
        if workers:
            assert rows[0]["worker"].startswith("gw")
        else:
            assert rows[0]["worker"] == "controller"
        assert "tripwire proof" in rows[0]["body_excerpt"]
        assert "LLM tripwire FAILED" in result.stdout


def test_terminal_summary_escapes_hostile_rows(tmp_path):
    """Journal rows quote whatever connected (method, path, raw SNI
    hostname bytes); the terminal relay must render them inert —
    non-printables escaped — before the operator terminal sees them."""
    from types import SimpleNamespace

    from core.testing import llm_tripwire as tw

    directory = tmp_path / "journal"
    directory.mkdir()
    hostile_path = "/v1/\x1b]0;owned\x07\x1b[2J\x9bchat"
    (directory / "gw0.jsonl").write_text(json.dumps({
        "time_ns": 0, "worker": "gw0", "active_test": "pkg/t.py::test_x",
        "previous_test": None, "method": "POST", "path": hostile_path,
        "body_excerpt": "",
    }) + "\n")
    host_dir = tmp_path / "host"
    host_dir.mkdir()
    (host_dir / "connections.jsonl").write_text(json.dumps({
        "owner_pid": 1234, "worker": "gw0",
        "origin_test": "pkg/t.py::test_x", "active_test": "pkg/t.py::test_x",
        "hostname": "evil.\x1b[31mexample\x07.com",
    }) + "\n")
    listener = SimpleNamespace(count=1, worker_requests=0,
                               journal_errors=["\x1b[31mjournal boom"],
                               host_dir=host_dir)

    lines: list[str] = []

    class _FakeReporter:
        config = SimpleNamespace(stash={tw._KEY: (listener, directory, {})})

        def section(self, title, **kw):
            lines.append(title)

        def write_line(self, line, **kw):
            lines.append(line)

    tw.pytest_terminal_summary(_FakeReporter())
    joined = "\n".join(lines)
    assert "LLM tripwire FAILED" in joined
    assert "LLM hostname tripwire FAILED" in joined
    for raw in ("\x1b", "\x07", "\x9b"):
        assert raw not in joined, "raw control byte reached the terminal"
    assert "\\x1b" in joined  # escaped, not stripped: evidence survives


def test_terminal_summary_survives_torn_journal_lines(tmp_path):
    """Workers append journal/connection rows concurrently; a torn
    (partial) line or a valid-but-non-object JSON line must not raise
    during the summary and mask the surviving evidence rows."""
    from types import SimpleNamespace

    from core.testing import llm_tripwire as tw

    directory = tmp_path / "journal"
    directory.mkdir()
    good_row = json.dumps({
        "time_ns": 0, "worker": "gw0", "active_test": "pkg/t.py::test_x",
        "previous_test": None, "method": "POST", "path": "/v1/chat",
        "body_excerpt": "",
    })
    (directory / "gw0.jsonl").write_text(
        '{"time_ns": 0, "worker": "gw1", "acti\n'  # torn mid-write
        "42\n"                                      # valid non-object JSON
        + good_row + "\n",
    )
    host_dir = tmp_path / "host"
    host_dir.mkdir()
    good_conn = json.dumps({
        "owner_pid": 1234, "worker": "gw0",
        "origin_test": "pkg/t.py::test_x", "active_test": "pkg/t.py::test_x",
        "hostname": "example.com",
    })
    (host_dir / "connections.jsonl").write_text(
        '{"owner_pid": 99, "wor\n'  # torn mid-write
        "[]\n"                       # valid non-object JSON
        + good_conn + "\n",
    )
    listener = SimpleNamespace(count=1, worker_requests=0,
                               journal_errors=[], host_dir=host_dir)

    lines: list[str] = []

    class _FakeReporter:
        config = SimpleNamespace(stash={tw._KEY: (listener, directory, {})})

        def section(self, title, **kw):
            lines.append(title)

        def write_line(self, line, **kw):
            lines.append(line)

    tw.pytest_terminal_summary(_FakeReporter())
    joined = "\n".join(lines)
    assert "LLM tripwire FAILED" in joined
    assert "pkg/t.py::test_x" in joined        # surviving journal row printed
    assert "LLM hostname tripwire FAILED" in joined
    assert "pid=1234" in joined                # surviving connection row printed
    assert "host=example.com" in joined


@pytest.fixture
def _owned_models_source(pytestconfig, tmp_path_factory):
    """Only controlled producer data; never start a listener or call a provider."""
    from core.testing import llm_tripwire as tw

    directory = tmp_path_factory.mktemp("owned-tripwire-model-source")
    source = directory / "controller-models.json"
    payload = json.dumps({"models": [{
        "provider": "openai", "model": "gpt-5.2", "api_key": "ci-tripwire",
        "api_base": "http://127.0.0.1:9/v1", "timeout": 2,
    }]})
    source.write_text(payload, encoding="utf-8")
    source.chmod(0o600)
    previous = pytestconfig.stash.get(tw._MODELS, None)
    pytestconfig.stash[tw._MODELS] = (source, payload)
    try:
        with pytest.MonkeyPatch.context() as environment:
            environment.setenv("RAPTOR_CONFIG", str(source))
            yield source, payload
    finally:
        if previous is None:
            del pytestconfig.stash[tw._MODELS]
        else:
            pytestconfig.stash[tw._MODELS] = previous


def test_case_models_are_private_stable_and_not_unlinked(
        request, pytestconfig, tmp_path, _owned_models_source):
    import inspect
    import stat
    from core.testing import llm_tripwire as tw

    source, payload = _owned_models_source
    publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
    next(publisher)
    selected = Path(os.environ["RAPTOR_CONFIG"])
    try:
        assert selected.is_relative_to(tmp_path) and selected != source
        assert not source.is_relative_to(tmp_path)
        assert selected.read_text(encoding="utf-8") == payload
        identity = selected.stat()
        assert stat.S_ISREG(identity.st_mode)
        assert identity.st_uid == os.geteuid() and identity.st_nlink == 1
        assert identity.st_mode & 0o077 == 0
        assert selected.parent.stat().st_uid == os.geteuid()
        assert selected.parent.stat().st_mode & 0o077 == 0
        # Observe the actual resource while a dependent cleanup still needs it.
        assert Path(os.environ["RAPTOR_CONFIG"]).stat() == identity
    finally:
        publisher.close()
    assert os.environ["RAPTOR_CONFIG"] == str(source)
    assert selected.stat() == identity
    assert selected.read_text(encoding="utf-8") == source.read_text(encoding="utf-8")


def test_case_models_survive_shared_undo_and_allow_explicit_override(
        request, pytestconfig, tmp_path, _owned_models_source):
    import inspect
    from core.testing import llm_tripwire as tw

    source, _ = _owned_models_source
    publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
    next(publisher)
    selected = os.environ["RAPTOR_CONFIG"]
    shared = pytest.MonkeyPatch()
    try:
        shared.setenv("RAPTOR_CONFIG", str(tmp_path / "explicit.json"))
        assert os.environ["RAPTOR_CONFIG"] != selected
        shared.undo()
        assert os.environ["RAPTOR_CONFIG"] == selected
        with pytest.MonkeyPatch.context() as explicit:
            explicit.setenv("RAPTOR_CONFIG", "")
            assert os.environ["RAPTOR_CONFIG"] == ""
        assert os.environ["RAPTOR_CONFIG"] == selected
        assert Path(selected).is_file()
    finally:
        shared.undo()
        publisher.close()
    assert os.environ["RAPTOR_CONFIG"] == str(source)


@pytest.mark.parametrize("value", [None, "", "explicit.json", "missing.json"],
                         ids=["unset", "empty", "explicit", "missing"])
def test_case_models_preserve_existing_explicit_configuration(
        request, pytestconfig, tmp_path, _owned_models_source, value):
    import inspect
    from core.testing import llm_tripwire as tw

    before = tuple(tmp_path.iterdir())
    with pytest.MonkeyPatch.context() as explicit:
        if value is None:
            explicit.delenv("RAPTOR_CONFIG", raising=False)
        else:
            explicit.setenv("RAPTOR_CONFIG", value)
        publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
        next(publisher)
        try:
            assert os.environ.get("RAPTOR_CONFIG") == value
            assert tuple(tmp_path.iterdir()) == before
        finally:
            publisher.close()
        assert os.environ.get("RAPTOR_CONFIG") == value


def test_case_models_do_not_allocate_an_unrequested_root(pytestconfig, _owned_models_source):
    import inspect
    from types import SimpleNamespace
    from core.testing import llm_tripwire as tw

    def no_fixture(name):
        pytest.fail("unexpected fixture allocation: " + name)

    source, _ = _owned_models_source
    request = SimpleNamespace(fixturenames=(), getfixturevalue=no_fixture)
    publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
    next(publisher)
    try:
        assert os.environ["RAPTOR_CONFIG"] == str(source)
    finally:
        publisher.close()


@pytest.mark.parametrize("fault", [None, "write", "close"], ids=["success", "write", "close"])
def test_case_models_publish_only_after_original_descriptor_close(
        request, pytestconfig, tmp_path, _owned_models_source, fault):
    import errno
    import inspect
    from core.testing import llm_tripwire as tw

    source, payload = _owned_models_source
    original_fdopen = os.fdopen
    descriptors = []
    events = []

    class ControlledStream:
        def __init__(self, stream):
            self.stream = stream

        def write(self, text):
            assert os.environ["RAPTOR_CONFIG"] == str(source)
            events.append("write")
            if fault == "write":
                raise OSError("owned model write failure")
            return self.stream.write(text)

        def flush(self):
            assert os.environ["RAPTOR_CONFIG"] == str(source)
            return self.stream.flush()

        def close(self):
            assert os.environ["RAPTOR_CONFIG"] == str(source)
            events.append("close")
            self.stream.close()
            if fault == "close":
                raise OSError("owned model close failure")

    def controlled_fdopen(descriptor, *args, **kwargs):
        assert kwargs["closefd"] is False
        descriptors.append(descriptor)
        return ControlledStream(original_fdopen(descriptor, *args, **kwargs))

    with pytest.MonkeyPatch.context() as controlled:
        controlled.setattr(tw.os, "fdopen", controlled_fdopen)
        publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
        if fault is None:
            next(publisher)
            try:
                assert Path(os.environ["RAPTOR_CONFIG"]).read_text(encoding="utf-8") == payload
            finally:
                publisher.close()
        else:
            with pytest.raises(OSError, match="owned model " + fault + " failure"):
                next(publisher)
            assert os.environ["RAPTOR_CONFIG"] == str(source)
    assert events == ["write", "close"] and len(descriptors) == 1
    with pytest.raises(OSError) as closed:
        os.fstat(descriptors[0])
    assert closed.value.errno == errno.EBADF


@pytest.fixture
def _case_models_dependency(request, pytestconfig, tmp_path, _owned_models_source):
    import inspect
    from core.testing import llm_tripwire as tw

    source, _ = _owned_models_source
    publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
    next(publisher)
    selected = Path(os.environ["RAPTOR_CONFIG"])
    observed = []
    try:
        yield selected, observed
    finally:
        # The dependent fixture below must retire before this publisher ends.
        assert observed == ["dependent cleanup"]
        assert os.environ["RAPTOR_CONFIG"] == str(selected) and selected.is_file()
        publisher.close()
        assert os.environ["RAPTOR_CONFIG"] == str(source) and selected.is_file()


@pytest.fixture
def _models_retirement_observation(_case_models_dependency):
    selected, observed = _case_models_dependency
    yield selected
    assert os.environ["RAPTOR_CONFIG"] == str(selected) and selected.is_file()
    observed.append("dependent cleanup")


def test_case_models_outlive_dependent_fixture_cleanup(_models_retirement_observation):
    assert _models_retirement_observation.is_file()


@pytest.mark.parametrize("primary_phase,primary_kind,stream_kind,descriptor_kind,expected", [
    ("write", "interrupt", "ordinary", "ordinary", "primary"),
    ("flush", "budget", "ordinary", "ordinary", "primary"),
    ("write", "ordinary", "interrupt", "ordinary", "stream"),
    ("flush", "ordinary", None, "budget", "descriptor"),
    (None, None, "interrupt", "ordinary", "stream"),
    (None, None, "ordinary", "budget", "descriptor"),
    ("write", "budget", "interrupt", "budget", "primary"),
    ("write", "ordinary", "ordinary", "ordinary", "primary"),
])
def test_case_models_retire_once_and_preserve_protected_priority(
        request, pytestconfig, tmp_path, _owned_models_source,
        primary_phase, primary_kind, stream_kind, descriptor_kind, expected):
    import errno
    import inspect
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.testing import llm_tripwire as tw

    def owned_error(kind, label):
        if kind == "interrupt":
            return KeyboardInterrupt("owned " + label)
        if kind == "budget":
            return LLMBudgetExceededError("owned " + label)
        return OSError("owned " + label)

    faults = {"primary": owned_error(primary_kind, "primary"),
              "stream": owned_error(stream_kind, "stream"),
              "descriptor": owned_error(descriptor_kind, "descriptor")}
    source, _ = _owned_models_source
    original_fdopen, original_close = os.fdopen, os.close
    descriptors = []
    events = []

    class ControlledStream:
        def __init__(self, stream):
            self.stream = stream

        def write(self, text):
            assert os.environ["RAPTOR_CONFIG"] == str(source)
            events.append("write")
            if primary_phase == "write":
                raise faults["primary"]
            return self.stream.write(text)

        def flush(self):
            assert os.environ["RAPTOR_CONFIG"] == str(source)
            events.append("flush")
            self.stream.flush()
            if primary_phase == "flush":
                raise faults["primary"]

        def close(self):
            assert os.environ["RAPTOR_CONFIG"] == str(source)
            events.append("stream")
            self.stream.close()
            if stream_kind is not None:
                raise faults["stream"]

    def fdopen(descriptor, *args, **kwargs):
        assert kwargs["closefd"] is False
        descriptors.append(descriptor)
        return ControlledStream(original_fdopen(descriptor, *args, **kwargs))

    def close(descriptor):
        assert descriptor == descriptors[0]
        assert os.environ["RAPTOR_CONFIG"] == str(source)
        events.append("descriptor")
        original_close(descriptor)
        if descriptor_kind is not None:
            raise faults["descriptor"]

    with pytest.MonkeyPatch.context() as controlled:
        controlled.setattr(tw.os, "fdopen", fdopen)
        controlled.setattr(tw.os, "close", close)
        publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
        with pytest.raises(BaseException) as caught:
            next(publisher)
        assert caught.value is faults[expected]
        assert os.environ["RAPTOR_CONFIG"] == str(source)
    assert events.count("stream") == events.count("descriptor") == 1
    assert events[-2:] == ["stream", "descriptor"] and len(descriptors) == 1
    with pytest.raises(OSError) as retired:
        os.fstat(descriptors[0])
    assert retired.value.errno == errno.EBADF



@pytest.fixture(scope="module")
def _module_models_publication(tmp_path_factory, pytestconfig):
    from core.testing import llm_tripwire as tw

    root = tmp_path_factory.mktemp("owned-module-models")
    bootstrap = tmp_path_factory.mktemp("owned-module-bootstrap") / "models.json"
    payload = '{"models": [{"api_base": "http://127.0.0.1:9/v1"}]}'
    bootstrap.write_text(payload, encoding="utf-8")
    bootstrap.chmod(0o600)
    previous = pytestconfig.stash.get(tw._MODELS, None)
    pytestconfig.stash[tw._MODELS] = (bootstrap, payload)
    events = []
    try:
        with pytest.MonkeyPatch.context() as environment:
            environment.setenv("RAPTOR_CONFIG", str(bootstrap))
            with tw.owned_models_configuration(pytestconfig, root):
                selected = Path(os.environ["RAPTOR_CONFIG"])
                identity = selected.stat()
                events.append("producer")
                try:
                    assert selected.read_text(encoding="utf-8") == payload
                finally:
                    # Stand in for dependent resource cleanup, not KEY retirement.
                    assert os.environ["RAPTOR_CONFIG"] == str(selected)
                    assert selected.stat() == identity
                    events.append("dependent cleanup")
            assert os.environ["RAPTOR_CONFIG"] == str(bootstrap)
            events.append("publisher exit")
    finally:
        if previous is None:
            del pytestconfig.stash[tw._MODELS]
        else:
            pytestconfig.stash[tw._MODELS] = previous
    # No module-owned environment remains while later function owners run.
    yield root, selected, identity, payload, events


def test_module_models_publish_and_retire_before_function_interval(
        request, pytestconfig, tmp_path, _owned_models_source, _module_models_publication):
    import inspect
    import stat
    from core.testing import llm_tripwire as tw

    root, selected, identity, payload, events = _module_models_publication
    assert events == ["producer", "dependent cleanup", "publisher exit"]
    assert selected.is_relative_to(root) and not selected.is_relative_to(tmp_path)
    assert selected.read_text(encoding="utf-8") == payload
    assert stat.S_ISREG(identity.st_mode)
    assert identity.st_uid == os.geteuid() and identity.st_nlink == 1
    assert identity.st_mode & 0o077 == 0
    assert selected.parent.stat().st_uid == os.geteuid()
    assert selected.parent.stat().st_mode & 0o077 == 0
    source, function_payload = _owned_models_source
    publisher = inspect.unwrap(tw._case_models_configuration)(request, pytestconfig)
    next(publisher)
    try:
        function_selected = Path(os.environ["RAPTOR_CONFIG"])
        assert function_selected.is_relative_to(tmp_path)
        assert function_selected != selected
        assert function_selected.read_text(encoding="utf-8") == function_payload
        assert selected.stat() == identity
    finally:
        publisher.close()
    assert os.environ["RAPTOR_CONFIG"] == str(source)
    assert selected.stat() == identity


def test_owned_models_inactive_plugin_preserves_input(pytestconfig, tmp_path):
    from core.testing import llm_tripwire as tw

    previous = pytestconfig.stash.get(tw._MODELS, None)
    if previous is not None:
        del pytestconfig.stash[tw._MODELS]
    before = os.environ.get("RAPTOR_CONFIG")
    try:
        with tw.owned_models_configuration(pytestconfig, tmp_path):
            assert os.environ.get("RAPTOR_CONFIG") == before
            assert tuple(tmp_path.iterdir()) == ()
    finally:
        if previous is not None:
            pytestconfig.stash[tw._MODELS] = previous
    assert os.environ.get("RAPTOR_CONFIG") == before


@pytest.mark.parametrize("value", [None, "", "explicit.json", "missing.json"],
                         ids=["unset", "empty", "explicit", "missing"])
def test_owned_models_preserve_module_override(
        pytestconfig, tmp_path, _owned_models_source, value):
    from core.testing import llm_tripwire as tw

    with pytest.MonkeyPatch.context() as explicit:
        if value is None:
            explicit.delenv("RAPTOR_CONFIG", raising=False)
        else:
            explicit.setenv("RAPTOR_CONFIG", value)
        with tw.owned_models_configuration(pytestconfig, tmp_path):
            assert os.environ.get("RAPTOR_CONFIG") == value
            assert tuple(tmp_path.iterdir()) == ()
        assert os.environ.get("RAPTOR_CONFIG") == value


@pytest.mark.parametrize("fault", [OSError, KeyboardInterrupt], ids=["ordinary", "interrupt"])
def test_owned_models_restore_only_after_dependent_cleanup(
        pytestconfig, tmp_path, _owned_models_source, fault):
    from core.testing import llm_tripwire as tw

    source, _ = _owned_models_source
    original = fault("owned dependent cleanup")
    with pytest.raises(fault) as caught:
        with tw.owned_models_configuration(pytestconfig, tmp_path):
            selected = Path(os.environ["RAPTOR_CONFIG"])
            identity = selected.stat()
            try:
                raise original
            finally:
                assert os.environ["RAPTOR_CONFIG"] == str(selected)
                assert selected.stat() == identity
    assert caught.value is original
    assert os.environ["RAPTOR_CONFIG"] == str(source)
    assert selected.stat() == identity
