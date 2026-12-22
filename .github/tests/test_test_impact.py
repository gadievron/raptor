"""Tests for .github/scripts/test_impact.py — cached graphs and timing inputs."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "scripts"), *sys.path]):
    import test_impact


class TestCachePath:
    def test_cache_lives_in_per_uid_private_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(test_impact, "tempfile", SimpleNamespace(gettempdir=lambda: str(tmp_path)))
        p = test_impact._cache_path(Path("/some/repo"))
        assert p is not None
        d = p.parent
        assert d.name == f"raptor-test-impact-{os.getuid()}"
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
        assert d.stat().st_uid == os.getuid()

    def test_same_repo_same_path(self, tmp_path, monkeypatch):
        monkeypatch.setattr(test_impact, "tempfile", SimpleNamespace(gettempdir=lambda: str(tmp_path)))
        a = test_impact._cache_path(Path("/some/repo"))
        b = test_impact._cache_path(Path("/some/repo"))
        c = test_impact._cache_path(Path("/other/repo"))
        assert a == b
        assert a != c

    def test_symlinked_dir_disables_cache(self, tmp_path, monkeypatch):
        # A pre-positioned symlink where the cache dir should be is a
        # squat — run uncached rather than follow it.
        monkeypatch.setattr(test_impact, "tempfile", SimpleNamespace(gettempdir=lambda: str(tmp_path)))
        target = tmp_path / "elsewhere"
        target.mkdir()
        (tmp_path / f"raptor-test-impact-{os.getuid()}").symlink_to(target)
        assert test_impact._cache_path(Path("/some/repo")) is None


def test_graph_cache_detects_same_mtime_content_changes(tmp_path):
    source = tmp_path / 'owned.py'
    source.write_text('import before\n')
    stamp = source.stat()
    before = test_impact._files_fingerprint([Path('owned.py')], tmp_path)
    source.write_text('import after_\n')
    os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert source.stat().st_mtime_ns == stamp.st_mtime_ns
    assert test_impact._files_fingerprint([Path('owned.py')], tmp_path) != before


def test_graph_builder_changes_invalidate_unmodified_sources(tmp_path):
    source = tmp_path / 'owned.py'
    source.write_text('import owned\n')
    rules = tmp_path / '.github/scripts/codeql_scope.py'
    rules.parent.mkdir(parents=True)
    rules.write_text('BEFORE = 1\n')
    before = test_impact._files_fingerprint([Path('owned.py')], tmp_path)
    rules.write_text('AFTER_ = 1\n')
    assert test_impact._files_fingerprint([Path('owned.py')], tmp_path) != before


@pytest.mark.skipif(sys.platform != 'linux', reason='exercise POSIX undecodable path bytes')
def test_graph_fingerprint_accepts_non_utf8_filenames(tmp_path):
    name = Path(os.fsdecode(b'owned-\xff.py'))
    (tmp_path / name).write_text('import owned\n')
    assert test_impact._files_fingerprint([name], tmp_path)


@pytest.mark.parametrize("diff_spec", [None, "HEAD"])
def test_diff_preserves_changed_filename_bytes(tmp_path, monkeypatch, diff_spec):
    from core.testing.gitrepo import git_run, init_scratch_repo, supports_non_utf8_filenames

    repo = init_scratch_repo(tmp_path)
    names = ["space name.py", "café.py", "line\nname.py", "tab\tname.py",
             'quote"name.py', "trailing-space "]
    if os.name == "posix" and supports_non_utf8_filenames(repo):
        names.append(os.fsdecode(b"raw-\xff.py"))
    for name in names:
        (repo / name).write_text("before = 1\n")
    git_run(repo, "add", "-A")
    git_run(repo, "commit", "-qm", "base")
    for name in names:
        (repo / name).write_text("after = 2\n")
    # Include staged and unstaged edits in the same diff.
    git_run(repo, "add", "--", names[0])
    monkeypatch.chdir(repo)
    for quote_path in ("true", "false"):
        git_run(repo, "config", "core.quotePath", quote_path)
        actual = test_impact.get_changed_files_from_diff(diff_spec)
        assert set(actual) == set(names)
        assert len(actual) == len(names)


def test_diff_failure_remains_fatal(tmp_path, monkeypatch, capsys):
    from core.testing.gitrepo import init_scratch_repo

    monkeypatch.chdir(init_scratch_repo(tmp_path))
    with pytest.raises(SystemExit) as exc:
        test_impact.get_changed_files_from_diff("missing-revision")
    assert exc.value.code == 1
    error = capsys.readouterr().err
    assert "git diff failed:" in error
    assert "missing-revision" in error
    assert "b'" not in error


@pytest.mark.parametrize('mode', [0o755, 0o770, 0o777], ids=['world-readable', 'group-writable', 'world-writable'])
def test_existing_nonprivate_cache_directory_disables_cache(tmp_path, monkeypatch, mode):
    monkeypatch.setattr(test_impact, 'tempfile', SimpleNamespace(gettempdir=lambda: str(tmp_path)))
    directory = tmp_path / f'raptor-test-impact-{os.getuid()}'
    directory.mkdir()
    directory.chmod(mode)
    assert test_impact._cache_path(Path('/owned/repo')) is None


def _graph_payload():
    return dict(version=1, fingerprint='current', parse_failures=0,
                reverse_graph={'core/helper.py': ['core/tests/test_helper.py']})


@pytest.mark.parametrize('payload', [None, [], 'cache', 1], ids=['null', 'array', 'string', 'number'])
def test_nonobject_graph_cache_is_a_miss(tmp_path, payload):
    cache = tmp_path / 'graph.json'
    cache.write_text(json.dumps(payload))
    assert test_impact._load_cached_graph(cache, 'current') is None


@pytest.mark.parametrize('field,value', [
    ('reverse_graph', None),
    ('reverse_graph', {'core/helper.py': 'core/tests/test_helper.py'}),
    ('reverse_graph', {'core/helper.py': [1]}),
    ('reverse_graph', {'../helper.py': []}),
    ('reverse_graph', {'core/helper.py': ['/outside.py']}),
    ('reverse_graph', {'core/helper.py': ['core/../outside.py']}),
    ('reverse_graph', {'core/helper.py': ['core/bad\0.py']}),
    ('reverse_graph', {'core/helper.py': ['core//test.py']}),
    ('version', True), ('version', 1.0), ('version', 2),
    ('parse_failures', None), ('parse_failures', -1), ('parse_failures', True),
    ('fingerprint', 'stale'),
], ids=['missing-graph', 'string-edges', 'nonpath-edge', 'parent-source',
        'absolute-edge', 'parent-edge', 'nul-edge', 'noncanonical-edge',
        'boolean-version', 'float-version', 'old-version', 'missing-failures',
        'negative-failures', 'boolean-failures', 'stale-fingerprint'])
def test_malformed_graph_cache_is_a_miss(tmp_path, field, value):
    payload = _graph_payload()
    payload[field] = value
    cache = tmp_path / 'graph.json'
    cache.write_text(json.dumps(payload))
    assert test_impact._load_cached_graph(cache, 'current') is None


@pytest.mark.parametrize('field', ['reverse_graph', 'parse_failures'])
def test_incomplete_graph_cache_is_a_miss(tmp_path, field):
    payload = _graph_payload()
    del payload[field]
    cache = tmp_path / 'graph.json'
    cache.write_text(json.dumps(payload))
    assert test_impact._load_cached_graph(cache, 'current') is None


@pytest.mark.parametrize('raw', [b'\xff', b'{"version":'], ids=['invalid-utf8', 'truncated-json'])
def test_unreadable_graph_cache_is_a_miss(tmp_path, raw):
    cache = tmp_path / 'graph.json'
    cache.write_bytes(raw)
    assert test_impact._load_cached_graph(cache, 'current') is None


def test_valid_graph_cache_roundtrips_empty_and_unusual_paths(tmp_path):
    cache = tmp_path / 'graph.json'
    for graph in ({}, {Path('core/café.py'): {Path('core/line\nname.py')}}):
        test_impact._save_graph_cache(cache, 'current', graph, 2)
        assert test_impact._load_cached_graph(cache, 'current') == (graph, 2)


def test_malformed_cache_rebuilds_and_preserves_affected_tests(tmp_path, monkeypatch, capsys):
    helper = tmp_path / 'core/pkg/helper.py'
    helper.parent.mkdir(parents=True)
    helper.write_text('VALUE = 1\n')
    test = tmp_path / 'core/pkg/tests/test_helper.py'
    test.parent.mkdir()
    test.write_text('from core.pkg import helper\ndef test_value():\n    assert helper.VALUE == 1\n')
    files = test_impact.discover_py_files(tmp_path, extra_roots=test_impact._EXTRA_ROOTS)
    payload = _graph_payload()
    payload.update(fingerprint=test_impact._files_fingerprint(files, tmp_path), reverse_graph=[])
    cache = tmp_path / 'graph.json'
    cache.write_text(json.dumps(payload))
    monkeypatch.setattr(test_impact, '_cache_path', lambda repo: cache)
    monkeypatch.setattr(sys, 'argv', ['test_impact.py', '--repo', str(tmp_path), '--json', 'core/pkg/helper.py'])
    for status in ['miss', 'hit']:
        assert test_impact.main() == 0
        result = json.loads(capsys.readouterr().out)
        assert result['graph_cache'] == status
        assert result['affected_tests'] == ['core/pkg/tests/test_helper.py']


def test_duration_estimates_ignore_invalid_values(tmp_path):
    payload = {'core/test_a.py::one': 1.25, 'core/test_a.py::two': 2,
               'core/test_b.py::zero': 0, '::missing-file': 1,
               'bad.py::nan': float('nan'), 'bad.py::infinity': float('inf'),
               'bad.py::negative': -2, 'bad.py::bool': True,
               'bad.py::huge-int': 10 ** 400, 'bad.py::string': '2'}
    (tmp_path / '.test_durations').write_text(json.dumps(payload))
    assert test_impact._load_test_durations(tmp_path) == {'core/test_a.py': 3.25, 'core/test_b.py': 0.0}


@pytest.mark.parametrize('second', ['a.py::two', 'b.py::one'], ids=['within-file', 'across-files'])
def test_overflowing_duration_total_disables_estimates(tmp_path, second):
    (tmp_path / '.test_durations').write_text(json.dumps({'a.py::one': 1e308, second: 1e308}))
    assert test_impact._load_test_durations(tmp_path) is None


def test_invalid_utf8_duration_data_disables_estimates(tmp_path):
    (tmp_path / '.test_durations').write_bytes(b'\xff')
    assert test_impact._load_test_durations(tmp_path) is None



def test_changed_paths_decode_raw_git_names_without_creating_them(monkeypatch):
    import subprocess

    from core.testing.module_bindings import patch_module_attribute

    raw = b"raw-\xff.py\0line\nname.py\0"
    patch_module_attribute(monkeypatch, test_impact, "subprocess", "run",
                           lambda *a, **kw: subprocess.CompletedProcess(["git"], 0, stdout=raw, stderr=b""))
    assert test_impact.get_changed_files_from_diff("HEAD") == [
        item.decode("utf-8", "surrogateescape") for item in raw.split(b"\0") if item
    ]


@pytest.mark.parametrize("changed", [
    "packages/ghidra/tests/worker_server_cases.py",
    "packages/ghidra/server_worker.py",
], ids=["private-case", "runtime"])
def test_private_cases_select_driver_with_fresh_or_cached_graph(
    tmp_path, monkeypatch, capsys, changed,
):
    worker = "packages/ghidra/tests/worker_server_cases.py"
    driver = "packages/ghidra/tests/test_server.py"
    sources = {
        driver: "def short_sock_dir(): pass\ndef test_driver(): pass\n",
        worker: (
            "from packages.ghidra.tests.test_server import short_sock_dir\n"
            "from packages.ghidra import server_worker\n"
            "def test_case(): pass\n"
        ),
        "packages/ghidra/server_worker.py": "VALUE = 1\n",
    }
    for name, source in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    monkeypatch.setattr(test_impact, "_cache_path", lambda repo: tmp_path / "graph.json")
    monkeypatch.setattr(sys, "argv", [
        "test_impact.py", "--repo", str(tmp_path), "--json", "--compare", changed,
    ])
    for cache_status in ("miss", "hit"):
        assert test_impact.main() == 0
        result = json.loads(capsys.readouterr().out)
        assert result["graph_cache"] == cache_status
        assert result["affected_tests"] == [driver]
        assert result["comparison"]["total_affected_tests"] == 1
        assert test_impact.tier_test_count(tmp_path, set())["python (fast)"] == 1



@pytest.mark.parametrize("reference", ["basename", "full-path", "collision"])
def test_filename_helper_dependencies_match_ci_and_survive_cache(
    tmp_path, monkeypatch, capsys, reference,
):
    import test_scope

    helper = "core/example/tests/_worker.py"
    bridge = "core/example/tests/_bridge.py"
    driver = "core/example/tests/test_driver.py"
    other = "core/other/tests/test_unrelated.py"
    literal = helper if reference == "full-path" else "_worker.py"
    sources = {
        helper: "raise RuntimeError('helper must never be imported or executed')\n",
        bridge: "WORKER = " + repr(literal) + "\n",
        driver: "from core.example.tests import _bridge\n",
        other: "def test_unrelated(): pass\n",
    }
    if reference == "collision":
        sources["core/other/tests/_worker.py"] = "raise RuntimeError('also inert')\n"
    for name, text in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    expected = [driver]
    ci = test_scope.compute_tier_dispatch([helper], tmp_path)
    assert ci["python"]["files"] == [Path(driver)]
    capsys.readouterr()
    monkeypatch.setattr(test_impact, "_cache_path", lambda repo: tmp_path / "graph.json")
    monkeypatch.setattr(sys, "argv", ["test_impact.py", "--repo", str(tmp_path), "--json", helper])
    original = test_impact.build_graph
    calls = []

    def counted(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(test_impact, "build_graph", counted)
    for status in ("miss", "hit"):
        assert test_impact.main() == 0
        result = json.loads(capsys.readouterr().out)
        assert result["graph_cache"] == status
        assert result["affected_tests"] == expected
    assert len(calls) == 1, "cache hit must not build or reparse a second graph"
    # Equal basenames are conservative dependencies, not executable targets.
    if reference == "collision":
        monkeypatch.setattr(sys, "argv", ["test_impact.py", "--repo", str(tmp_path), "--json", "core/other/tests/_worker.py"])
        assert test_impact.main() == 0
        assert json.loads(capsys.readouterr().out)["affected_tests"] == expected



def test_exact_helper_path_and_changed_reference_keep_narrow_cache(tmp_path, monkeypatch, capsys):
    helper = "core/example/tests/_worker.py"
    other = "core/other/tests/_worker.py"
    bridge = "core/example/tests/_bridge.py"
    driver = "core/example/tests/test_driver.py"
    sources = {helper: "raise RuntimeError('never execute')\n",
               other: "raise RuntimeError('never execute')\n",
               bridge: "WORKER = " + repr(helper) + "\n",
               driver: "from core.example.tests import _bridge\n"}
    for name, text in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    monkeypatch.setattr(test_impact, "_cache_path", lambda repo: tmp_path / "graph.json")

    def select(changed):
        monkeypatch.setattr(sys, "argv", ["test_impact.py", "--repo", str(tmp_path), "--json", changed])
        assert test_impact.main() == 0
        return json.loads(capsys.readouterr().out)

    assert select(helper)["affected_tests"] == [driver]
    assert select(other)["affected_tests"] == []
    # The source fingerprint, not a second registry/hash update, expires edges.
    (tmp_path / bridge).write_text("WORKER = None\n")
    result = select(helper)
    assert result["graph_cache"] == "miss"
    assert result["affected_tests"] == []



def _impact_fixture_repo(tmp_path, monkeypatch):
    sources = {
        'core/example/model.py': 'VALUE = 1\n',
        'core/example/tests/test_code.py': 'from core.example import model\n',
        'core/example/tests/test_data.py': "from pathlib import Path\nDATA = Path(__file__).parent / 'fixtures'\n",
        'core/other/tests/test_unrelated.py': 'def test_unrelated(): pass\n',
        'core/example/tests/fixtures/cache.pyc': 'inert, never imported',
        'core/example/tests/fixtures/input.json': '{}',
        'core/example/tests/fixtures/source.PY': 'inert fixture data',
    }
    for name, text in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    monkeypatch.setattr(test_impact, '_cache_path', lambda repo: tmp_path / 'graph.json')


def _impact_json(tmp_path, monkeypatch, capsys, changed):
    monkeypatch.setattr(sys, 'argv', ['test_impact.py', '--repo', str(tmp_path), '--json', *changed])
    assert test_impact.main() == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('changed,expected', [
    ('core/example/model.py', ['core/example/tests/test_code.py']),
    ('core/example/tests/test_code.py', ['core/example/tests/test_code.py']),
    ('core/example/tests/fixtures/cache.pyc', []),
])
def test_python_only_impact_avoids_unused_fixture_census(tmp_path, monkeypatch, capsys, changed, expected):
    _impact_fixture_repo(tmp_path, monkeypatch)
    original = test_impact.build_data_file_map
    calls = []

    def counted(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(test_impact, 'build_data_file_map', counted)
    result = _impact_json(tmp_path, monkeypatch, capsys, [changed])
    assert result['affected_tests'] == expected
    assert calls == [], 'Python/bytecode-only input cannot use the non-Python fixture map'


@pytest.mark.parametrize('changed,expected', [
    (['core/example/tests/fixtures/input.json'], ['core/example/tests/test_data.py']),
    (['core/example/model.py', 'core/example/tests/fixtures/input.json'],
     ['core/example/tests/test_code.py', 'core/example/tests/test_data.py']),
    (['core/example/tests/fixtures/source.PY'], ['core/example/tests/test_data.py']),
])
def test_fixture_impact_keeps_data_and_mixed_changes(tmp_path, monkeypatch, capsys, changed, expected):
    _impact_fixture_repo(tmp_path, monkeypatch)
    original = test_impact.build_data_file_map
    calls = []

    def counted(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(test_impact, 'build_data_file_map', counted)
    result = _impact_json(tmp_path, monkeypatch, capsys, changed)
    assert result['affected_tests'] == expected
    assert calls == [True]



@pytest.mark.parametrize('case', ['deleted-fixture', 'deleted-fixture-directory',
                                  'bundled-data', 'deleted-bundled-data', 'unknown-owner',
                                  'existing-fixture', 'unrelated-doc', 'mixed-deletion'])
def test_impact_resources_keep_coverage_without_live_inventory(tmp_path, monkeypatch, capsys, case):
    import shutil

    _impact_fixture_repo(tmp_path, monkeypatch)
    model = tmp_path / 'core/example/model.py'
    model.write_text("from pathlib import Path\nCONFIG = Path(__file__).parent / 'data' / 'rules.json'\ndef load():\n    return CONFIG.read_text()\n")
    extra = tmp_path / 'core/consumer/tests/test_consumer.py'
    extra.parent.mkdir(parents=True)
    extra.write_text('from core.example import model\n')
    bundled = tmp_path / 'core/example/data/rules.json'
    bundled.parent.mkdir()
    bundled.write_text('{}')
    fixture = 'core/example/tests/fixtures/input.json'
    package_tests = ['core/consumer/tests/test_consumer.py', 'core/example/tests/test_code.py',
                     'core/example/tests/test_data.py']
    if case in {'deleted-fixture', 'mixed-deletion'}:
        (tmp_path / fixture).unlink()
        changed = [fixture]
        expected = package_tests[1:]
        if case == 'mixed-deletion':
            changed.append('core/example/model.py')
            expected = package_tests
    elif case == 'deleted-fixture-directory':
        shutil.rmtree((tmp_path / fixture).parent)
        changed, expected = [fixture], package_tests[1:]
    elif case in {'bundled-data', 'deleted-bundled-data'}:
        if case == 'deleted-bundled-data':
            bundled.unlink()
            bundled.parent.rmdir()
        changed, expected = ['core/example/data/rules.json'], package_tests
    elif case == 'unknown-owner':
        changed = ['core/orphan/missing.json']
        expected = [*package_tests, 'core/other/tests/test_unrelated.py']
    elif case == 'existing-fixture':
        changed, expected = [fixture], ['core/example/tests/test_data.py']
    else:
        doc = tmp_path / 'docs/readme.md'
        doc.parent.mkdir()
        doc.write_text('inert documentation')
        changed, expected = ['docs/readme.md'], []
    result = _impact_json(tmp_path, monkeypatch, capsys, changed)
    assert result['affected_tests'] == expected



@pytest.mark.parametrize('changed,kind,expected', [
    ('core/example/tests/fixtures/missing.json', 'owning-package',
     ['core/example/tests/test_code.py', 'core/example/tests/test_data.py']),
    ('core/orphan/missing.json', 'all-tests',
     ['core/example/tests/test_code.py', 'core/example/tests/test_data.py', 'core/other/tests/test_unrelated.py']),
])
def test_resource_fallback_is_reported_as_conservative(tmp_path, monkeypatch, capsys, changed, kind, expected):
    _impact_fixture_repo(tmp_path, monkeypatch)
    result = _impact_json(tmp_path, monkeypatch, capsys, [changed])
    assert result['resource_fallbacks'] == {changed: kind}
    assert result['affected_tests'] == expected



@pytest.mark.parametrize('broken', [None, 'core/example/bridge.py', 'core/example/tests/test_driver.py'],
                         ids=['complete', 'intermediate-parse-error', 'consumer-parse-error'])
def test_impact_incomplete_graph_retains_candidate_tests_fresh_and_cached(tmp_path, monkeypatch, capsys, broken):
    sources = {
        'core/example/model.py': 'VALUE = 1\n',
        'core/example/bridge.py': 'from core.example import model\n',
        'core/example/tests/test_driver.py': 'from core.example import bridge\n',
        'core/other/tests/test_unrelated.py': 'def test_unrelated(): pass\n',
    }
    for name, text in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('def broken(:\n' if name == broken else text)
    monkeypatch.setattr(test_impact, '_cache_path', lambda repo: tmp_path / 'graph.json')
    expected = ['core/example/tests/test_driver.py']
    if broken:
        expected.append('core/other/tests/test_unrelated.py')
    for status in ('miss', 'hit'):
        result = _impact_json(tmp_path, monkeypatch, capsys, ['core/example/model.py'])
        assert result['graph_cache'] == status
        assert result['affected_tests'] == expected
        assert result.get('graph_parse_failures', 0) == int(broken is not None)



def _impact_filename_input(tmp_path, monkeypatch, name, *, as_json=False):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('def test_owned(): pass\n')
    if '*' in name:
        (tmp_path / name.replace('*', 'decoy')).write_text('def test_decoy(): pass\n')
    if '?' in name:
        (tmp_path / name.replace('?', 'x')).write_text('def test_decoy(): pass\n')
    if '$OWNED_FILENAME_PART' in name:
        (tmp_path / name.replace('$OWNED_FILENAME_PART', 'decoy')).write_text('def test_decoy(): pass\n')
    monkeypatch.setattr(test_impact, '_cache_path', lambda _: None)
    monkeypatch.setattr(sys, 'argv', ['test_impact.py', '--repo', str(tmp_path), '--no-cache',
                                    *(['--json'] if as_json else []), '--', name])


@pytest.mark.skipif(os.name == 'nt', reason='POSIX-shell filename contract')
@pytest.mark.parametrize('name', [
    'core/tests/test_with spaces.py', 'core/tests/test_with\ttab.py',
    'core/tests/test_with\nnewline.py', "core/tests/test_single'quote.py",
    'core/tests/test_double"quote.py', 'core/tests/test_star*.py',
    'core/tests/test_query?.py', 'core/tests/test_$OWNED_FILENAME_PART.py',
    '@owned_test.py', '--owned_test.py', 'core/tests/test_ordinary.py',
])
def test_printed_pytest_command_preserves_literal_file_arguments(tmp_path, monkeypatch, capsys, name):
    import shlex
    import shutil
    import subprocess

    _impact_filename_input(tmp_path, monkeypatch, name)
    assert test_impact.main() == 0
    output = capsys.readouterr().out
    tail = output.partition('=== Pytest commands ===\n')[2]
    assert tail
    start = tail.index('  pytest ')
    command = tail[start + 2:].removesuffix('\n')
    # Reject malformed/extra commands before exercising the Bash argv sink.
    tokens = shlex.split(command)
    assert tokens[:3] == ['pytest', '-m', 'not integration and not slow and not corpus']
    assert len(tokens) == 4 and Path(tokens[3]) == Path(name)
    assert not tokens[3].startswith(('-', '@')), 'literal path may become a pytest option/argfile'
    record = tmp_path / 'captured-args'
    script = r'''pytest() { printf '%s\0' "$@" > "$CAPTURE_ARGS"; }
''' + command
    # Only an owned argv sink (printf), never pytest or the selected sources.
    bash = shutil.which('bash')
    assert bash is not None, 'POSIX command-rendering test requires Bash'
    result = subprocess.run([bash, '--noprofile', '--norc', '-e', '-u',
                             '-o', 'pipefail', '-c', script], cwd=tmp_path,
                            env={'PATH': '/usr/bin:/bin', 'CAPTURE_ARGS': str(record),
                                 'OWNED_FILENAME_PART': 'decoy', 'LC_ALL': 'C'},
                            capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr
    args = [os.fsdecode(value) for value in record.read_bytes().split(b'\0')[:-1]]
    assert args[:2] == ['-m', 'not integration and not slow and not corpus']
    assert len(args) == 3 and Path(args[2]) == Path(name)


@pytest.mark.parametrize('name', ['core/tests/test_owned[case].py', 'core/tests/[owned]/test_case.py'])
def test_command_output_refuses_unrepresentable_pytest_files(tmp_path, monkeypatch, capsys, name):
    _impact_filename_input(tmp_path, monkeypatch, name)
    assert test_impact.main() == 2
    captured = capsys.readouterr()
    assert 'pytest selection' in captured.err
    assert '  pytest -m ' not in captured.out


@pytest.mark.parametrize('name', ['core/tests/test_owned[case].py', 'core/tests/[owned]/test_case.py'])
def test_json_planning_still_describes_unrepresentable_filenames(tmp_path, monkeypatch, capsys, name):
    _impact_filename_input(tmp_path, monkeypatch, name, as_json=True)
    assert test_impact.main() == 0
    assert json.loads(capsys.readouterr().out)['affected_tests'] == [name]



def _dependency_impact_repo(tmp_path, monkeypatch):
    sources = {
        'core/app/model.py': 'VALUE = 1\n',
        'core/app/tests/test_model.py': 'from core.app import model\n',
        'core/app/tests/test_slow.py': 'import pytest\npytestmark = pytest.mark.slow\ndef test_owned(): pass\n',
        'core/sandbox/tests/test_boundary.py': 'def test_owned(): pass\n',
        'packages/sca/tests/test_dependency.py': 'def test_owned(): pass\n',
        'engine/demo/tests/test_rule.py': 'def test_owned(): pass\n',
        '.github/scripts/tests/test_scope.py': 'def test_owned(): pass\n',
        'packages/ghidra/tests/worker_server_cases.py': 'def test_case(): pass\n',
        'packages/ghidra/tests/test_server.py': 'def test_driver(): pass\n',
    }
    for name in ('uv.lock', 'uv.toml', 'pyproject.toml', 'requirements-dev.txt',
                 'requirements.py', 'requirements/base.txt', 'nested/uv.lock',
                 'nested/pyproject.toml', 'docs/overview.md'):
        sources[name] = ''
    for name, source in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    monkeypatch.setattr(test_impact, '_cache_path', lambda repo: tmp_path / 'graph.json')
    expected = {
        'core/app/tests/test_model.py', 'core/sandbox/tests/test_boundary.py',
        'packages/sca/tests/test_dependency.py', 'engine/demo/tests/test_rule.py',
        '.github/scripts/tests/test_scope.py', 'packages/ghidra/tests/test_server.py',
    }
    return expected


def _dependency_impact_json(tmp_path, monkeypatch, capsys, changed, cached):
    expected = Path(__file__).resolve().parents[1] / 'scripts/test_impact.py'
    assert Path(test_impact.__file__).resolve() == expected
    assert Path(test_impact.main.__code__.co_filename).resolve() == expected
    if cached:
        primed = _impact_json(tmp_path, monkeypatch, capsys, ['docs/overview.md'])
        assert primed['graph_cache'] == 'miss'
    result = _impact_json(tmp_path, monkeypatch, capsys, changed)
    assert result['graph_cache'] == ('hit' if cached else 'miss')
    assert result['graph_parse_failures'] == 0
    return result


@pytest.mark.parametrize('cached', [False, True], ids=['fresh', 'cached'])
@pytest.mark.parametrize('changed', [
    ['uv.lock'], ['uv.toml'], ['pyproject.toml'], ['requirements-dev.txt'],
    ['requirements.py'], ['uv.lock', 'core/app/model.py'],
], ids=['lock', 'uv-config', 'project', 'requirements', 'python-named-manifest', 'mixed'])
def test_root_dependency_changes_retain_all_candidate_environments(
    tmp_path, monkeypatch, capsys, changed, cached,
):
    expected = _dependency_impact_repo(tmp_path, monkeypatch)
    result = _dependency_impact_json(tmp_path, monkeypatch, capsys, changed, cached)
    assert set(result['affected_tests']) == expected
    assert result['slow_excluded'] == 1
    assert 'packages/ghidra/tests/worker_server_cases.py' not in result['affected_tests']
    assert result['by_environment']['sandbox'] == ['core/sandbox/tests/test_boundary.py']
    assert 'packages/sca/tests/test_dependency.py' in result['by_environment']['standard']
    assert result['by_environment']['engine'] == ['engine/demo/tests/test_rule.py']


@pytest.mark.parametrize('cached', [False, True], ids=['fresh', 'cached'])
@pytest.mark.parametrize('changed,expected', [
    (['nested/uv.lock'], set()),
    (['nested/pyproject.toml'], set()),
    (['core/app/model.py'], {'core/app/tests/test_model.py'}),
    (['requirements/base.txt'], {
        'core/app/tests/test_model.py', 'packages/ghidra/tests/test_server.py',
    }),
], ids=['nested-lock', 'nested-project', 'ordinary-source', 'legacy-directory'])
def test_nonmanifest_changes_keep_narrow_and_legacy_impact_policy(
    tmp_path, monkeypatch, capsys, changed, expected, cached,
):
    _dependency_impact_repo(tmp_path, monkeypatch)
    result = _dependency_impact_json(tmp_path, monkeypatch, capsys, changed, cached)
    assert set(result['affected_tests']) == expected


@pytest.mark.parametrize('cached', [False, True], ids=['fresh', 'cached'])
@pytest.mark.parametrize('changed', [
    ['docs/uv.lock'], ['docs/pyproject.toml'],
], ids=['docs-lock', 'docs-project'])
def test_nested_docs_manifests_retain_ordinary_ci_lint_routing(
    tmp_path, monkeypatch, capsys, changed, cached,
):
    _dependency_impact_repo(tmp_path, monkeypatch)
    changed_path = tmp_path / changed[0]
    changed_path.parent.mkdir(parents=True, exist_ok=True)
    changed_path.write_text('')
    result = _dependency_impact_json(tmp_path, monkeypatch, capsys, changed, cached)
    assert set(result['affected_tests']) == {'.github/scripts/tests/test_scope.py'}
