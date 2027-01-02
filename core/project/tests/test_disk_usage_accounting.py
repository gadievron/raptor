"""Project footprint and reclamation estimates reflect real inode allocation."""
import os
import sys

import pytest

from core.project import disk_usage as disk
from core.project import cli
from core.project.project import Project
from core.testing.module_bindings import patch_module_attribute
from core.testing.standalone_cli import run_standalone_cli


BACKENDS = [
    pytest.param(False, id='anchored', marks=pytest.mark.skipif(
        not callable(getattr(os, 'fwalk', None)), reason='requires fwalk')),
    pytest.param(True, id='portable'),
]


def allocated(path):
    info = path.lstat()
    return info.st_blocks * 512 if hasattr(info, 'st_blocks') else info.st_size


@pytest.mark.parametrize('portable', BACKENDS)
def test_deep_walk_shares_prefixes_of_unvisited_siblings(tmp_path, monkeypatch, portable):
    root = tmp_path / 'project'
    root.mkdir()
    paths = [root]
    parent = root
    depth = 24
    for _ in range(depth):
        child, sibling = parent / 'down', parent / 'side'
        child.mkdir()
        sibling.mkdir()
        paths.extend([child, sibling])
        parent = child

    # Leave a sibling pending at every level, even on unsorted filesystems.
    binding = 'walk' if portable else 'fwalk'
    original = getattr(disk.os, binding)
    def ordered(*args, **kwargs):
        for row in original(*args, **kwargs):
            row[1].sort()
            yield row

    pending = []
    visit = disk._PendingDirectories.visit
    def observe(self, path, key):
        pending.append(len(self.prefix) + sum(
            len(name) for _, names in self.levels for name in names))
        return visit(self, path, key)

    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    patch_module_attribute(monkeypatch, disk, 'os', binding, ordered)
    monkeypatch.setattr(disk._PendingDirectories, 'visit', observe)
    usage = disk.scan_usage(root)
    assert not usage.incomplete
    assert usage.allocated_bytes == sum(map(allocated, paths))
    assert len(pending) == len(paths)
    assert max(pending) <= len(str(parent)) + 1 + (depth + 1) * len('side')


@pytest.mark.parametrize('portable', BACKENDS)
@pytest.mark.parametrize('layout', ['flat', 'nested', 'spread'])
@pytest.mark.parametrize('payload', [0, 1, 8193, 'sparse'], ids=['empty', 'small', 'blocks', 'sparse'])
@pytest.mark.parametrize('count', [1, 3], ids=['single', 'linked'])
@pytest.mark.parametrize('retained', [False, True], ids=['all-selected', 'outside-link'])
def test_unique_allocation_and_reclaimable_space(tmp_path, monkeypatch, portable, layout, payload, count, retained):
    root = tmp_path / 'project'
    root.mkdir()
    directories = [root]
    parents = [root]
    if layout == 'nested':
        (root / 'a/b').mkdir(parents=True)
        directories += [root / 'a', root / 'a/b']
        parents = [root / 'a/b']
    elif layout == 'spread':
        for name in ('a', 'b'):
            (root / name).mkdir()
        directories += [root / 'a', root / 'b']
        parents = directories[1:]
    first = parents[0] / 'data-0'
    if payload == 'sparse':
        with first.open('wb') as output:
            output.truncate(32 * 1024 * 1024)
    else:
        first.write_bytes(b'x' * payload)
    for index in range(1, count):
        os.link(first, parents[index % len(parents)] / f'data-{index}')
    if retained:
        os.link(first, tmp_path / 'retained')
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    usage = disk.scan_usage(root)
    directory_bytes = sum(allocated(path) for path in directories)
    assert not usage.incomplete
    assert usage.allocated_bytes == directory_bytes + allocated(first)
    assert usage.reclaimable_bytes == directory_bytes + (0 if retained else allocated(first))


@pytest.mark.parametrize('portable', BACKENDS)
def test_joint_roots_credit_shared_data_once_and_duplicates_add_nothing(tmp_path, monkeypatch, portable):
    first, second = tmp_path / 'first', tmp_path / 'second'
    first.mkdir()
    second.mkdir()
    (first / 'data').write_bytes(b'x' * 8193)
    os.link(first / 'data', second / 'same')
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    sizes, incomplete = disk.estimate_removals([first, second, first])
    assert not incomplete
    assert sizes[first] == allocated(first)
    assert sizes[second] == allocated(second) + allocated(first / 'data')


@pytest.mark.parametrize('portable', BACKENDS)
def test_overlapping_roots_do_not_double_count_inode_allocation(tmp_path, monkeypatch, portable):
    root = tmp_path / 'project'
    child = root / 'child'
    child.mkdir(parents=True)
    (child / 'data').write_text('payload')
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    sizes, incomplete = disk.estimate_removals([root, child])
    assert not incomplete
    assert sum(sizes.values()) == allocated(root) + allocated(child) + allocated(child / 'data')


@pytest.mark.parametrize('kind', ['file-link', 'directory-link', 'loop', 'fifo'])
def test_special_entries_do_not_follow_targets_or_block(tmp_path, kind):
    root = tmp_path / 'project'
    root.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'data').write_bytes(b'x' * 16384)
    node = root / 'special'
    if kind == 'fifo':
        if not hasattr(os, 'mkfifo'):
            pytest.skip('requires FIFO support')
        os.mkfifo(node)
    else:
        node.symlink_to(root if kind == 'loop' else outside / 'data' if kind == 'file-link' else outside)
    output = run_standalone_cli([sys.executable, '-c', '''
import sys
from pathlib import Path
from core.project.disk_usage import scan_usage
root = Path(sys.argv[1])
usage = scan_usage(root)
assert len(usage.entries) == 2, usage
assert not usage.incomplete, usage
''', str(root)], capture_output=True, text=True, timeout=20)
    assert output.returncode == 0, output.stdout + output.stderr
    assert (outside / 'data').stat().st_size == 16384


@pytest.mark.parametrize('portable', BACKENDS)
def test_root_symlink_is_a_link_inode_not_a_traversal(tmp_path, monkeypatch, portable):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'data').write_bytes(b'x' * 8193)
    root = tmp_path / 'project'
    root.symlink_to(outside)
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    usage = disk.scan_usage(root)
    assert len(usage.entries) == 1
    assert usage.allocated_bytes == allocated(root)


@pytest.mark.parametrize('runs', [False, True], ids=['no-runs', 'with-run'])
@pytest.mark.parametrize('alias', [False, True], ids=['direct', 'explicit-output-alias'])
def test_status_includes_caches_and_generated_files_even_without_runs(tmp_path, capsys, runs, alias):
    root = tmp_path / 'project'
    root.mkdir()
    cache = root / '_sources/cache'
    cache.mkdir(parents=True)
    (cache / 'data').write_bytes(b'x' * 8193)
    findings = root / 'findings'
    findings.mkdir()
    (findings / 'report').write_text('report')
    if runs:
        run = root / 'scan-one'
        run.mkdir()
        (run / '.raptor-run.json').write_text('{"command":"scan","status":"completed"}')
        os.link(cache / 'data', run / 'linked')
    chosen = root
    if alias:
        chosen = tmp_path / 'chosen'
        chosen.symlink_to(root)
    expected = disk.scan_usage(root).allocated_bytes
    project = Project(name='demo', target=str(tmp_path / 'target'), output_dir=str(chosen))
    cli._print_status(project)
    text = capsys.readouterr().out
    amount = f'{expected / 1024 / 1024:.1f}MB' if expected >= 1024 * 1024 else f'{expected / 1024:.1f}KB' if expected >= 1024 else f'{expected}B'
    assert f'Disk usage: {amount} (estimate)' in text
    assert ('Runs:' if runs else 'No runs.') in text


def test_metadata_errors_are_partial_and_status_says_so(tmp_path, monkeypatch, capsys):
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'good').write_text('good')
    (root / 'unreadable').write_text('bad')
    original = os.stat
    class LocalPath(type(root)):
        def lstat(self):
            if self.name == 'unreadable':
                raise PermissionError('metadata unavailable')
            return super().lstat()
    monkeypatch.setattr(disk, 'Path', LocalPath)
    def unavailable(path, *args, **kwargs):
        if path == 'unreadable':
            raise PermissionError('metadata unavailable')
        return original(path, *args, **kwargs)
    patch_module_attribute(monkeypatch, disk, 'os', 'stat', unavailable)
    usage = disk.scan_usage(root)
    assert usage.incomplete
    assert usage.allocated_bytes == allocated(root) + allocated(root / 'good')
    cli._print_disk_usage(Project(name='demo', target='', output_dir=str(root)))
    assert '(partial estimate)' in capsys.readouterr().out


@pytest.mark.parametrize('portable', BACKENDS)
def test_metadata_budget_stops_scanning_and_marks_incomplete(tmp_path, monkeypatch, portable):
    root = tmp_path / 'project'
    root.mkdir()
    for index in range(20):
        (root / f'file-{index}').write_text('data')
    monkeypatch.setattr(disk, '_MAX_USAGE_RECORDS', 12)
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    usage = disk.scan_usage(root)
    assert usage.incomplete and usage.truncated
    assert usage._records <= 12
    assert len(usage.entries) <= 4


def test_forest_budget_does_not_restart_for_every_root(tmp_path, monkeypatch):
    roots = []
    for index in range(10):
        root = tmp_path / f'root-{index}'
        root.mkdir()
        (root / 'data').write_text('data')
        roots.append(root)
    monkeypatch.setattr(disk, '_MAX_USAGE_RECORDS', 9)
    scanned = []
    original = disk.scan_usage
    def scan(path):
        scanned.append(path)
        return original(path)
    monkeypatch.setattr(disk, 'scan_usage', scan)
    sizes, incomplete = disk.estimate_removals(roots)
    assert incomplete
    assert len(scanned) < len(roots)
    assert all(sizes[root] == 0 for root in roots[len(scanned):])


@pytest.mark.parametrize('fallback', ['missing', 'negative'])
def test_missing_allocation_support_uses_logical_size(tmp_path, fallback):
    path = tmp_path / 'data'
    path.write_text('payload')
    actual = path.stat()
    class Info:
        def __getattr__(self, name):
            if name == 'st_blocks':
                if fallback == 'missing':
                    raise AttributeError(name)
                return -1
            return getattr(actual, name)
    assert disk._allocated(Info()) == actual.st_size


@pytest.mark.skipif(not callable(getattr(os, 'fwalk', None)), reason='requires fwalk')
@pytest.mark.parametrize('primary', [OSError, KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize('close_failure', [OSError, KeyboardInterrupt, SystemExit])
def test_walker_close_failure_never_hides_primary(tmp_path, monkeypatch, primary, close_failure):
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'data').write_text('payload')
    original = disk.os.fwalk
    descriptors = []
    def walk(*args, **kwargs):
        iterator = original(*args, **kwargs)
        try:
            for row in iterator:
                descriptors.append(row[3])
                yield row
                raise primary('primary scan failure')
        finally:
            iterator.close()
            raise close_failure('secondary close failure')
    # Raise in the consumer after receiving the first real descriptor: close()
    # then runs the wrapper's finally while that original exception is active.
    original_stat = disk.os.stat
    def fail(path, *args, **kwargs):
        if path == 'data':
            raise primary('primary scan failure')
        return original_stat(path, *args, **kwargs)
    patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', walk)
    patch_module_attribute(monkeypatch, disk, 'os', 'stat', fail)
    if primary is OSError:
        # Ordinary metadata errors are handled as incomplete observations, so
        # a later cancellation during teardown remains a new cancellation.
        if close_failure is OSError:
            assert disk.scan_usage(root).incomplete
        else:
            with pytest.raises(close_failure):
                disk.scan_usage(root)
    else:
        with pytest.raises(primary, match='primary scan failure'):
            disk.scan_usage(root)
    assert descriptors
    for fd in descriptors:
        with pytest.raises(OSError):
            os.fstat(fd)



def test_link_observations_share_the_metadata_budget(tmp_path, monkeypatch):
    root = tmp_path / 'project'
    root.mkdir()
    data = root / 'data'
    data.write_text('payload')
    for index in range(20):
        os.link(data, root / f'link-{index}')
    monkeypatch.setattr(disk, '_MAX_USAGE_RECORDS', 12)
    usage = disk.scan_usage(root)
    assert usage.truncated and usage.incomplete
    assert usage._records <= 12
    assert len(usage.entries) == 2
    assert usage.reclaimable_bytes == allocated(root)


@pytest.mark.skipif(not callable(getattr(os, 'fwalk', None)), reason='requires fwalk')
def test_anchored_walk_builds_child_paths_only_for_missing_inodes(tmp_path, monkeypatch):
    known = tmp_path / 'known'
    unknown = tmp_path / 'unknown'
    known.write_text('first')
    unknown.write_text('second')
    original = os.stat
    def metadata(name, **kwargs):
        info = original(name, **kwargs)
        if name == unknown.name:
            return os.stat_result((info.st_mode, 0, *info[2:]))
        return info

    built = []
    class LocalPath(type(tmp_path)):
        def __truediv__(self, name):
            built.append(name)
            return super().__truediv__(name)

    patch_module_attribute(monkeypatch, disk, 'os', 'stat', metadata)
    monkeypatch.setattr(disk, 'Path', LocalPath)
    usage = disk.scan_usage(tmp_path)
    assert usage.incomplete
    assert built == ['unknown']
    assert ('path', os.path.abspath(unknown)) in usage.entries
    assert (known.stat().st_dev, known.stat().st_ino) in usage.entries


def test_unknown_inode_numbers_do_not_collapse_distinct_files(tmp_path):
    first, second = tmp_path / 'first', tmp_path / 'second'
    first.write_text('first')
    second.write_text('second')
    class Info:
        st_ino = 0
        def __init__(self, actual):
            self.actual = actual
        def __getattr__(self, name):
            return getattr(self.actual, name)
    usage = disk.Usage()
    for path in (first, second):
        usage.add(Info(path.stat()), path, ('parent', path.name), tmp_path)
    assert len(usage.entries) == 2
    assert usage.allocated_bytes == allocated(first) + allocated(second)
    assert usage.incomplete


@pytest.mark.parametrize('portable', BACKENDS)
def test_directory_replacement_never_counts_an_outside_target(tmp_path, monkeypatch, portable):
    root = tmp_path / 'project'
    child = root / 'child'
    child.mkdir(parents=True)
    (child / 'data').write_text('owned data')
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'large').write_bytes(b'x' * 65536)
    expected = allocated(root) + allocated(child) + allocated(child / 'data')
    saved = tmp_path / 'original-child'
    binding = 'walk' if portable else 'fwalk'
    original = getattr(disk.os, binding)
    def walk(*args, **kwargs):
        iterator = original(*args, **kwargs)
        try:
            for row in iterator:
                if row[0] == str(child):
                    child.rename(saved)
                    child.symlink_to(outside)
                yield row
        finally:
            iterator.close()
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    patch_module_attribute(monkeypatch, disk, 'os', binding, walk)
    usage = disk.scan_usage(root)
    assert usage.allocated_bytes <= expected
    assert all(key != (outside.stat().st_dev, outside.stat().st_ino) for key in usage.entries)
    assert (saved / 'data').read_text() == 'owned data'
    if portable:
        assert usage.incomplete



def test_invalid_root_path_is_an_incomplete_observation(tmp_path):
    usage = disk.scan_usage(tmp_path / 'invalid\x00root')
    assert usage.incomplete and not usage.entries
    assert usage.allocated_bytes == 0


def test_invalid_stored_output_path_does_not_break_disk_status(tmp_path, capsys):
    project = Project(name='demo', target='', output_dir=str(tmp_path / 'invalid\x00root'))
    cli._print_disk_usage(project)
    assert 'Disk usage: unavailable' in capsys.readouterr().out


def test_estimate_reuses_first_inventory(tmp_path, monkeypatch):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.write_bytes(b"one")
    second.write_bytes(b"two")
    merges = []
    original = disk.Usage.merge

    def counted_merge(self, other):
        merges.append(len(other.entries))
        return original(self, other)

    monkeypatch.setattr(disk.Usage, "merge", counted_merge)
    assert disk.estimate_removals([]) == ({}, False)
    sizes, incomplete = disk.estimate_removals([first, first, second])
    assert not incomplete
    assert sizes == {first: allocated(first), second: allocated(second)}
    assert merges == [1]


def test_usage_measures_each_inode_observation_once(tmp_path, monkeypatch):
    from types import SimpleNamespace

    observations = []
    original = disk._allocated

    def counted(info):
        observations.append(info.st_blocks)
        return original(info)

    monkeypatch.setattr(disk, "_allocated", counted)
    usage = disk.Usage()
    for name, blocks, links in [("first", 2, 3), ("second", 7, 2), ("third", 1, 5)]:
        info = SimpleNamespace(st_dev=1, st_ino=2, st_mode=0o100644,
                               st_blocks=blocks, st_nlink=links)
        usage.add(info, tmp_path / name, ("parent", name), tmp_path)

    assert observations == [2, 7, 1]
    assert usage.allocated_bytes == 7 * 512
    assert usage.entries[(1, 2)].nlink == 5
    assert usage.reclaimable_bytes == 0


def test_portable_walk_constructs_each_nonempty_directory_once(tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    for name in ("first", "second", "third"):
        (tmp_path / name).write_bytes(b"data")

    constructed = []
    original = disk.Path

    def counted(path):
        constructed.append(path)
        return original(path)

    patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    monkeypatch.setattr(disk, 'Path', counted)
    usage = disk.scan_usage(tmp_path)
    assert not usage.incomplete
    assert len(usage.entries) == 5
    assert constructed == [tmp_path, str(tmp_path)]


@pytest.mark.skipif(not callable(getattr(os, 'fwalk', None)), reason='requires fwalk')
def test_anchored_walk_casts_each_row_once(tmp_path, monkeypatch):
    (tmp_path / 'empty').mkdir()
    for name in ('first', 'second', 'third'):
        (tmp_path / name).write_bytes(b'data')

    rows = []
    original = disk.cast

    def counted(target, value):
        if isinstance(value, tuple):
            rows.append(value[0])
        return original(target, value)

    monkeypatch.setattr(disk, 'cast', counted)
    usage = disk.scan_usage(tmp_path)
    assert not usage.incomplete
    assert len(usage.entries) == 5
    assert rows == [str(tmp_path), str(tmp_path / 'empty')]


@pytest.mark.parametrize('portable', BACKENDS)
@pytest.mark.parametrize('budget', [6, 7, 10, 11])
def test_disk_status_preserves_link_charges_without_full_entries(
        tmp_path, monkeypatch, capsys, portable, budget):
    root = tmp_path / 'project'
    child = root / 'child'
    child.mkdir(parents=True)
    data = child / 'data'
    data.write_bytes(b'x' * 8193)
    os.link(data, child / 'alias')
    os.link(data, tmp_path / 'retained')
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)
    monkeypatch.setattr(disk, '_MAX_USAGE_RECORDS', budget)

    # Root and child cost three records each, revisiting the child one,
    # and the two names for the same file cost three and one.
    total = allocated(root) + allocated(child)
    if budget >= 10:
        total += allocated(data)
    partial = budget < 11
    usage = disk.scan_usage(root)
    assert (usage.allocated_bytes, usage.incomplete) == (total, partial)

    def unexpected_entry(*args, **kwargs):
        pytest.fail('disk status constructed a full inventory entry')

    monkeypatch.setattr(disk, 'Entry', unexpected_entry)
    cli._print_disk_usage(Project(name='demo', target='', output_dir=str(root)))
    assert disk._status_totals(root) == (total, partial)
    note = 'partial estimate' if partial else 'estimate'
    assert f'({note})' in capsys.readouterr().out


@pytest.mark.parametrize('portable', BACKENDS)
def test_estimate_ranks_only_shared_owners(tmp_path, monkeypatch, portable):
    first, second = tmp_path / 'one', tmp_path / 'two'
    first.mkdir()
    second.mkdir()
    private = first / 'private'
    private.write_bytes(b'private')
    os.link(private, first / 'alias')
    shared = first / 'shared'
    shared.write_bytes(b'shared')
    os.link(shared, second / 'shared')
    if portable:
        patch_module_attribute(monkeypatch, disk, 'os', 'fwalk', None, raising=False)

    ranked = []

    def counted_max(*args, **kwargs):
        if 'key' in kwargs:
            ranked.append(set(args[0]))
        return max(*args, **kwargs)

    monkeypatch.setattr(disk, 'max', counted_max, raising=False)
    for earlier, later in [(first, second), (second, first)]:
        ranked.clear()
        sizes, partial = disk.estimate_removals([earlier, later, earlier])
        expected = {first: allocated(first) + allocated(private), second: allocated(second)}
        expected[later] += allocated(shared)
        assert not partial
        assert sizes == expected
        assert ranked == [{first, second}]


def test_status_allocates_extra_links_only_for_distinct_names(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(disk, '_MAX_USAGE_RECORDS', 4)
    usage = disk._StatusUsage()

    def observe(name, size):
        info = SimpleNamespace(st_dev=1, st_ino=2, st_size=size)
        usage.add(info, None, ((1, 3), name), None)

    observe('a', 1)
    observe('a', 2)
    entry = usage.entries[1, 2]
    assert entry.extra_links is None
    assert (usage._records, usage.allocated_bytes) == (3, 2)

    observe('b', 3)
    observe('a', 4)
    observe('b', 5)
    assert (usage._records, usage.allocated_bytes) == (4, 5)
    assert not usage.incomplete
    with pytest.raises(disk._InventoryLimit):
        observe('c', 6)
    assert usage.incomplete and usage.truncated
    assert (usage._records, usage.allocated_bytes) == (4, 5)
    assert entry.extra_links == {((1, 3), 'b')}
