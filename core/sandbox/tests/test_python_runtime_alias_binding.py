"""Approved runtime sources survive benign alias changes without broader grants.

Controls use owned inert directories and original policy functions. One
capability-gated integration control executes the existing Python interpreter
inside the original sandbox; it reads only owned harmless fixtures.
"""
import errno
import gc
import json
import os
import pickle

import pytest

from core.sandbox._pathpin import PythonRuntimeAlias, _HAVE_O_PATH, python_runtime_aliases

pytestmark = pytest.mark.fresh_process(whole_file=True)


@pytest.fixture
def runtime(tmp_path):
    if not _HAVE_O_PATH:
        pytest.skip("Linux source-pin controls require O_PATH")
    source = tmp_path / 'approved'
    source.mkdir()
    alias = tmp_path / 'alias'
    alias.symlink_to(source, target_is_directory=True)
    return source, alias, PythonRuntimeAlias.capture(alias, source)


def _same_source(fd, source):
    actual = os.fstat(fd)
    expected = os.stat(source)
    assert (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino)


def test_coercion_is_canonical_and_ipc_cannot_drop_binding(runtime):
    source, alias, binding = runtime
    assert os.fspath(binding) == str(source)
    assert str(binding) == str(source)
    assert binding.alias == str(alias)
    with pytest.raises(TypeError):
        json.dumps([binding])
    with pytest.raises(TypeError):
        pickle.dumps(binding)
    with pytest.raises(AttributeError):
        binding.source = str(alias)


def test_parent_pin_uses_approved_source_after_alias_is_removed(runtime):
    from core.sandbox._spawn import _pin_one_source
    source, alias, binding = runtime
    alias.unlink()
    fd = _pin_one_source(binding)
    try:
        _same_source(fd, source)
    finally:
        os.close(fd)


def test_readable_plan_keeps_alias_destination_and_approved_source(runtime):
    from core.sandbox._spawn import _pin_bind_sources
    source, alias, binding = runtime
    alias.unlink()
    pins = _pin_bind_sources(None, None, None, [str(alias), binding])
    try:
        assert set(pins) == {str(alias)}
        _same_source(pins[str(alias)], source)
    finally:
        for fd in pins.values():
            os.close(fd)


def test_landlock_rule_retains_source_identity(runtime):
    from core.sandbox.landlock import _open_grant_pinned, _resolve_grant_paths
    source, alias, binding = runtime
    alias.unlink()
    rules = _resolve_grant_paths([binding], 'readable')
    assert rules == [binding]
    fd, is_dir = _open_grant_pinned(rules[0])
    try:
        assert is_dir
        _same_source(fd, source)
    finally:
        os.close(fd)
    with pytest.raises(OSError):
        _resolve_grant_paths([binding], 'writable')


def test_replaced_approved_source_is_refused(runtime, tmp_path):
    from core.sandbox._spawn import _pin_bind_sources
    from core.sandbox.landlock import _open_grant_pinned
    source, alias, binding = runtime
    source.rename(tmp_path / 'retired-approved')
    source.mkdir()
    with pytest.raises(OSError) as caught:
        _pin_bind_sources(None, None, None, [binding])
    assert caught.value.errno == errno.ESTALE
    with pytest.raises(OSError) as caught:
        _open_grant_pinned(binding)
    assert caught.value.errno == errno.ESTALE


def test_seatbelt_uses_approved_source(runtime):
    from core.sandbox.seatbelt import _realpath_or_none
    source, alias, binding = runtime
    alias.unlink()
    assert _realpath_or_none(binding) == str(source)


def test_automatic_runtime_binding_cannot_be_a_writable_source(runtime):
    from core.sandbox._spawn import _pin_bind_sources
    _, alias, binding = runtime
    with pytest.raises(OSError):
        _pin_bind_sources(None, None, None, [binding], [str(alias)])


def test_conflicting_bindings_are_rejected(runtime, tmp_path):
    source, alias, first = runtime
    alias.unlink()
    second_source = tmp_path / 'second-approved'
    second_source.mkdir()
    alias.symlink_to(second_source, target_is_directory=True)
    second = PythonRuntimeAlias.capture(alias, second_source)
    with pytest.raises(OSError):
        python_runtime_aliases([first, second])
    assert python_runtime_aliases([first, first]) == {str(alias): first}
    fd = first.open_source()
    try:
        _same_source(fd, source)
    finally:
        os.close(fd)


def test_held_anchor_is_retired_when_binding_is_unused(tmp_path):
    if not _HAVE_O_PATH:
        pytest.skip("Linux source-pin control requires O_PATH")
    source = tmp_path / 'source'
    source.mkdir()
    alias = tmp_path / 'alias'
    alias.symlink_to(source, target_is_directory=True)
    binding = PythonRuntimeAlias.capture(alias, source)
    anchor = binding._anchor
    _same_source(anchor, source)
    del binding
    gc.collect()
    with pytest.raises(OSError) as caught:
        os.fstat(anchor)
    assert caught.value.errno == errno.EBADF


def test_child_bind_uses_verified_source_and_requested_destination(runtime, tmp_path, monkeypatch):
    from core.sandbox import mount_ns
    source, alias, binding = runtime
    alias.unlink()
    destination = str(tmp_path / 'private-view/alias')
    seen = []
    def mount(source_fd, inside, filesystem, flags):
        fd = int(source_fd.rsplit('/', 1)[1])
        _same_source(fd, source)
        seen.append((inside, filesystem, flags))
    monkeypatch.setattr(mount_ns, '_mount', mount)
    parent_pin = binding.open_source()
    try:
        mount_ns._bind_pinned_source(binding, destination, 0, pinned_fd=parent_pin)
    finally:
        os.close(parent_pin)
    assert seen == [(destination, None, 0)]


def test_destination_policy_refuses_existing_symlink_components(tmp_path):
    from core.sandbox.mount_ns import _refuse_image_symlink_components
    root = tmp_path / 'view'
    (root / 'runtime').mkdir(parents=True)
    (root / 'runtime/alias').symlink_to('elsewhere', target_is_directory=True)
    with pytest.raises(OSError):
        _refuse_image_symlink_components(str(root), '/runtime/alias')


def test_canonical_grants_remain_available_without_alias_mount_support(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from core.sandbox import python_paths
    base = tmp_path / 'base'
    (base / 'bin').mkdir(parents=True)
    (base / 'lib/python3.14').mkdir(parents=True)
    binary = base / 'bin/python3.14'
    binary.write_bytes(b'not executed')
    alias = tmp_path / 'alias'
    alias.symlink_to(base, target_is_directory=True)
    launch = tmp_path / 'venv/bin/python3.14'
    launch.parent.mkdir(parents=True)
    launch.symlink_to(alias / 'bin/python3.14')
    monkeypatch.setattr(python_paths, '_HAVE_O_PATH', False)
    monkeypatch.setattr(python_paths, 'sys', SimpleNamespace(
        prefix=str(launch.parent.parent), exec_prefix=str(launch.parent.parent),
        base_prefix=str(base), base_exec_prefix=str(base), executable=str(launch)))
    running = python_paths.python_runtime_tool_paths()
    selected = python_paths.python_tool_paths(str(launch))
    assert str(base) in running
    assert str(base / 'bin') in selected
    assert str(base / 'lib/python3.14') in selected
    assert all(not isinstance(p, PythonRuntimeAlias) for p in [*running, *selected])


from core.sandbox.tests.capability import requires_landlock, requires_mount, requires_userns


@pytest.mark.linux_native
@requires_landlock
@requires_mount
@requires_userns
def test_real_alias_startup_and_private_fixture_denial(tmp_path):
    import sys
    from core.sandbox import sandbox
    from core.sandbox.python_paths import python_runtime_tool_paths
    approved = tmp_path / 'runtime'
    (approved / 'bin').mkdir(parents=True)
    interpreter = approved / 'bin/python3.14'
    interpreter.symlink_to(sys.executable)
    alias = tmp_path / 'runtime-alias'
    alias.symlink_to(approved, target_is_directory=True)
    binding = PythonRuntimeAlias.capture(alias, approved)
    work = tmp_path / 'work'
    work.mkdir()
    marker = approved / 'startup-marker.txt'
    marker.write_text('owned runtime fixture', encoding='utf-8')
    denied = tmp_path / 'private-fixture.txt'
    denied.write_text('owned harmless fixture', encoding='utf-8')
    script = (
        'import encodings,json,sys\n'
        'with open(sys.argv[2]) as marker: assert marker.read() == \"owned runtime fixture\"\n'
        'try:\n'
        '    with open(sys.argv[1]) as f: f.read(1)\n'
        'except OSError as error:\n'
        '    assert error.errno in (1, 2, 13)\n'
        '    print(json.dumps({"encodings":True,"private_denied":True}))\n'
        'else:\n'
        '    raise AssertionError("private fixture unexpectedly readable")\n'
    )
    with sandbox(target=str(work), output=str(work),
                 block_network=True, restrict_reads=True, writable_paths=[str(work)],
                 tool_paths=[str(approved), binding, *python_runtime_tool_paths()],
                 fake_home=True, exclude_tmp_baseline=True) as runner:
        result = runner([str(alias / 'bin/python3.14'), '-I', '-B', '-c', script, str(denied), str(alias / 'startup-marker.txt')],
                            cwd=str(work), capture_output=True, text=True, timeout=5,
                            strict_env=True, strip_trust_markers=True,
                            require_fresh_procfs=True, _untrusted_workload=True)
    assert result.returncode == 0, result.stderr
    assert result.sandbox_info['mount_ns_active'] is True
    assert result.sandbox_info['restrict_reads'] is True
    assert json.loads(result.stdout) == {'encodings': True, 'private_denied': True}


def test_mount_visibility_recognizes_only_the_declared_alias(runtime):
    from core.sandbox.context import _cmd_visible_in_mount_tree
    source, alias, binding = runtime
    (source / 'python').write_text('not executed', encoding='utf-8')
    assert _cmd_visible_in_mount_tree([str(alias / 'python')], None, None, [binding])
    assert not _cmd_visible_in_mount_tree([str(alias.parent / 'unrelated/python')], None, None, [binding])


def test_system_aliases_do_not_add_synthetic_mounts(tmp_path, monkeypatch):
    from core.sandbox import python_paths
    approved = tmp_path / 'approved'
    (approved / 'bin').mkdir(parents=True)
    (approved / 'lib/python3.14').mkdir(parents=True)
    (approved / 'bin/python3.14').write_bytes(b'not executed')
    system = tmp_path / 'system'
    system.mkdir()
    alias = system / 'runtime'
    alias.symlink_to(approved, target_is_directory=True)
    launcher = tmp_path / 'venv/bin/python3.14'
    launcher.parent.mkdir(parents=True)
    launcher.symlink_to(alias / 'bin/python3.14')
    monkeypatch.setattr(python_paths, '_SYSTEM_PREFIXES', (str(system) + '/',))
    paths = python_paths.python_tool_paths(str(launcher))
    assert str(approved / 'bin') in paths
    assert all(not isinstance(p, PythonRuntimeAlias) for p in paths)


def test_pin_cleanup_does_not_close_another_process_descriptor(runtime):
    from core.sandbox._pathpin import _close_runtime_pin
    source, _, binding = runtime
    owner = {'fd': binding._anchor, 'pid': os.getpid() + 1}
    _close_runtime_pin(owner)
    _same_source(binding._anchor, source)
    assert owner['fd'] == binding._anchor


def test_interrupted_finalizer_registration_does_not_double_close(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from core.sandbox import _pathpin
    if not _HAVE_O_PATH:
        pytest.skip('Linux source-pin control requires O_PATH')
    source = tmp_path / 'source'
    source.mkdir()
    alias = tmp_path / 'alias'
    alias.symlink_to(source, target_is_directory=True)
    captured, finalizers = [], []
    original_finalize = _pathpin.weakref.finalize
    def register_then_interrupt(value, callback, *args):
        captured.append(value)
        finalizers.append(original_finalize(value, callback, *args))
        raise KeyboardInterrupt('owned registration interruption')
    monkeypatch.setattr(_pathpin, 'weakref', SimpleNamespace(finalize=register_then_interrupt))
    with pytest.raises(KeyboardInterrupt):
        PythonRuntimeAlias.capture(alias, source)
    probe = tmp_path / 'ordinary'
    probe.write_text('owned', encoding='utf-8')
    fd = os.open(probe, os.O_RDONLY)
    try:
        finalizers[0]()
        assert os.fstat(fd).st_ino == os.stat(probe).st_ino
    finally:
        os.close(fd)


@pytest.mark.parametrize('representation', ['plain', 'binding'])
def test_wsl_deny_checks_lexical_alias_destination(runtime, monkeypatch, representation):
    from core.sandbox import context
    source, alias, binding = runtime
    monkeypatch.setattr(context, '_WSL_AUTOMOUNT_ROOT', str(alias))
    entry = str(alias) if representation == 'plain' else binding
    kept, dropped = context._split_wsl_ambient_mnt_reads([entry], [])
    assert kept == [] and dropped == [entry]
    kept, dropped = context._split_wsl_ambient_mnt_reads([entry], [str(source)])
    assert kept == [entry] and dropped == []


def test_wsl_deny_checks_approved_source_and_preserves_unrelated(runtime, monkeypatch):
    from core.sandbox import context
    source, alias, binding = runtime
    monkeypatch.setattr(context, '_WSL_AUTOMOUNT_ROOT', str(source))
    assert context._split_wsl_ambient_mnt_reads([binding], []) == ([], [binding])
    monkeypatch.setattr(context, '_WSL_AUTOMOUNT_ROOT', str(alias.parent / 'unrelated'))
    assert context._split_wsl_ambient_mnt_reads([binding], []) == ([binding], [])


def _original_runtime_open(binding, snapshot):
    from core.sandbox.landlock import _open_original_runtime_grant
    from core.security._journal_grant_exclusions import (
        open_original_checked_grant, retire_original_grant_anchor)
    return _open_original_runtime_grant(
        binding, snapshot, open_grant=open_original_checked_grant,
        retire_grant=retire_original_grant_anchor, close=os.close,
        read_or_exec=True, write=False)


def _unrelated_snapshot(tmp_path):
    # Synthetic exclusion metadata for an owned inert directory, no key/config
    # creation, registry preparation, native launch or admission authority.
    private = tmp_path / 'excluded-inert'
    private.mkdir()
    info = private.stat()
    group = ((info.st_dev, info.st_ino),)
    return (group, group, group, group)


def test_original_checked_grant_accepts_binding_and_retains_identity(runtime, tmp_path):
    source, alias, binding = runtime
    alias.unlink()
    fd, directory = _original_runtime_open(binding, _unrelated_snapshot(tmp_path))
    try:
        assert directory
        _same_source(fd, source)
    finally:
        os.close(fd)


def test_original_checked_grant_rejects_replaced_source(runtime, tmp_path):
    from core.security._journal_grant_exclusions import _DeferredOwnedGrantFailure
    source, _, binding = runtime
    source.rename(tmp_path / 'retired')
    source.mkdir()
    with pytest.raises(_DeferredOwnedGrantFailure) as error:
        _original_runtime_open(binding, _unrelated_snapshot(tmp_path))
    assert isinstance(error.value._raw_primary, OSError)
    assert error.value._raw_primary.errno == errno.ESTALE
    assert error.value._raw_faults == ()


def test_original_checked_grant_retains_private_exclusion(runtime):
    from core.security._journal_grant_exclusions import (
        _DeferredOwnedGrantFailure, OriginalGrantExclusionRefused)
    source, _, binding = runtime
    info = source.stat()
    group = ((info.st_dev, info.st_ino),)
    with pytest.raises(_DeferredOwnedGrantFailure) as error:
        _original_runtime_open(binding, (group, group, group, group))
    assert isinstance(error.value._raw_primary, OriginalGrantExclusionRefused)
    assert error.value._raw_faults == ()


@pytest.mark.parametrize('required_binding', [True, False])
def test_original_rule_loop_refuses_binding_failure_but_keeps_optional_baselines(
        runtime, tmp_path, monkeypatch, required_binding):
    from core.sandbox import landlock
    source, _, binding = runtime
    monkeypatch.setattr(landlock.ctypes.util, 'find_library', lambda name: None)
    monkeypatch.setattr(landlock, 'check_landlock_available', lambda: True)
    monkeypatch.setattr(landlock, '_get_landlock_abi', lambda: 6)
    readable = binding if required_binding else str(tmp_path / 'absent-optional')
    apply = landlock._make_landlock_preexec([], readable_paths=[readable], fail_raise=True)
    install = dict(zip(apply.__code__.co_freevars, apply.__closure__))['_install_ruleset'].cell_contents
    source.rename(tmp_path / 'retired-source')
    source.mkdir()
    class InertSyscalls:
        restricted = False
        def syscall(self, *args):
            return 0
        def prctl(self, *args):
            self.restricted = True
            return 0
    boundary = InertSyscalls()
    if required_binding:
        with pytest.raises(OSError) as error:
            install(-1, boundary)
        assert error.value.errno == errno.ESTALE
        assert boundary.restricted is False
    else:
        install(-1, boundary)
        assert boundary.restricted is True


def _library_folder(tmp_path):
    """A runtime folder as uv installs it, with the library behind a link."""
    approved = tmp_path / 'cpython-3.14.7'
    (approved / 'lib').mkdir(parents=True)
    library = approved / 'lib/libpython3.14.so.1.0'
    library.write_text('owned library fixture', encoding='utf-8')
    (approved / 'lib/libpython3.14.so').symlink_to(library.name)
    alias = tmp_path / 'cpython-3.14'
    alias.symlink_to(approved, target_is_directory=True)
    return approved, alias, library


def test_folder_alias_covers_only_its_own_links(tmp_path):
    if not _HAVE_O_PATH:
        pytest.skip("Linux source-pin controls require O_PATH")
    approved, alias, library = _library_folder(tmp_path)
    folder = PythonRuntimeAlias.capture(alias, approved)
    linked = alias / 'lib/libpython3.14.so'
    assert folder.leads_through_link_to(PythonRuntimeAlias.capture(linked, library))
    # The file itself is an ordinary mount point.
    direct = PythonRuntimeAlias.capture(alias / 'lib' / library.name, library)
    assert not folder.leads_through_link_to(direct)
    # A link that leaves the folder is not covered by the folder's binding.
    outside = tmp_path / 'outside.so'
    outside.write_text('owned outside fixture', encoding='utf-8')
    (approved / 'lib/outside.so').symlink_to(outside)
    leaving = PythonRuntimeAlias.capture(alias / 'lib/outside.so', outside)
    assert not folder.leads_through_link_to(leaving)
    # Nor is a link that names another file than the approved one.
    captured = PythonRuntimeAlias.capture(linked, library)
    (approved / 'lib/libpython3.14.so').unlink()
    (approved / 'lib/libpython3.14.so').symlink_to(outside)
    assert not folder.leads_through_link_to(captured)


@pytest.mark.linux_native
@requires_landlock
@requires_mount
@requires_userns
def test_linked_library_inside_an_aliased_runtime_is_readable(tmp_path):
    import sys
    from core.sandbox import sandbox
    from core.sandbox.python_paths import python_runtime_tool_paths
    approved, alias, library = _library_folder(tmp_path)
    linked = alias / 'lib/libpython3.14.so'
    work = tmp_path / 'work'
    work.mkdir()
    script = (
        'import sys\n'
        'print(open(sys.argv[1]).read())\n'
        'try:\n'
        '    open(sys.argv[1], "a")\n'
        'except OSError:\n'
        '    print("read-only")\n'
    )
    with sandbox(target=str(work), output=str(work),
                 block_network=True, restrict_reads=True, writable_paths=[str(work)],
                 tool_paths=[str(approved), PythonRuntimeAlias.capture(alias, approved),
                             PythonRuntimeAlias.capture(linked, library),
                             *python_runtime_tool_paths()],
                 fake_home=True, exclude_tmp_baseline=True) as runner:
        result = runner([sys.executable, '-I', '-B', '-c', script, str(linked)],
                        cwd=str(work), capture_output=True, text=True, timeout=5,
                        strict_env=True, strip_trust_markers=True,
                        require_fresh_procfs=True, _untrusted_workload=True)
    assert result.returncode == 0, result.stderr
    assert result.sandbox_info['mount_ns_active'] is True
    assert result.stdout.split('\n')[:2] == ['owned library fixture', 'read-only']
