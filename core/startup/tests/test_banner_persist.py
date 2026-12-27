"""Banner persist hardening: the startup banner file lives in a tree
less-trusted code can write (``out/`` stays writable inside install
protection), and the next session's agent falls back to reading it
verbatim as trusted content. The persist must therefore replace — never
write through — a planted symlink/FIFO, land at 0600, and never leave
stale bytes behind when the write fails."""

import os
import stat

import pytest

from core.startup import init, install_guard


@pytest.fixture
def banner_env(tmp_path, monkeypatch):
    """A protected-mode init.main() with every probe stubbed."""
    monkeypatch.setenv('RAPTOR_INSTALL_PROTECTED', '1')
    monkeypatch.setattr(install_guard, 'verify_inside', lambda: None)
    monkeypatch.setattr(init, 'REPO_ROOT', tmp_path)
    monkeypatch.setattr(init, 'read_logo', lambda *args: 'RAPTOR')
    monkeypatch.setattr(init, 'read_random_quote', lambda: 'quote')
    monkeypatch.setattr(init, 'check_tools', lambda: ([], [], []))
    monkeypatch.setattr(init, '_check_tool_updates', lambda: set())
    monkeypatch.setattr(init, 'check_llm', lambda: ([], []))
    monkeypatch.setattr(init, 'check_env', lambda unavailable: ([], []))
    monkeypatch.setattr(init, 'check_lang', lambda: (None, []))
    monkeypatch.setattr(init, 'check_active_project', lambda: None)
    out_dir = tmp_path / 'out'
    out_dir.mkdir()
    return out_dir / '.startup-output'


def test_persist_lands_regular_file_at_0600(banner_env, capsys):
    init.main()
    capsys.readouterr()
    st = banner_env.lstat()
    assert stat.S_ISREG(st.st_mode)
    assert stat.S_IMODE(st.st_mode) == 0o600
    assert 'raptor:~$ quote' in banner_env.read_text(encoding='utf-8')


def test_planted_symlink_replaced_never_followed(banner_env, tmp_path,
                                                 capsys):
    # The clobber leg: a child plants the banner path as a symlink to
    # an operator file; a plain write_text would write banner bytes
    # (with semi-controlled warning text) THROUGH it.
    victim = tmp_path / 'victim.rc'
    victim.write_text('precious\n', encoding='utf-8')
    banner_env.symlink_to(victim)
    init.main()
    capsys.readouterr()
    assert victim.read_text(encoding='utf-8') == 'precious\n'
    assert not banner_env.is_symlink()
    assert 'raptor:~$ quote' in banner_env.read_text(encoding='utf-8')


def test_planted_fifo_replaced_no_hang(banner_env, capsys):
    # A planted FIFO hangs a plain open-for-write until a reader
    # appears; the atomic rename replaces it without ever opening it.
    os.mkfifo(banner_env)
    init.main()
    capsys.readouterr()
    assert stat.S_ISREG(banner_env.lstat().st_mode)


def test_failed_persist_removes_stale_banner(banner_env, monkeypatch,
                                             capsys):
    # The stale-injection leg: a banner this session could not
    # overwrite must not survive for the next session's fallback read
    # to re-emit verbatim.
    banner_env.write_text('stale planted content', encoding='utf-8')
    import core.atomic_fs as atomic_fs

    def _refuse(*args, **kwargs):
        raise OSError('disk full')

    monkeypatch.setattr(atomic_fs, 'write_text_atomically', _refuse)
    init.main()
    captured = capsys.readouterr()
    assert 'could not persist banner' in captured.err
    assert not banner_env.exists()
    # The banner still reached the operator on stdout.
    assert 'raptor:~$ quote' in captured.out
