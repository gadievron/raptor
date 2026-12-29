"""Discover Python runtime paths for sandbox tool_paths allowlists.

When a sandbox call spawns a Python interpreter, the sandbox's Landlock
read allowlist (and mount-ns bind tree) must include the interpreter's
runtime directories.  The mount-ns baseline covers ``/usr``, ``/lib``,
``/lib64``, ``/etc``, ``/bin``, ``/sbin`` (see ``_SYSTEM_PREFIXES``) —
but framework installs (Homebrew, Xcode), pyenv, Nix,
conda, and virtualenvs place the interpreter and its shared libraries
outside those prefixes.

Use ``python_runtime_tool_paths()`` for the running interpreter, or
``python_tool_paths()`` for a selected tool launcher without executing it.
The latter avoids granting a whole HOME-rooted virtualenv prefix.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from ._pathpin import PythonRuntimeAlias, _HAVE_O_PATH

_SYSTEM_PREFIXES = ("/usr/", "/lib/", "/lib64/", "/etc/", "/bin/", "/sbin/")


def _symlink_targets(path: Path) -> list[Path]:
    """Return bounded lexical targets of an interpreter symlink chain."""
    targets: list[Path] = []
    seen: set[Path] = set()
    for _ in range(8):
        if not path.is_symlink():
            return targets
        if path in seen:
            return []
        seen.add(path)
        link = Path(os.readlink(path))
        path = Path(os.path.abspath(link if link.is_absolute() else path.parent / link))
        targets.append(path)
    return []


def _home_roots() -> tuple[Path, ...]:
    """Include account HOME even when a tool/test overrides the environment."""
    homes = [Path.home().resolve()]
    try:
        import pwd
        homes.append(Path(pwd.getpwuid(os.getuid()).pw_dir).resolve())
    except (ImportError, KeyError):
        pass
    return tuple(dict.fromkeys(homes))


def python_runtime_tool_paths() -> list[str | PythonRuntimeAlias]:
    """Return Python runtime roots needed as sandbox read-allowed paths.

    Inspects the running interpreter's ``sys.prefix``, ``sys.base_prefix``,
    ``sys.exec_prefix``, ``sys.base_exec_prefix``, and ``sys.executable``
    to cover:

    - **prefix / base_prefix**: the interpreter root (site-packages,
      lib/pythonX.Y).  ``base_prefix`` differs from ``prefix`` inside a
      virtualenv — both are needed so the venv's own packages AND the
      underlying runtime's shared library are readable.
    - **exec_prefix / base_exec_prefix**: where platform-specific files
      live (``libpython3.so``, ``_struct.cpython-*.so``).  On Debian/Ubuntu
      multiarch these can differ from prefix.
    - **sys.executable parent**: the directory containing the ``python3``
      binary itself.  Covers layouts where the binary lives outside its
      prefix tree (e.g. ``/opt/homebrew/bin/python3`` with prefix
      ``/opt/homebrew/Frameworks/Python.framework/Versions/3.14``).

    Paths already under the mount-ns baseline (``/usr``, ``/lib``, etc.)
    are excluded — they're already readable.  Non-absolute, non-existent,
    and duplicate paths are silently dropped.

    A HOME-rooted prefix is narrowed to bin, versioned Python libraries
    and the exact pyvenv.cfg file. Never grant HOME or its ancestors.

    Returns ordinary absolute paths plus Linux-only PythonRuntimeAlias
    bindings for inferred lexical destinations. Bindings keep an approved
    source pin; str/fspath coercion exposes only that canonical source.
    Other backends use their existing canonical grants without alias mounts.
    """
    candidates: list[str] = []

    for attr in ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix"):
        val = getattr(sys, attr, None)
        if isinstance(val, str) and val:
            candidates.append(val)

    exe = getattr(sys, "executable", None)
    if isinstance(exe, str) and exe:
        candidates.append(str(Path(exe).parent))

    # A prefix may be HOME itself (python -m venv ~) or a folder that many
    # programs share. Never translate that into a recursive read grant for
    # credentials and account state.
    import sysconfig
    from .tool_folders import is_protected, is_shared_folder
    homes = _home_roots()
    # Free-threaded CPython puts its ABI suffix on the library directory;
    # get_python_version() alone returns only the major/minor version.
    library_name = ('python' + sysconfig.get_python_version()
                    + (sysconfig.get_config_var('abi_thread') or ''))
    narrow_candidates: list[str] = []
    for raw in candidates:
        # Reject relative input before HOME narrowing or realpath() can
        # turn the caller's working directory into an absolute grant.
        if not os.path.isabs(raw):
            continue
        prefix = Path(os.path.realpath(raw))
        if is_shared_folder(prefix):
            narrow_candidates.extend(str(prefix / item) for item in (
                'bin', 'lib/' + library_name,
                'lib64/' + library_name, 'pyvenv.cfg'))
        else:
            narrow_candidates.append(raw)
    paths: list[str | PythonRuntimeAlias] = []
    for raw in narrow_candidates:
        resolved = os.path.realpath(raw)
        if not os.path.isabs(resolved):
            continue
        if not (os.path.isdir(resolved) or (Path(raw).name == 'pyvenv.cfg' and os.path.isfile(resolved))):
            continue
        node = Path(resolved)
        if is_shared_folder(node) or is_protected(node):
            continue
        if _under_system_prefix(resolved):
            continue
        if resolved not in paths:
            paths.append(resolved)

    # A venv interpreter can use an alias for its runtime prefix. Python
    # resolves its stdlib from that alias, so grant it only when it names
    # the already-granted base prefix.
    if isinstance(exe, str) and os.path.isabs(exe) and os.path.islink(exe):
        targets = _symlink_targets(Path(exe))
        base = getattr(sys, 'base_prefix', None)
        for target in targets:
            alias = target.parent.parent
            if (target.parent.name == 'bin' and alias.is_symlink()
                    and isinstance(base, str) and os.path.realpath(alias) == os.path.realpath(base)
                    and os.path.realpath(base) in paths
                    and not any(alias == home or alias in home.parents for home in homes)
                    and not _under_system_prefix(str(alias))
                    and str(alias) not in paths):
                if _HAVE_O_PATH:
                    binding = PythonRuntimeAlias.capture(alias, os.path.realpath(base))
                    if binding not in paths:
                        paths.append(binding)

    return paths


def _under_system_prefix(path: str) -> bool:
    """True if *path* is under a mount-ns baseline prefix."""
    return any(
        path == prefix.rstrip("/") or path.startswith(prefix)
        for prefix in _SYSTEM_PREFIXES
    )


def _shell_python_interpreter(preamble: bytes, closing: bytes) -> Path | None:
    """Recognize the literal shell/Python trampoline of uv and of pip.

    This is not a shell parser: require the exact exec form, an absolute
    interpreter, single-quoted (uv) or double-quoted (pip), and unchanged
    argument forwarding. Never execute it.
    """
    import shlex

    if (len(preamble) >= 4096 or closing != b"' '''\n"
            or b'\x00' in preamble):
        return None
    try:
        words = shlex.split(preamble.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return None
    if len(words) != 4 or words[0] != 'exec' or words[2:] != ['$0', '$@']:
        return None
    interpreter = words[1]
    # Reconstruct the literal quoting rather than accepting shell expansions,
    # redirections, assignments, extra commands or different forwarding forms.
    quoted = "'" + interpreter.replace("'", "'\"'\"'") + "'"
    accepted = [quoted]
    if not any(char in interpreter for char in '"$`\\\n'):
        accepted.append(f'"{interpreter}"')
    if not os.path.isabs(interpreter) or preamble not in [
            ("'''exec' " + form + ' "$0" "$@"\n').encode('utf-8') for form in accepted]:
        return None
    return Path(interpreter)


def python_tool_paths(executable: str, *, path: str | None = None) -> list[str | PythonRuntimeAlias]:
    """Declare an operator-selected tool's runtime without executing it.

    Unlike running-interpreter prefix discovery, this keeps a HOME-rooted
    virtualenv narrow: bin/, lib/pythonX.Y/ and pyvenv.cfg, never HOME itself.
    Unknown launcher layouts still require explicit caller tool paths.
    Names are looked up on *path*, or on PATH without it.
    Newly inferred Linux alias destinations carry PythonRuntimeAlias source
    pins rather than mutable path strings. Other paths retain their contract.
    """
    import functools
    import re
    import shlex
    import shutil
    from core.source.contained import open_regular, read_text_capped
    from .tool_folders import (
        holds_other_files, is_protected, is_shared_folder, refuse_protected, tool_folder,
    )

    find = shutil.which if path is None else functools.partial(shutil.which, path=path)
    selected = find(executable) or executable
    if not os.path.isabs(selected):
        return []
    script = Path(selected)
    paths: list[str | PythonRuntimeAlias] = []

    def add(path: Path, *, runtime_source: Path | None = None) -> None:
        resolved = path.resolve()
        # The resolved folder decides for both spellings: binding a library
        # symlink to HOME would expose HOME through the library alias. The
        # same holds for ~/.local and other folders that many programs share.
        if is_shared_folder(resolved) or is_protected(resolved):
            return
        if runtime_source is not None and path != runtime_source:
            if not _HAVE_O_PATH or _under_system_prefix(str(path)):
                # Baseline mounts already preserve system aliases. Seatbelt
                # uses the canonical host filesystem and does not
                # need a synthetic alias mount. Keep only the approved source.
                value = str(runtime_source.resolve())
                if value not in paths and not _under_system_prefix(value):
                    paths.append(value)
                return
            binding = PythonRuntimeAlias.capture(path, runtime_source.resolve())
            if binding not in paths:
                paths.append(binding)
            if str(resolved) not in paths and not _under_system_prefix(str(resolved)):
                paths.append(str(resolved))
            return
        for candidate in (path, resolved):
            value = str(candidate)
            if not candidate.exists() or _under_system_prefix(value):
                continue
            if value not in paths:
                paths.append(value)

    for launched in (script, script.resolve()):
        if not holds_other_files(launched.parent):
            add(launched.parent)
            continue
        # Only the program itself, not what else lies in that folder.
        own = tool_folder(launched)
        if own not in paths and not _under_system_prefix(str(own)):
            paths.append(own)
    interpreter = script if re.fullmatch(r'python\d*(?:\.\d+)*', script.name) else None
    if interpreter is None:
        stream = open_regular(script.resolve(), 'rb')
        preamble = closing = b''
        if stream is not None:
            with stream:
                first = stream.readline(4096)
                if first == b'#!/bin/sh\n':
                    preamble = stream.readline(4096)
                    closing = stream.readline(4096)
            if first.startswith(b'#!'):
                try:
                    words = shlex.split(first[2:].decode('utf-8').strip())
                except (UnicodeDecodeError, ValueError):
                    words = []
                if words and Path(words[0]).name == 'env':
                    words = words[1:]
                    if words and words[0] == '-S':
                        words = words[1:]
                    if words:
                        resolved = find(words[0])
                        words = [resolved] if resolved else []
                if words and re.fullmatch(r'python\d*(?:\.\d+)*', Path(words[0]).name):
                    interpreter = Path(words[0])
                elif words == ['/bin/sh']:
                    candidate = _shell_python_interpreter(preamble, closing)
                    if candidate is not None and re.fullmatch(
                        r'python\d*(?:\.\d+)*', candidate.name,
                    ):
                        interpreter = candidate
    if interpreter is None or not interpreter.is_absolute() or not interpreter.is_file():
        return paths
    refuse_protected(script, interpreter)
    add(interpreter.parent)
    resolved_binary = interpreter.resolve()
    add(resolved_binary.parent)
    targets = _symlink_targets(interpreter)
    resolved_bin = resolved_binary.parent
    alias_prefixes: list[Path] = []
    for target in targets:
        # Only the selected bin and resolved runtime bin are automatic grants.
        # Other launcher directories need an explicit operator tool path.
        if target.parent.resolve() == resolved_bin:
            add(target.parent, runtime_source=resolved_bin)
        prefix = target.parent.parent
        if target.parent.name == 'bin' and prefix.is_symlink() and prefix.resolve() == resolved_bin.parent:
            alias_prefixes.append(prefix)
    version = next((match.group(1) for name in (interpreter.name, interpreter.resolve().name)
                    if (match := re.fullmatch(r'python(\d+\.\d+)(?:\.\d+)*', name))), None)
    for prefix in dict.fromkeys((interpreter.parent.parent, resolved_bin.parent, *alias_prefixes)):
        def add_prefix_path(path: Path) -> None:
            source = (resolved_bin.parent / path.relative_to(prefix)
                      if prefix in alias_prefixes else None)
            add(path, runtime_source=source)

        configuration = prefix / 'pyvenv.cfg'
        prefix_version = version
        if configuration.is_file():
            add_prefix_path(configuration)
            if prefix_version is None:
                # venv --copies leaves python/python3 as regular files,
                # so resolving the binary cannot reveal its version.
                metadata = read_text_capped(configuration, max_chars=4096)
                if metadata is not None and not metadata[1]:
                    for line in metadata[0].splitlines():
                        match = re.fullmatch(
                            r'version\s*=\s*([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}',
                            line.strip(),
                        )
                        if match:
                            prefix_version = match.group(1)
                            break
        if prefix_version:
            for library in ('lib', 'lib64'):
                library_path = prefix / library / ('python' + prefix_version)
                if library_path.exists():
                    add_prefix_path(library_path)
                # The ELF loader needs the shared runtime beside the stdlib.
                # Without it a hosted interpreter can silently fall back to a
                # different system libpython with the same SONAME. Keep these
                # file grants exact; granting lib/ could expose account data.
                for filename in (f'libpython{prefix_version}.so.1.0',
                                 f'libpython{prefix_version}.so',
                                 f'libpython{prefix_version}.dylib'):
                    shared = prefix / library / filename
                    if shared.is_file():
                        add_prefix_path(shared)
    return paths
