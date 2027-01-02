"""Conservative source-only updates for reviewed launch catalogues."""

from __future__ import annotations

import ast
import difflib
import hashlib
import io
import os
import re
import tempfile
import tokenize
from pathlib import Path


def _executable(source: bytes) -> tuple:
    """Keep every token and location except ordinary Python comment text."""
    compile(source, "<witness>", "exec", dont_inherit=True)
    tree = ast.parse(source, type_comments=True)
    tokens = []
    for token in tokenize.tokenize(io.BytesIO(source).readline):
        # Preserve interpreter, encoding and tool directives. A new trailing
        # comment may change a newline's column, but no code may move.
        if token.type == tokenize.COMMENT and token.start[0] > 2:
            if re.fullmatch(r"# (?!noqa\b|nosec\b|type\b|fmt\b)[a-zA-Z0-9 ,.'-]+", token.string):
                continue
        if token.type not in {tokenize.NL, tokenize.NEWLINE, tokenize.ENDMARKER}:
            tokens.append(token[:4])
    return ast.dump(tree, include_attributes=True), tuple(tokens)


def _tree(git, commit: str) -> dict:
    entries = {}
    for entry in git("ls-tree", "-rz", commit).decode().split("\0"):
        if entry:
            info, path = entry.split("\t", 1)
            mode, _, oid = info.split()
            entries[path] = mode, oid
    return entries


def _snapshot(root, entries, selected, git, destination=None, *, additions=()) -> dict:
    """Compare actual bytes, including files Git may consider unchanged."""
    paths = git("ls-files", "--cached", "--others", "--exclude-standard", "-z")
    if sorted(paths.decode().split("\0")[:-1]) != sorted([*entries, *additions]):
        raise ValueError("File set differs from the reviewed commit")
    changes = {}
    for path, (mode, oid) in entries.items():
        local = root / path
        if local.resolve() != local:
            raise ValueError(f"Unexpected link at {path}")
        if mode == "160000" and local.is_dir() and not any(local.iterdir()):
            continue
        if mode not in {"100644", "100755"} or not local.is_file():
            raise ValueError(f"Unsupported or missing file at {path}")
        if bool(local.stat().st_mode & 0o111) != (mode == "100755"):
            raise ValueError(f"Changed executable bit for {path}")
        current = local.read_bytes()
        algorithm = "sha1" if len(oid) == 40 else "sha256"
        blob = hashlib.new(algorithm, f"blob {len(current)}\0".encode() + current)
        reviewed = current
        if blob.hexdigest() != oid:
            if path not in selected or not path.endswith(".py"):
                raise ValueError(f"Unreviewed change at {path}")
            reviewed = git("cat-file", "blob", oid)
            if _executable(reviewed) != _executable(current):
                raise ValueError(f"Review the launch code and dependencies in {path}")
            changes[path] = current
        if destination:
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(reviewed)
    return changes


def _restore(destination, backup, before, after, installed):
    if after is None:
        # Never overwrite a file created after retirement.
        os.link(backup, destination)
        return
    try:
        current = destination.lstat()
    except FileNotFoundError:
        if before is None:
            return
        raise
    if not os.path.samestat(current, installed) or destination.read_bytes() != after:
        raise OSError("file changed after installation")
    if before is None:
        destination.unlink()
    else:
        os.replace(backup, destination)


def _apply(directory, updates, recheck, *, create=False):
    """Stage both versions on the same filesystem and roll back failed replacements."""
    with tempfile.TemporaryDirectory() as temp:
        staging = Path(temp)
        existing = next(p for p in directory.parents if p.exists()) if create else directory
        if staging.stat().st_dev != existing.stat().st_dev:
            raise ValueError("Set TMPDIR to a directory on the catalogue filesystem")
        for name, (before, after) in updates.items():
            if after is not None:
                (staging / name).write_bytes(after)
            if before is not None:
                (staging / ("old-" + name)).write_bytes(before)
        # Keep the destination absent until the staged bytes are ready and
        # the reviewed checkout has passed its final consistency check.
        recheck()
        if create:
            directory.mkdir(parents=True, exist_ok=False)
        applied = []
        try:
            for name in updates:
                before, after = updates[name]
                destination = directory / name
                if before is not None and (destination.is_symlink() or destination.read_bytes() != before):
                    raise ValueError(f"Catalogue changed during installation: {name}")
                installed = (staging / name).stat() if after is not None else None
                if after is None:
                    destination.unlink()
                elif before is None:
                    # Atomic create-only installation, even after the final check.
                    os.link(staging / name, directory / name)
                else:
                    os.replace(staging / name, directory / name)
                applied.append((name, installed))
        except BaseException as error:
            conflicts = []
            for name, installed in reversed(applied):
                try:
                    _restore(directory / name, staging / ("old-" + name), *updates[name], installed)
                except OSError as conflict:
                    conflicts.append(f"{name} ({conflict})")
            if create:
                try:
                    directory.rmdir()  # Never remove an unexpected file.
                except OSError as conflict:
                    conflicts.append(f"{directory} ({conflict})")
            if conflicts:
                raise OSError(f"Installation failed: {error}. Rollback incomplete: "
                              + ", ".join(conflicts)) from error
            raise


def refresh(root: Path, base: str, paths: list[str], write: bool, git, catalogue, check) -> str:
    if not paths or len(paths) != len(set(paths)):
        raise ValueError("Select distinct reviewed Python source paths")
    commit = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").decode().strip()
    entries = _tree(git, commit)
    directory = root / catalogue.DIRECTORY
    selected = set(paths)
    if git("diff", "--cached", "--name-only", "-z", commit, "--", str(catalogue.DIRECTORY)):
        raise ValueError("Revert staged catalogue edits first")
    with tempfile.TemporaryDirectory() as temp:
        snapshot = Path(temp)
        changes = _snapshot(root, entries, selected, git, snapshot)
        target = snapshot / catalogue.DIRECTORY
        data = catalogue.load(target)
        if catalogue.load(directory) != data:
            raise ValueError("Revert local catalogue edits first")
        for name, shard in catalogue.split(data).items():
            if (target / name).read_bytes() != catalogue.render(shard).encode():
                raise ValueError(f"Non-canonical reviewed catalogue file {name}")
        if selected - data["sources"].keys() or any(not p.endswith(".py") for p in paths):
            raise ValueError("Only existing source witnesses can be refreshed")
        failures = check(snapshot, sorted(entries))
        if failures:
            raise ValueError("Reviewed catalogue failed closure: " + "\n".join(failures))
        for path, source in changes.items():
            data["sources"][path] = hashlib.sha256(source).hexdigest()
            (snapshot / path).write_bytes(source)
        updates = {}
        diff: list[str] = []
        for name, shard in catalogue.split(data).items():
            before = (target / name).read_bytes()
            after = catalogue.render(shard).encode()
            if before != after:
                updates[name] = before, after
                (target / name).write_bytes(after)
                label = str(catalogue.DIRECTORY / name)
                diff.extend(difflib.unified_diff(before.decode().splitlines(True),
                                                 after.decode().splitlines(True), label, label))
        if catalogue.load(target) != data:
            raise ValueError("Candidate catalogue differs from the proposed changes")
        failures = check(snapshot, sorted(entries))
        if failures:
            raise ValueError("Proposed catalogue failed closure: " + "\n".join(failures))

        def recheck():
            catalogue.load(directory)
            if (_snapshot(root, entries, selected, git) != changes
                    or git("diff", "--cached", "--name-only", "-z", commit, "--", str(catalogue.DIRECTORY))):
                raise ValueError("Inputs changed during refresh")

        if write and updates:
            _apply(directory, updates, recheck)
        return "".join(diff)
