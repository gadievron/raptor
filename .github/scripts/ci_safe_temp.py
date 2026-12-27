"""Allocate private Linux CI temp roots before normal Python startup."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

LOCAL_FS = frozenset(('tmpfs', 'ext4', 'xfs', 'overlay', 'btrfs'))
MARKER = '.ci-temp-owner.json'
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class AdmissionError(ValueError):
    pass


def identity(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]


def check_directory(info, *, owned=False):
    uid = os.geteuid()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid) or info.st_mode & 0o6022:
        raise AdmissionError('unsafe temporary-directory owner or ancestor mode')
    if owned and (info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700):
        raise AdmissionError('private temporary directory must be owned and 0700')


def local_mount(fd):
    before = os.fstat(fd)
    lines = Path('/proc/self/fdinfo/' + str(fd)).read_text().splitlines()
    ids = [line.split(':', 1)[1].strip() for line in lines if line.startswith('mnt_id:')]
    if len(ids) != 1 or not ids[0].isdigit():
        raise AdmissionError('opened temporary directory has no unique mount identity')
    rows = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left, right = line.split(' - ', 1)
        fields = left.split()
        if fields[0] == ids[0]:
            rows.append((fields, right.split()))
    if len(rows) != 1:
        raise AdmissionError('opened temporary directory has no unique mount record')
    fields, details = rows[0]
    device = str(os.major(before.st_dev)) + ':' + str(os.minor(before.st_dev))
    if fields[2] != device or identity(before) != identity(os.fstat(fd)):
        raise AdmissionError('opened temporary-directory mount association changed')
    filesystem = details[0]
    if filesystem not in LOCAL_FS:
        raise AdmissionError('temporary parent is not on an admitted local filesystem')
    point = fields[4]
    for old, new in (('\\040', ' '), ('\\011', '\t'), ('\\012', '\n'), ('\\134', '\\')):
        point = point.replace(old, new)
    return {'mount_id': int(ids[0]), 'device': device, 'mountpoint': point, 'filesystem': filesystem}


def existing_directory(path, *, owned=False):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or any(c in str(path) for c in '\r\n'):
        raise AdmissionError('temporary parent must be an absolute unambiguous path')
    fd = os.open('/', FLAGS)
    try:
        check_directory(os.fstat(fd))
        for part in path.parts[1:]:
            before = os.stat(part, dir_fd=fd, follow_symlinks=False)
            nxt = os.open(part, FLAGS, dir_fd=fd)
            try:
                current = os.fstat(nxt)
                after = os.stat(part, dir_fd=fd, follow_symlinks=False)
                if identity(before) != identity(current) or identity(current) != identity(after):
                    raise AdmissionError('temporary-directory identity changed')
                check_directory(current)
            except BaseException:
                os.close(nxt)
                raise
            os.close(fd)
            fd = nxt
        if owned:
            current = os.fstat(fd)
            if current.st_uid != os.geteuid():
                raise AdmissionError('temporary parent must belong to the actual user')
        local_mount(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def job_context():
    keys = ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_JOB')
    values = {key: os.environ.get(key, '') for key in keys}
    if any(not re.fullmatch(r'[A-Za-z0-9_.-]+', value) for value in values.values()):
        raise AdmissionError('a complete CI job context is required')
    return values


def create_root(parent, context):
    parent = Path(parent)
    parent_fd = existing_directory(parent, owned=True)
    name = 'raptor-ci-' + str(os.getpid()) + '-' + os.urandom(8).hex()
    root = parent / name
    root_fd = None
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent_fd)
        root_fd = os.open(name, FLAGS, dir_fd=parent_fd)
        check_directory(os.fstat(root_fd), owned=True)
        for child in ('tmp', 'pytest'):
            os.mkdir(child, mode=0o700, dir_fd=root_fd)
            fd = os.open(child, FLAGS, dir_fd=root_fd)
            try:
                check_directory(os.fstat(fd), owned=True)
            finally:
                os.close(fd)
        mount = local_mount(root_fd)
        marker = {'root': str(root), 'root_identity': identity(os.fstat(root_fd)),
                  'context': context, 'mount': mount, 'version': 1}
        fd = os.open(MARKER, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY,
                     0o600, dir_fd=root_fd)
        with os.fdopen(fd, 'w') as stream:
            json.dump(marker, stream, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        return root
    finally:
        if root_fd is not None:
            os.close(root_fd)
        os.close(parent_fd)


def publish_environment(path, root):
    values = {'RAPTOR_CI_TEMP_ROOT': str(root), 'TMPDIR': str(root / 'tmp'),
              'PYTEST_DEBUG_TEMPROOT': str(root / 'pytest')}
    raw = ''.join(key + '=' + value + '\n' for key, value in values.items()).encode()
    before = Path(path).lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise AdmissionError('CI environment command file must be regular')
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    with os.fdopen(fd, 'wb') as stream:
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise AdmissionError('CI environment command file changed')
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--env-file', required=True)
    parser.add_argument('--parent')
    args = parser.parse_args()
    if sys.platform != 'linux' or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise AdmissionError('a real Linux process with matching real/effective IDs is required')
    context = job_context()
    if 'tempfile' in sys.modules:
        raise AdmissionError('isolated administrative bootstrap imported tempfile')
    explicit = args.parent or os.environ.get('RAPTOR_CI_TEMP_PARENT')
    candidates = [explicit] if explicit else [os.environ.get('XDG_RUNTIME_DIR'), os.environ.get('HOME')]
    errors = []
    for parent in dict.fromkeys(p for p in candidates if p):
        try:
            root = create_root(parent, context)
        except (OSError, AdmissionError) as error:
            errors.append(type(error).__name__)
            continue
        # Retain this fresh root on publication failure; never erase failed-job evidence.
        publish_environment(args.env_file, root)
        root_fd = existing_directory(root, owned=True)
        try:
            mount = local_mount(root_fd)
        finally:
            os.close(root_fd)
        print(json.dumps({'root': str(root), 'startup_tmpdir': str(root / 'tmp'),
                          'pytest_temp_root': str(root / 'pytest'), 'mount': mount}, sort_keys=True))
        return
    raise AdmissionError('no eligible pre-existing temporary parent: ' + ','.join(errors))


if __name__ == '__main__':
    main()
