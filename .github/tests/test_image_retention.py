"""Execute the workflows' retention scripts against a fake GitHub API."""
from __future__ import annotations

import json
import hashlib
import re
import shlex
import sys
import os
from pathlib import Path
import shutil
import subprocess
from textwrap import dedent

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('workflow', ['ci-deps-image', 'sandbox-matrix-image'])
@pytest.mark.parametrize('count,failure', [(0, ''), (3, ''), (8, ''), (8, 'list'), (8, 'delete')])
def test_untagged_retention_keeps_floor_and_tagged_anchors(tmp_path, workflow, count, failure):
    if not shutil.which('jq'):
        pytest.skip('jq is needed by the fake API')
    text = (ROOT / f'.github/workflows/{workflow}.yml').read_text()
    block = text.split('      - name: Prune superseded (untagged) image versions\n', 1)[1]
    block = block.split('      # Tagged-anchor retention:', 1)[0]
    script = dedent(block.split('        run: |\n', 1)[1])
    for name in ('untagged-versions.tsv', 'prune-untagged.tsv'):
        script = script.replace(f'/tmp/{name}', str(tmp_path / name))
    versions = [{'id': i, 'created_at': f'2026-01-{i:02}T00:00:00Z',
                 'metadata': {'container': {'tags': []}}} for i in range(1, count + 1)]
    versions.append({'id': 999, 'created_at': '2025-01-01T00:00:00Z',
                     'metadata': {'container': {'tags': ['main', 'req-anchor']}}})
    fixture = tmp_path / 'versions.json'
    fixture.write_text(json.dumps(versions))
    deleted = tmp_path / 'deleted'
    fake = tmp_path / 'gh'
    fake.write_text('''#!/usr/bin/env python3
import os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
if '-X' in args:
    if os.environ['FAILURE'] == 'delete': sys.exit(1)
    with open(os.environ['DELETED'], 'a') as f: f.write(args[-1] + '\\n')
    sys.exit(0)  # Successful DELETE has no JSON response body.
if '--paginate' in args:
    if os.environ['FAILURE'] == 'list': sys.exit(1)
    result = subprocess.run(['jq', '-r', args[args.index('--jq') + 1]],
        input=Path(os.environ['VERSIONS']).read_text(), text=True)
    sys.exit(result.returncode)
sys.exit(1 if args[-1].startswith('orgs/') else 0)
''')
    fake.chmod(0o755)
    result = subprocess.run(['bash', '-c', script], capture_output=True, text=True,
                            env=dict(os.environ, PATH=f'{tmp_path}{os.pathsep}{os.environ["PATH"]}',
                                     OWNER='owner', PKG='package', VERSIONS=str(fixture),
                                     DELETED=str(deleted), FAILURE=failure))
    assert (result.returncode != 0) == bool(failure), result.stderr
    ids = [int(line.rsplit('/', 1)[-1]) for line in deleted.read_text().splitlines()] if deleted.exists() else []
    assert ids == ([] if failure else list(range(max(0, count - 5), 0, -1)))


with fresh_module_tree('ci_workflow_yaml'):
    _original_workflow_path = sys.path
    try:
        sys.path = [str(ROOT / '.github/scripts'), *_original_workflow_path]
        import ci_workflow_yaml as workflow_source
        _expected_workflow = ROOT / '.github/scripts/ci_workflow_yaml.py'
        if (workflow_source.__file__ is None
                or Path(workflow_source.__file__).resolve() != _expected_workflow.resolve()):
            raise ImportError('Image workflow reader belongs to a different source tree')
        if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
                or Path(workflow_source.__spec__.origin).resolve() != _expected_workflow.resolve()):
            raise ImportError('Image workflow reader has a foreign import origin')
    finally:
        sys.path = _original_workflow_path


@pytest.mark.slow
@pytest.mark.skipif(sys.platform != 'linux', reason='the tier image uses GNU sha256sum and Bash')
@pytest.mark.parametrize('state', ['match', 'changed-lock', 'uv-config', 'missing-stamp', 'base-only-stamp', 'export-failure'])
def test_real_image_reconcile_guard_preserves_fresh_inputs_and_failures(tmp_path, state):
    if shutil.which('sha256sum') is None:
        pytest.skip('GNU sha256sum is required by the image workflow')
    for name in ('pyproject.toml', 'uv.lock'):
        (tmp_path / name).write_text('owned = true\n')
    stamp = tmp_path / 'baked.hash'
    stamp.write_text(''.join(hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() + '  ' + name + '\n'
                             for name in ('pyproject.toml', 'uv.lock')))
    if state == 'changed-lock':
        (tmp_path / 'uv.lock').write_text('changed = true\n')
    elif state in ('uv-config', 'export-failure'):
        (tmp_path / 'uv.toml').write_text('# forces reconciliation\n')
    elif state in ('missing-stamp', 'base-only-stamp'):
        if state == 'base-only-stamp':
            (tmp_path / 'base-only.hash').write_bytes(stamp.read_bytes())
        stamp.unlink()
    tools = tmp_path / 'bin'
    tools.mkdir()
    uv = tools / 'uv'
    uv.write_text('#!' + sys.executable + '\n' + """import json, os, pathlib, sys
with open(os.environ['OWNED_CALLS'], 'a') as output:
    output.write(json.dumps(sys.argv[1:]) + '\\n')
if sys.argv[1] == 'export':
    if os.environ['FAIL_EXPORT'] == 'true':
        raise SystemExit(29)
    pathlib.Path(sys.argv[sys.argv.index('--output-file') + 1]).write_text('owned==1.0\\n')
""")
    uv.chmod(0o700)
    workflow = (ROOT / '.github/workflows/_tier.yml').read_text()
    block = workflow.split('      - name: Reconcile deps\n', 1)[1].split('      - name: Run tests\n', 1)[0]
    body = re.search(r'(?ms)^        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)', block)[1]
    import textwrap
    command = textwrap.dedent(body).replace('/etc/raptor-ci-deps-grammars.hash', shlex.quote(str(stamp)))
    command = command.replace('/etc/raptor-ci-deps.hash', shlex.quote(str(tmp_path / 'base-only.hash')))
    calls = tmp_path / 'calls.jsonl'
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath, RUNNER_TEMP=str(tmp_path),
               OWNED_CALLS=str(calls), FAIL_EXPORT=str(state == 'export-failure').lower())
    result = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', command],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == (29 if state == 'export-failure' else 0), result.stderr
    observed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    if observed:
        assert observed[0] == ['export', '--locked', '--extra', 'grammars', '--no-hashes',
                               '--output-file', str(tmp_path / 'tier-requirements.txt')]
    if state == 'match':
        assert observed == []
    elif state == 'export-failure':
        assert len(observed) == 1 and observed[0][0] == 'export'
    else:
        assert observed[-1] == ['pip', 'sync', '--system', str(tmp_path / 'tier-requirements.txt')]
        assert (tmp_path / 'tier-requirements.txt').read_text() == 'owned==1.0\n'



@pytest.mark.parametrize('mode,status,checks,waits', [
    pytest.param('ready', 0, 1, 0, id='already-published'),
    pytest.param('late', 0, 3, 2, id='publisher-finishes'),
    pytest.param('missing', 7, 90, 89, id='bounded-missing'),
    pytest.param('auth', 13, 1, 0, id='authentication-failure'),
    pytest.param('login', 17, 0, 0, id='login-failure'),
    pytest.param('registry', 29, 1, 0, id='other-registry-failure'),
    pytest.param('other-missing', 31, 1, 0, id='different-tag-missing'),
    pytest.param('bad-digest', 4, 1, 0, id='invalid-digest'),
    pytest.param('bad-json', 4, 1, 0, id='invalid-manifest'),
])
def test_matching_image_publication_wait_preserves_exact_identity_and_failures(tmp_path, mode, status, checks, waits):
    source = workflow_source.load_mapping((ROOT / '.github/workflows/_tier.yml').read_text())
    owner = source['jobs']['resolve-image']
    step = next(s for s in owner['steps'] if s.get('id') == 'resolve')
    script = tmp_path / 'resolve.sh'
    script.write_text(step['run'])
    contents = [(".github/docker/ci-deps.Dockerfile", b"FROM owned\n"),
                ("pyproject.toml", b"[project]\nname='owned'\n"),
                ("uv.lock", b"version=1\n")]
    for name, body in contents:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    tag = 'ghcr.io/owned/raptor-ci-deps:req-' + hashlib.sha256(b''.join(body for _, body in contents)).hexdigest()[:12]
    digest = 'sha256:' + 'a' * 64
    tools = tmp_path / 'owned-tools'
    tools.mkdir()
    docker = tools / 'docker'
    docker.write_text(r'''#!/bin/bash
set -euo pipefail
if [ "$1" = login ]; then
  [ "$#" -eq 5 ] && [ "$2" = ghcr.io ] && [ "$3" = -u ] && [ "$4" = owned-actor ] && [ "$5" = --password-stdin ] || exit 99
  owned_token="$(cat)"
  [ "$owned_token" = owned-token ] || exit 99
  printf 'login\n' >> "$OWNED_TRACE"
  if [ "$OWNED_MODE" = login ]; then echo 'owned login refused' >&2; exit 17; fi
  exit 0
fi
[ "$#" -eq 6 ] && [ "$1" = buildx ] && [ "$2" = imagetools ] && [ "$3" = inspect ] && [ "$4" = "$OWNED_TAG" ] && [ "$5" = --format ] && [ "$6" = '{{json .Manifest}}' ] || exit 99
printf 'inspect %s\n' "$4" >> "$OWNED_TRACE"
owned_count=0
if [ -f "$OWNED_COUNT" ]; then owned_count="$(<"$OWNED_COUNT")"; fi
owned_count=$((owned_count + 1))
printf '%s' "$owned_count" > "$OWNED_COUNT"
case "$OWNED_MODE" in
 auth) echo "ERROR: unauthorized: ${OWNED_TAG}: not found" >&2; exit 13 ;;
 registry) echo 'ERROR: owned TLS refusal' >&2; exit 29 ;;
 other-missing) echo 'ERROR: ghcr.io/owned/other:req-absent: not found' >&2; exit 31 ;;
 missing) echo "ERROR: ${OWNED_TAG}: not found" >&2; exit 7 ;;
 late) if [ "$owned_count" -le 2 ]; then echo "ERROR: ${OWNED_TAG}: not found" >&2; exit 7; fi ;;
 bad-digest) printf '{"digest":"sha256:invalid"}\n'; exit 0 ;;
 bad-json) printf 'not-json\n'; exit 0 ;;
esac
printf '{"digest":"%s"}\n' "$OWNED_DIGEST"
''')
    sleeper = tools / 'sleep'
    sleeper.write_text('#!/bin/bash\nset -euo pipefail\n[ "$#" -eq 1 ] && [ "$1" = 10 ] || exit 99\nprintf "%s\\n" "$1" >> "$OWNED_SLEEPS"\n')
    jq = tools / 'jq'
    jq.write_text('#!' + sys.executable + '\n' + r'''import json,re,sys
assert sys.argv[1:3] == ['-er', '.digest | select(type == "string") | select(test("^sha256:[0-9a-f]{64}$"))']
try:
    with open(sys.argv[3]) as source:
        value = json.load(source).get('digest')
except (ValueError, AttributeError):
    raise SystemExit(4)
if not isinstance(value, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', value) is None:
    raise SystemExit(4)
print(value)
''')
    hasher = tools / 'sha256sum'
    hasher.write_text('#!' + sys.executable + '\n'
                      'import hashlib,sys\n'
                      'assert len(sys.argv) == 1\n'
                      'print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest() + "  -")\n')
    for executable in (docker, sleeper, jq, hasher):
        executable.chmod(0o700)
    runner = tmp_path / 'runner'
    runner.mkdir()
    output = tmp_path / 'output'
    output.touch()
    trace, count, sleeps = (tmp_path / name for name in ('calls', 'count', 'sleeps'))
    env = {'PATH': str(tools) + ':/usr/bin:/bin', 'OWNER': 'OwNeD', 'ACTOR': 'owned-actor',
           'GH_TOKEN': 'owned-token', 'RUNNER_TEMP': str(runner), 'GITHUB_OUTPUT': str(output),
           'OWNED_MODE': mode, 'OWNED_TAG': tag, 'OWNED_DIGEST': digest,
           'OWNED_TRACE': str(trace), 'OWNED_COUNT': str(count), 'OWNED_SLEEPS': str(sleeps)}
    result = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', str(script)],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == status, result.stdout + result.stderr
    assert trace.read_text().splitlines() == ['login', *(['inspect ' + tag] * checks)]
    assert (int(count.read_text()) if count.exists() else 0) == checks
    assert (sleeps.read_text().splitlines() if sleeps.exists() else []) == ['10'] * waits
    assert 'owned-token' not in result.stdout + result.stderr
    if status == 0:
        assert output.read_text() == 'reference=ghcr.io/owned/raptor-ci-deps@' + digest + '\n'
        assert tag in result.stdout and digest in result.stdout
    else:
        assert output.read_text() == ''

