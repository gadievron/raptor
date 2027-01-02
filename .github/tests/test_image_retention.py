"""Check CI image retention, image resolution and per-tier dependency setup."""
from __future__ import annotations

import json
import hashlib
from functools import lru_cache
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
    for tsv_name in ('untagged-versions.tsv', 'prune-untagged.tsv'):
        script = script.replace(f'/tmp/{tsv_name}', str(tmp_path / tsv_name))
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



@lru_cache(maxsize=1)
def _resolve_script(text):
    source = workflow_source.load_mapping(text)
    owner = source['jobs']['resolve-image']
    step = next(s for s in owner['steps'] if s.get('id') == 'resolve')
    return step['run']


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
    script = tmp_path / 'resolve.sh'
    script.write_text(_resolve_script((ROOT / '.github/workflows/_tier.yml').read_text()))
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
    # Run the simulated commands in Bash so polling does not start a new shell per call.
    # Block the host tools if the workflow ever bypasses the functions.
    for name in ('docker', 'sleep'):
        (tools / name).symlink_to('/bin/false')
    stubs = tools / 'stubs.bash'
    stubs.write_text(r'''unset BASH_ENV
docker() {
  if [ "$1" = login ]; then
    [ "$#" -eq 5 ] && [ "$2" = ghcr.io ] && [ "$3" = -u ] && [ "$4" = owned-actor ] && [ "$5" = --password-stdin ] || return 99
    owned_token="$(cat)"
    [ "$owned_token" = owned-token ] || return 99
    printf 'login\n' >> "$OWNED_TRACE"
    if [ "$OWNED_MODE" = login ]; then echo 'owned login refused' >&2; return 17; fi
    return 0
  fi
  [ "$#" -eq 6 ] && [ "$1" = buildx ] && [ "$2" = imagetools ] && [ "$3" = inspect ] && [ "$4" = "$OWNED_TAG" ] && [ "$5" = --format ] && [ "$6" = '{{json .Manifest}}' ] || return 99
  printf 'inspect %s\n' "$4" >> "$OWNED_TRACE"
  local owned_count=0
  if [ -f "$OWNED_COUNT" ]; then owned_count="$(<"$OWNED_COUNT")"; fi
  owned_count=$((owned_count + 1))
  printf '%s' "$owned_count" > "$OWNED_COUNT"
  case "$OWNED_MODE" in
   auth) echo "ERROR: unauthorized: ${OWNED_TAG}: not found" >&2; return 13 ;;
   registry) echo 'ERROR: owned TLS refusal' >&2; return 29 ;;
   other-missing) echo 'ERROR: ghcr.io/owned/other:req-absent: not found' >&2; return 31 ;;
   missing) echo "ERROR: ${OWNED_TAG}: not found" >&2; return 7 ;;
   late) if [ "$owned_count" -le 2 ]; then echo "ERROR: ${OWNED_TAG}: not found" >&2; return 7; fi ;;
   bad-digest) printf '{"digest":"sha256:invalid"}\n'; return 0 ;;
   bad-json) printf 'not-json\n'; return 0 ;;
  esac
  printf '{"digest":"%s"}\n' "$OWNED_DIGEST"
}
sleep() {
  [ "$#" -eq 1 ] && [ "$1" = 10 ] || return 99
  printf '%s\n' "$1" >> "$OWNED_SLEEPS"
}
''')
    if mode == 'missing':
        # Repeated identical diagnostics need only one real grep per query.
        with stubs.open('a', encoding='utf-8') as stream:
            stream.write(r'''owned_error="$RUNNER_TEMP/ci-deps-manifest.err"
owned_missing() {
  local text
  [[ $1 == "$owned_error" && -f $1 && -r $1 ]] || return 1
  # Only EOF after the exact diagnostic qualifies. Delegate other input.
  if IFS= read -r -d '' text < "$1"; then return 1; fi
  [[ $text == "ERROR: ${OWNED_TAG}: not found"$'\n' ]]
}
cat() {
  if [[ $# == 1 ]] && owned_missing "$1"; then
    printf 'ERROR: %s: not found\n' "$OWNED_TAG"
  else
    command cat "$@"
  fi
}
grep() {
  local slot key status=0
  case "$#:${1-}:${2-}" in
    3:-Eiq:*) slot=0 ;;
    4:-Fq:--) slot=1 ;;
    *) command grep "$@"; return ;;
  esac
  if ! owned_missing "${!#}"; then command grep "$@"; return; fi
  printf -v key '%q ' "$@" "$OWNED_TAG"
  if [[ ${owned_keys[slot]-} != "$key" ]]; then
    command grep "$@" || status=$?
    owned_keys[slot]=$key
    owned_results[slot]=$status
  fi
  return "${owned_results[slot]}"
}
''')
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
    for executable in (jq, hasher):
        executable.chmod(0o700)
    runner = tmp_path / 'runner'
    runner.mkdir()
    output = tmp_path / 'output'
    output.touch()
    trace, count, sleeps = (tmp_path / name for name in ('calls', 'count', 'sleeps'))
    env = {'PATH': str(tools) + ':/usr/bin:/bin', 'OWNER': 'OwNeD', 'ACTOR': 'owned-actor',
           'GH_TOKEN': 'owned-token', 'RUNNER_TEMP': str(runner), 'GITHUB_OUTPUT': str(output),
           'BASH_ENV': str(stubs), 'OWNED_MODE': mode, 'OWNED_TAG': tag, 'OWNED_DIGEST': digest,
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


def _tooling_step(name, tier, job="image"):
    tier_workflow = (ROOT / ".github/workflows/_tier.yml").read_text()
    image, runner_job = tier_workflow.split("  image:\n", 1)[1].split("  runner:\n", 1)
    heading = f"      - name: {name}\n"
    if name == "Install engine native tooling":
        assert heading in image and heading in runner_job
    else:
        assert heading not in runner_job
    job_source = {"image": image, "runner": runner_job}[job]
    dependency = "Reconcile deps" if job == "image" else "Install deps"
    assert job_source.index(f"      - name: {dependency}\n") < job_source.index(heading)
    assert job_source.index(heading) < job_source.index("      - name: Run tests\n")
    setup_step = job_source.split(heading, 1)[1].split("      - name:", 1)[0]
    assert f"if: inputs.tier == '{tier}'" in setup_step
    setup_script = re.search(r"        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)", setup_step)
    assert setup_script is not None
    return dedent(setup_script.group(1))


def _run_tooling(tmp_path, name, tier, *, compilers=(), failure="", job="image"):
    setup_script = _tooling_step(name, tier, job)
    toolbin = tmp_path / "bin"
    toolbin.mkdir()
    call_log = tmp_path / "calls.jsonl"
    runner_temp = tmp_path / "runner temp"
    runner_temp.mkdir()
    github_path = tmp_path / "github path"
    stub = (
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "tool = Path(sys.argv[0]).name\n"
        "with open(os.environ['CALL_LOG'], 'a') as stream:\n"
        "    stream.write(json.dumps({'tool': tool, 'args': sys.argv[1:], "
        "'tool_dir': os.environ.get('UV_TOOL_DIR'), "
        "'bin_dir': os.environ.get('UV_TOOL_BIN_DIR')}) + '\\n')\n"
        "phase = 'uv' if tool == 'uv' else sys.argv[1]\n"
        "sys.exit(19 if os.environ.get('FAIL_PHASE') == phase else 0)\n"
    )
    for tool in ("uv", "apt-get"):
        target = toolbin / tool
        target.write_text(stub)
        target.chmod(0o700)
    for compiler in compilers:
        target = toolbin / compiler
        target.write_text("#!/bin/sh\nexit 0\n")
        target.chmod(0o700)
    (toolbin / "python3").symlink_to(sys.executable)
    (toolbin / "cat").symlink_to(shutil.which("cat"))
    pin = tmp_path / ".github/scripts/semgrep-cli.txt"
    pin.parent.mkdir(parents=True)
    pin.write_text((ROOT / ".github/scripts/semgrep-cli.txt").read_text())
    setup_env = {
        "PATH": str(toolbin), "HOME": str(tmp_path), "RUNNER_TEMP": str(runner_temp),
        "GITHUB_PATH": str(github_path), "CALL_LOG": str(call_log), "FAIL_PHASE": failure,
    }
    tool_result = subprocess.run(
        ["/bin/bash", "-euo", "pipefail", "-c", setup_script], cwd=tmp_path, env=setup_env,
        capture_output=True, text=True, timeout=10,
    )
    recorded = [json.loads(line) for line in call_log.read_text().splitlines()] if call_log.exists() else []
    return tool_result, recorded, github_path


@pytest.mark.parametrize("job", ["image", "runner"])
def test_engine_installs_pinned_semgrep_outside_project_environment(tmp_path, job):
    result, calls, github_path = _run_tooling(tmp_path, "Install engine native tooling", "engine", job=job)
    assert result.returncode == 0, result.stderr
    assert len(calls) == 1 and calls[0]["tool"] == "uv"
    assert calls[0]["args"] == [
        "tool", "install", "--python", str(tmp_path / "bin/python3"),
        (ROOT / ".github/scripts/semgrep-cli.txt").read_text().strip(),
    ]
    assert calls[0]["tool_dir"] == str(tmp_path / "runner temp/semgrep-tools")
    assert calls[0]["bin_dir"] == str(tmp_path / "runner temp/semgrep-bin")
    assert github_path.read_text().splitlines() == [calls[0]["bin_dir"]]


@pytest.mark.parametrize("compilers", [(), ("gcc",), ("g++",), ("gcc", "g++")])
def test_llm_toolchain_install_is_needed_only_when_a_compiler_is_missing(tmp_path, compilers):
    result, calls, github_path = _run_tooling(
        tmp_path, "Install LLM-analysis native tooling", "llm_analysis", compilers=compilers,
    )
    assert result.returncode == 0, result.stderr
    if len(compilers) == 2:
        assert calls == []
    else:
        assert [(call["tool"], call["args"]) for call in calls] == [
            ("apt-get", ["update"]),
            ("apt-get", ["install", "-y", "--no-install-recommends", "build-essential"]),
        ]
    assert not github_path.exists()


@pytest.mark.parametrize("tier,failure", [("engine", "uv"), ("llm_analysis", "update"),
                                         ("llm_analysis", "install")])
def test_native_tool_install_failure_stops_before_tests(tmp_path, tier, failure):
    name = "Install engine native tooling" if tier == "engine" else "Install LLM-analysis native tooling"
    result, calls, github_path = _run_tooling(tmp_path, name, tier, failure=failure)
    assert result.returncode == 19
    assert len(calls) == (2 if failure == "install" else 1)
    assert not github_path.exists()


@pytest.mark.parametrize("failure,expected", [
    ("", 0), ("packages", 19), ("clone", 19), ("commit", 1),
    ("autogen", 19), ("configure", 19), ("build", 19), ("install", 19),
    ("silent-canary", 1), ("failed-canary", 19), ("ambiguous-pin", 1),
    ("cached", 0), ("cached-broken", 0), ("cached-gone", 0),
])
def test_host_spatch_recipe_and_failure_boundaries(tmp_path, failure, expected):
    tier_workflow = (ROOT / ".github/workflows/_tier.yml").read_text()
    runner_job = tier_workflow.split("  runner:\n", 1)[1]
    heading = "      - name: Build pinned Coccinelle for the native host\n"
    setup_step = runner_job.split(heading, 1)[1].split("      - name:", 1)[0]
    assert "if: inputs.tier == 'engine' || inputs.tier == 'source_intel'" in setup_step
    assert "        uses: ./.github/actions/setup-spatch\n" in setup_step
    setup_script = (ROOT / ".github/scripts/build-spatch.sh").read_text()
    recipe = (ROOT / ".github/docker/ci-deps.Dockerfile").read_text()
    owned_recipe = tmp_path / ".github/docker/ci-deps.Dockerfile"
    owned_recipe.parent.mkdir(parents=True)
    owned_recipe.write_text(recipe + (recipe if failure == "ambiguous-pin" else ""))
    build_tools = tmp_path / "tools"
    build_tools.mkdir()
    trace = tmp_path / "trace.jsonl"
    runner_temp = tmp_path / "runner temp"
    runner_temp.mkdir()
    output_path = tmp_path / "github-path"
    stub = build_tools / "standin"
    stub.write_text(f"#!{sys.executable}\n" + dedent(r'''
        import json, os, sys
        from pathlib import Path
        tool = Path(sys.argv[0]).name
        args = sys.argv[1:]
        phase = tool
        if tool == "sudo":
            assert args == ["bash", ".github/scripts/with-ubuntu-apt.sh", "packages",
                            "git", "ca-certificates", "ocaml", "ocaml-findlib", "make", "gcc",
                            "autoconf", "automake", "pkg-config", "patch", "python3",
                            "python3-dev", "jq", "build-essential"]
            phase = "packages"
        elif tool == "git":
            if args[0] == "clone":
                phase = "clone"
                assert args[:4] == ["clone", "--depth", "1", "--branch"]
                assert args[5] == "https://github.com/coccinelle/coccinelle"
                source = Path(args[6])
                assert source.parent.parent == Path(os.environ["RUNNER_TEMP"])
                version, commit = (source.parent / "pin").read_text().split()
                assert args[4] == version
                source.mkdir()
                for name in ("autogen", "configure"):
                    (source / name).symlink_to(os.environ["STANDIN"])
            else:
                phase = "commit"
                assert args[0] == "-C" and args[2:] == ["rev-parse", "HEAD"]
                version, commit = (Path(args[1]).parent / "pin").read_text().split()
                print("0" * 40 if os.environ["FAIL_PHASE"] == "commit" else commit)
        elif tool == "configure":
            assert args[:2] == ["--enable-python", "--with-python=/usr/bin/python3"]
            prefix = Path(args[2].removeprefix("--prefix="))
            assert prefix in (Path.cwd().parent / "install",
                              Path(os.environ["RUNNER_TEMP"]) / "cached")
            (Path.cwd() / "prefix").write_text(str(prefix))
        elif tool == "make":
            phase = "install" if args == ["install"] else "build"
            if phase == "build":
                assert len(args) == 1 and args[0].startswith("-j")
            else:
                prefix = Path((Path.cwd() / "prefix").read_text())
                (prefix / "bin").mkdir(parents=True)
                (prefix / "bin/spatch").symlink_to(os.environ["STANDIN"])
                support = prefix / "lib/coccinelle"
                support.mkdir(parents=True)
                (support / "standard.h").write_text("owned")
                (support / "standard.iso").write_text("owned")
        elif tool == "spatch":
            if args == ["--version"]:
                print("owned stand-in, not native execution")
                phase = "version"
            else:
                phase = "canary"
                assert Path.cwd() == Path(args[1]).parent
                assert args[0] == "--sp-file" and args[-1] == "--no-show-diff"
                assert 'print("COCCIRESULT:canary")' in Path(args[1]).read_text()
                assert Path(args[2]).read_text() == 'int main(void)\n{\n    chroot("/jail");\n    return 0;\n}\n'
                if os.environ["FAIL_PHASE"] != "silent-canary":
                    print("COCCIRESULT:canary")
        with open(os.environ["CALL_LOG"], "a") as stream:
            stream.write(json.dumps({"phase": phase, "tool": tool, "args": args}) + "\n")
        failed = os.environ["FAIL_PHASE"]
        raise SystemExit(19 if failed == phase and phase != "commit"
                         or failed == "failed-canary" and phase == "canary" else 0)
    '''))
    stub.chmod(0o700)
    for name in ("git", "sudo", "make"):
        (build_tools / name).symlink_to(stub)
    (build_tools / "python").symlink_to(sys.executable)
    for name in ("mktemp", "nproc", "grep", "rm"):
        resolved = shutil.which(name)
        assert resolved is not None
        (build_tools / name).symlink_to(resolved)
    setup_env = {"PATH": str(build_tools), "RUNNER_TEMP": str(runner_temp),
           "GITHUB_PATH": str(output_path), "CALL_LOG": str(trace),
           "GITHUB_OUTPUT": str(runner_temp / "output"),
           "FAIL_PHASE": failure, "STANDIN": str(stub)}
    arguments = []
    if failure.startswith("cached"):
        arguments = [str(runner_temp / "cached")]
        cached = runner_temp / "cached/bin/spatch"
        cached.parent.mkdir(parents=True)
        cached.symlink_to({"cached": stub, "cached-broken": shutil.which("false", path="/bin:/usr/bin"),
                           "cached-gone": tmp_path / "missing"}[failure])
    tool_result = subprocess.run(
        ["/bin/bash", "-euo", "pipefail", "-c", setup_script, "build-spatch.sh", *arguments],
        cwd=tmp_path, env=setup_env, text=True, capture_output=True, timeout=10,
    )
    assert tool_result.returncode == expected, tool_result.stdout + tool_result.stderr
    records = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
    if expected:
        assert not output_path.exists()
    else:
        prefix, = output_path.read_text().splitlines()
        if arguments:
            assert prefix == arguments[0] + "/bin"
        else:
            assert Path(prefix).parent.parent.parent == runner_temp
        built = [] if failure == "cached" else [
            "packages", "clone", "commit", "autogen", "configure", "build", "install"]
        assert [row["phase"] for row in records] == [*built, "version", "canary"]
        written = runner_temp / "output"
        assert (written.read_text() if written.exists() else "") == ("built=true\n" if built else "")
    if failure == "ambiguous-pin":
        assert records == []


def test_the_spatch_cache_is_exact_and_not_written_for_forks(tmp_path):
    import yaml
    action = yaml.safe_load((ROOT / ".github/actions/setup-spatch/action.yml").read_text())
    key, restore, build, save = action["runs"]["steps"]
    pin = subprocess.run(["bash", ".github/scripts/build-spatch.sh", "--pin"], cwd=ROOT,
                         env=os.environ | {"RUNNER_TEMP": str(tmp_path)},
                         capture_output=True, text=True, timeout=10, check=True)
    _version, commit = pin.stdout.split()
    assert len(commit) == 40 and commit in (ROOT / ".github/docker/ci-deps.Dockerfile").read_text()
    assert "$commit-$script" in key["run"]
    assert "sha256sum .github/scripts/build-spatch.sh" in key["run"]
    assert restore["with"] == save["with"] and "restore-keys" not in restore["with"]
    assert restore["continue-on-error"] and save["continue-on-error"]
    assert "if" not in build and "continue-on-error" not in build
    assert "steps.build.outputs.built == 'true'" in save["if"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in save["if"]
