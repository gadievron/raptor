"""Publication cannot bypass verification or switch images after the audit."""
from functools import lru_cache
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

import pytest

from core.hash import sha256_bytes, sha256_file
from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
HASH_FILE_CODE = 'from pathlib import Path; import sys; from core.hash import sha256_file; print(sha256_file(Path(sys.argv[1]), chunk_size=65536))'

# The publish step must gate on the outcome of every evidence-PRODUCING
# step in the verification chain. Authentication and retention steps
# (the uv publisher-attestation verification, the signature over the
# evidence bundle, the artifact upload) are deliberately warn-only:
# authentication availability is visible in the report but must not
# gate publication.
CHAIN_OUTCOME_VARS = (
    "INVENTORY_OUTCOME",
    "NOTICE_EVIDENCE_OUTCOME",
    "LICENSE_REPORT_OUTCOME",
    "UV_BINDING_OUTCOME",
    "EVIDENCE_CHECKSUMS_OUTCOME",
)
CHAIN_STEP_IDS = {
    "INVENTORY_OUTCOME": "inventory",
    "NOTICE_EVIDENCE_OUTCOME": "notice_evidence",
    "LICENSE_REPORT_OUTCOME": "license_report",
    "UV_BINDING_OUTCOME": "uv_binding",
    "EVIDENCE_CHECKSUMS_OUTCOME": "evidence_checksums",
}
UNGATED_AUTH_OR_RETENTION_STEP_IDS = {
    "uv_attestation",
}



_original_sys_path = sys.path
try:
    sys.path = [str(ROOT / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as _source

    _expected_reader = (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (_source.__file__ is None
            or Path(_source.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (_source.__spec__ is None or _source.__spec__.origin is None
            or Path(_source.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path


def _workflow_text():
    return (ROOT / '.github/workflows/dockerhub-publish.yml').read_text()


def workflow():
    return _source.load_mapping(_workflow_text())


def steps(job):
    items = job.get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    return items


def owner(items, identity):
    matches = [(index, item) for index,item in enumerate(items) if item.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]


def command(item):
    body = item.get('run')
    assert isinstance(body, str), 'literal run field required'
    return body


def test_publication_reports_gaps_without_gating_the_exact_image():
    source = workflow()
    items = steps(source['jobs']['build-push'])
    build = owner(items, 'build_checked')[0]
    export, exported_step = owner(items, 'export_image')
    inventory, inventory_step = owner(items, 'inventory')
    ownership, ownership_step = owner(items, 'audit_permissions')
    audit, audit_step = owner(items, 'notice_evidence')
    report, report_step = owner(items, 'license_report')
    publish, publish_step = owner(items, 'publish')
    exported, scanned, owned, audited, reported, published = map(
        command, (exported_step, inventory_step, ownership_step, audit_step, report_step, publish_step))
    assert build < export < inventory < ownership < audit < report < publish
    assert "chown -R 0:0" in owned
    assert "chmod -R a+rX" in exported
    assert "--format v2s2 --compression-format gzip" in exported
    assert exported_step.get('continue-on-error', 'false') == 'false'
    assert "--scope squashed" in scanned
    for item in (inventory_step, audit_step, report_step):
        assert item.get('continue-on-error') == 'true'
    assert '--require-license-declarations' not in str(source)
    assert 'license_declaration_gate' not in published
    assert "--owner-oci-layout /image" in audited and "--network none" in audited
    assert "--emit-annotations" in reported
    assert "--preserve-digests" in published
    assert 'source="oci:${RUNNER_TEMP}/container-oci:verified"' in published
    assert published.count(HASH_FILE_CODE) == 2
    assert published.index(HASH_FILE_CODE) < published.index("skopeo copy")
    assert "sha256sum" not in str(source)
    assert 'always()' not in publish_step.get('if', '')
    artifacts = [item for item in items
                 if str(item.get('uses', '')).startswith('actions/upload-artifact@')
                 and item.get('with', {}).get('name') == 'container-sbom']
    assert len(artifacts) == 1
    artifact = artifacts[0]
    assert artifact.get('if') == 'always()'
    assert artifact.get('with', {}).get('path') == '${{ runner.temp }}/container-sbom/'
    assert 'coverage is unknown' in command(owner(items, 'coverage_summary')[1])
    assert inventory_step.get('env', {}).get('SYFT_PARALLELISM') == '4'


def test_workflow_shell_blocks_parse_without_executing_them():
    jobs = workflow().get('jobs')
    assert isinstance(jobs, dict), 'literal jobs required'
    blocks = [command(item) for job in jobs.values() for item in steps(job) if 'run' in item]
    assert blocks, 'no shell blocks discovered in the publication workflow'
    for body in blocks:
        subprocess.run(['bash', '-n'], input=body, text=True, check=True)


def publication_script():
    return _publication_script(_workflow_text())


@lru_cache(maxsize=1)
def _publication_script(text):
    source = _source.load_mapping(text)
    return command(owner(steps(source['jobs']['build-push']), 'publish')[1])


@pytest.mark.parametrize("input_tag,scope_status", [("", 0), ("v1.2.3", 2), ("", 1), ("", 2)])
def test_publication_allows_gap_reports_but_rejects_changed_image_bytes(tmp_path, input_tag, scope_status):
    import hashlib
    import json
    import os

    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    skopeo = binary_dir / "skopeo"
    skopeo.write_text("#!/bin/sh\nset -eu\ncase \"$1\" in\ninspect) case \"$*\" in *docker://*) cat \"${TEST_REMOTE_MANIFEST:-$TEST_MANIFEST}\" ;; *) cat \"$TEST_MANIFEST\" ;; esac ;;\ncopy) printf '%s\\n' \"$*\" >> \"$TEST_COPIES\" ;;\n*) exit 42 ;;\nesac\n")
    skopeo.chmod(0o755)
    # Stub the freshness boundary, preserving the workflow's own branching.
    python = binary_dir / "python3"
    python.write_text("#!" + sys.executable + "\nHASH_CODE = " + repr(HASH_FILE_CODE) + "\n"
                      + 'import os, sys\nargs = sys.argv[1:]\nif args and args[0] == "-c":\n    assert len(args) == 3 and args[1] == HASH_CODE\n    os.execv(sys.executable, [sys.executable, "-B", *args])\nassert args == [".github/scripts/dockerhub_scope.py", "--check-main"]\nassert os.environ["IMAGE_INPUTS"] == os.environ["TEST_FINGERPRINT"]\nwith open(os.environ["TEST_SCOPE_CALLS"], "a") as output:\n    output.write(" ".join(args) + "\\n")\nraise SystemExit(int(os.environ["TEST_SCOPE_STATUS"]))\n')
    python.chmod(0o755)
    runtime = tmp_path / "runner"
    evidence = runtime / "container-sbom"
    evidence.mkdir(parents=True)
    raw = b'{"schemaVersion":2}'
    (evidence / "image-digest.txt").write_text("sha256:" + hashlib.sha256(raw).hexdigest() + "\n")
    manifest = tmp_path / "manifest.json"
    copied = tmp_path / "copied.txt"
    scope_calls = tmp_path / "scope-calls.txt"
    env = dict(os.environ, PATH=str(binary_dir) + os.pathsep + os.environ["PATH"],
               RUNNER_TEMP=str(runtime), TAGS="example.invalid/image:a,example.invalid/image:b",
               DOCKER_CONFIG=str(tmp_path / "docker-auth"), INPUT_TAG=input_tag,
               IMAGE_INPUTS="a" * 64, TEST_FINGERPRINT="a" * 64,
               TEST_SCOPE_CALLS=str(scope_calls), TEST_SCOPE_STATUS=str(scope_status),
               TEST_MANIFEST=str(manifest), TEST_COPIES=str(copied),
               GITHUB_OUTPUT=str(tmp_path / "outputs"),
               **{name: "success" for name in CHAIN_OUTCOME_VARS})
    remote_manifest = tmp_path / "remote-manifest.json"
    env["TEST_REMOTE_MANIFEST"] = str(remote_manifest)
    outputs = tmp_path / "outputs"
    for status in ("gaps", "unavailable", "changed-image", "changed-remote"):
        outputs.unlink(missing_ok=True)
        copied.unlink(missing_ok=True)
        scope_calls.unlink(missing_ok=True)
        (evidence / "license-report.json").write_text(json.dumps({"status": status}))
        manifest.write_bytes(raw + b"\n" if status == "changed-image" else raw)
        remote_manifest.write_bytes(raw + b"\n" if status == "changed-remote" else raw)
        result = subprocess.run(["bash", "-c", publication_script()], cwd=ROOT, env=env, text=True, capture_output=True)
        assert scope_calls.exists() is (not bool(input_tag))
        if not input_tag:
            assert scope_calls.read_text().splitlines() == [".github/scripts/dockerhub_scope.py --check-main"]
        if not input_tag and scope_status:
            assert result.returncode == (0 if scope_status == 1 else scope_status), result.stderr
            assert not copied.exists()
            assert not outputs.exists()
            continue
        if status == "changed-image":
            assert result.returncode != 0
            assert not copied.exists()
            assert not outputs.exists()
        elif status == "changed-remote":
            assert result.returncode != 0
            assert len(copied.read_text().splitlines()) == 1
            assert not outputs.exists()
        else:
            assert result.returncode == 0, result.stderr
            assert "published=true" in outputs.read_text()
            assert "digest=sha256:" + hashlib.sha256(raw).hexdigest() in outputs.read_text()
            calls = copied.read_text().splitlines()
            assert len(calls) == 2
            assert all("--preserve-digests" in call and "container-oci:verified" in call for call in calls)


def test_documentation_updates_only_follow_verified_latest_publication():
    source = workflow()
    jobs = source['jobs']
    builder, docs = jobs['build-push'], jobs['update-image-docs']
    assert docs.get('needs') == ['scope', 'build-push']
    assert "needs.build-push.outputs.published == 'true'" in docs.get('if', '')
    assert "github.event.inputs.tag == ''" in docs.get('if', '')
    assert docs.get('permissions', {}).get('contents') == 'write'
    assert all(job.get('permissions', {}).get('contents') != 'write'
               for name,job in jobs.items() if name != 'update-image-docs')
    checkout = [item for item in steps(docs) if str(item.get('uses', '')).startswith('actions/checkout@')]
    assert len(checkout) == 1 and checkout[0].get('with', {}).get('persist-credentials') == 'false'
    commands = '\n'.join(command(item) for item in steps(docs) if 'run' in item)
    assert '--sync-main' in commands
    assert 'GIT_CONFIG_VALUE_0' in commands
    assert builder.get('outputs', {}).get('published_at') == '${{ steps.publish.outputs.published_at }}'
    push = source.get('on', {}).get('push', {})
    trigger_paths = push.get('paths', [])
    assert isinstance(trigger_paths, list)
    assert not {'README.md', 'docs/**', '.github/published-image.json'} & set(trigger_paths)


@pytest.mark.parametrize('kind', ['valid-single', 'invalid-single', 'empty'])
def test_shell_syntax_contract_does_not_depend_on_step_population(tmp_path, monkeypatch, kind):
    workflow = tmp_path / '.github/workflows/dockerhub-publish.yml'
    workflow.parent.mkdir(parents=True)
    sentinel = tmp_path / 'must-not-be-created'
    if kind == 'empty':
        workflow.write_text('name: no shell fixture\njobs: {}\n')
    else:
        body = f'touch "{sentinel}"; exit 99' if kind == 'valid-single' else 'if then'
        workflow.write_text('jobs:\n  owned:\n    steps:\n      - name: Single owned shell\n        run: |\n          ' + body + '\n')
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if kind == 'empty':
        with pytest.raises(AssertionError, match='no shell blocks'):
            test_workflow_shell_blocks_parse_without_executing_them()
    elif kind == 'invalid-single':
        with pytest.raises(subprocess.CalledProcessError):
            test_workflow_shell_blocks_parse_without_executing_them()
    else:
        test_workflow_shell_blocks_parse_without_executing_them()
    assert not sentinel.exists(), 'syntax validation executed shell commands'


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-labels', True),
    ('missing-report', False), ('duplicate-report', False),
    ('continue-env-decoy', False), ('artifact-env-decoy', False),
    ('inverted-phase-order', False), ('inventory-parallelism-decoy', False),
])
def test_owned_publication_fields_preserve_image_and_evidence_roles(tmp_path, monkeypatch, variant, accepted):
    import json
    reader = _source
    source = reader.load_mapping((ROOT / '.github/workflows/dockerhub-publish.yml').read_text())
    steps = source['jobs']['build-push']['steps']
    ids = {'Build and verify cleaned image': 'build_checked',
           'Prepare audit output permissions': 'audit_permissions',
           'Summarize container license coverage': 'coverage_summary'}
    for item in steps:
        if item.get('name') in ids:
            item['id'] = ids[item['name']]
    report = next(item for item in steps if item.get('id') == 'license_report')
    if variant == 'renamed-labels':
        for item in steps:
            if 'name' in item:
                item['name'] = 'Display only'
    elif variant == 'missing-report':
        report.pop('id')
    elif variant == 'duplicate-report':
        steps.append(dict(report))
    elif variant == 'continue-env-decoy':
        report.pop('continue-on-error')
        report.setdefault('env', {})['EXAMPLE'] = 'continue-on-error: true'
    elif variant == 'artifact-env-decoy':
        artifact = next(item for item in steps if str(item.get('uses', '')).startswith('actions/upload-artifact@'))
        artifact['with']['path'] = 'wrong-owned-path'
        artifact.setdefault('env', {})['EXAMPLE'] = '${{ runner.temp }}/container-sbom/'
    elif variant == 'inverted-phase-order':
        left = next(i for i,item in enumerate(steps) if item.get('id') == 'export_image')
        right = next(i for i,item in enumerate(steps) if item.get('id') == 'publish')
        steps[left],steps[right] = steps[right],steps[left]
    elif variant == 'inventory-parallelism-decoy':
        inventory = next(item for item in steps if item.get('id') == 'inventory')
        inventory['env']['SYFT_PARALLELISM'] = '99'
        inventory['env']['EXAMPLE'] = 'SYFT_PARALLELISM: "4"'
    path = tmp_path / '.github/workflows/dockerhub-publish.yml'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(source))
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_publication_reports_gaps_without_gating_the_exact_image()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_publication_reports_gaps_without_gating_the_exact_image()


@pytest.mark.parametrize('valid', [True, False])
def test_flow_inline_shell_syntax_is_checked_without_execution(tmp_path, monkeypatch, valid):
    import json
    path = tmp_path / '.github/workflows/dockerhub-publish.yml'
    path.parent.mkdir(parents=True)
    sentinel = tmp_path / 'must-not-execute'
    script = f'touch "{sentinel}"; exit 99' if valid else 'if then'
    path.write_text(json.dumps({'jobs': {'owned': {'steps': [{'run': script}]}}}))
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if valid:
        test_workflow_shell_blocks_parse_without_executing_them()
    else:
        with pytest.raises(subprocess.CalledProcessError):
            test_workflow_shell_blocks_parse_without_executing_them()
    assert not sentinel.exists()


@pytest.mark.parametrize("broken", list(CHAIN_OUTCOME_VARS))
@pytest.mark.parametrize("bad_outcome", ["failure", "skipped"])
def test_publication_refuses_when_any_verification_chain_step_broke(tmp_path, broken, bad_outcome):
    import hashlib
    import os

    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    (binary_dir / "python3").symlink_to(sys.executable)
    skopeo = binary_dir / "skopeo"
    skopeo.write_text("#!/bin/sh\nset -eu\ncase \"$1\" in\ninspect) cat \"$TEST_MANIFEST\" ;;\ncopy) printf '%s\\n' \"$*\" >> \"$TEST_COPIES\" ;;\n*) exit 42 ;;\nesac\n")
    skopeo.chmod(0o755)
    runtime = tmp_path / "runner"
    evidence = runtime / "container-sbom"
    evidence.mkdir(parents=True)
    raw = b'{"schemaVersion":2}'
    (evidence / "image-digest.txt").write_text("sha256:" + hashlib.sha256(raw).hexdigest() + "\n")
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(raw)
    copied = tmp_path / "copied.txt"
    outputs = tmp_path / "outputs"
    env = dict(os.environ, PATH=str(binary_dir) + os.pathsep + os.environ["PATH"],
               RUNNER_TEMP=str(runtime), TAGS="example.invalid/image:a",
               DOCKER_CONFIG=str(tmp_path / "docker-auth"), INPUT_TAG="v1.2.3",
               IMAGE_INPUTS="a" * 64,
               TEST_MANIFEST=str(manifest), TEST_COPIES=str(copied),
               GITHUB_OUTPUT=str(outputs),
               **{name: "success" for name in CHAIN_OUTCOME_VARS})
    env[broken] = bad_outcome
    result = subprocess.run(["bash", "-c", publication_script()], cwd=ROOT, env=env, text=True, capture_output=True)
    assert result.returncode != 0
    assert "refusing to publish" in result.stdout
    assert not copied.exists()
    assert not outputs.exists()


@pytest.mark.parametrize('failure', ['', 'fetch', 'finalize'])
def test_uv_binding_authenticates_only_on_host_and_keeps_failures(tmp_path, failure):
    import json
    import os
    import sys

    binding = owner(steps(workflow()['jobs']['build-push']), 'uv_binding')[1]
    assert binding.get('env', {}).get('GH_TOKEN') == '${{ github.token }}'
    script = command(binding)
    tools = tmp_path / 'tools'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    sudo = tools / 'sudo'
    sudo.write_text('#!/bin/sh\nexec "$@"\n')
    sudo.chmod(0o700)
    standin = r'''import hashlib,json,os,sys
from pathlib import Path
name=Path(sys.argv[0]).name
args=sys.argv[1:]
with open(os.environ['OWNED_COMMANDS'],'a') as log:
    log.write(json.dumps({'name':name,'args':args})+'\n')
root=Path(os.environ['RUNNER_TEMP'])
out=root/'container-sbom/uv-provenance'
if name=='gh':
    assert os.environ['GH_TOKEN']=='owned-token'
    digest='sha256:'+hashlib.sha256((out/'index.json').read_bytes()).hexdigest()
    assert args==['api','--hostname','github.com','--method','GET',
                  'repos/astral-sh/uv/attestations/'+digest+'?per_page=5']
    if os.environ['OWNED_FAILURE']=='fetch': sys.exit(93)
    print(json.dumps({'attestations':[{'bundle':{}}]}))
elif args[0]=='from': print('owned-container')
elif args[0]=='run':
    assert 'owned-token' not in args and 'GH_TOKEN' not in args
    if '--binding-only' in args:
        out.mkdir(parents=True)
        (out/'index.json').write_text('{"schemaVersion":2}')
    else:
        assert '--publisher-response' in args and '--network' in args
        assert args[args.index('--network')+1]=='none'
        assert json.loads((root/'uv-publisher-response.json').read_text())['attestations']
        if os.environ['OWNED_FAILURE']=='finalize': sys.exit(95)
        (out/'uv-publisher-attestation.jsonl').write_text('{}\n')
else: assert args==['rm','owned-container']
'''
    for name in ('gh', 'buildah'):
        executable = tools / name
        executable.write_text('#!' + sys.executable + '\n' + standin)
        executable.chmod(0o700)
    runtime = tmp_path / 'runner'
    runtime.mkdir()
    calls = tmp_path / 'calls.jsonl'
    tool_path = str(tools) + os.pathsep + os.defpath
    assert 'sudo env -u GH_TOKEN -u GITHUB_TOKEN python3 -c' in script
    assert script.count(HASH_FILE_CODE) == 1
    assert script.index(HASH_FILE_CODE) < script.index('gh api')
    result = subprocess.run(['bash', '-euo', 'pipefail', '-c', script],
                            cwd=ROOT, env={**os.environ, 'PATH': tool_path,
                                 'RUNNER_TEMP': str(runtime), 'GITHUB_WORKSPACE': str(ROOT),
                                 'GH_TOKEN': 'owned-token', 'OWNED_COMMANDS': str(calls),
                                 'OWNED_FAILURE': failure},
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == {'': 0, 'fetch': 93, 'finalize': 95}[failure], result.stderr
    rows = [json.loads(line) for line in calls.read_text().splitlines()]
    assert rows[-1]['args'] == ['rm', 'owned-container']
    image_runs = [row for row in rows if row['name'] == 'buildah' and row['args'][0] == 'run']
    assert len(image_runs) == (1 if failure == 'fetch' else 2)
    assert (runtime / 'container-sbom/uv-provenance/uv-publisher-attestation.jsonl').exists() == (not failure)


def test_publication_gate_covers_every_evidence_producing_step():
    items = steps(workflow()['jobs']['build-push'])
    swallowing_ids = set()
    for item in items:
        if item.get('continue-on-error') != 'true':
            continue
        if 'id' not in item:
            assert str(item.get('uses', '')).startswith('actions/upload-artifact@')
            continue
        swallowing_ids.add(item['id'])
    assert swallowing_ids == set(CHAIN_STEP_IDS.values()) | UNGATED_AUTH_OR_RETENTION_STEP_IDS
    publish = owner(items, 'publish')[1]
    for env_var, step_id in CHAIN_STEP_IDS.items():
        assert publish.get('env', {}).get(env_var) == '${{ steps.' + step_id + '.outcome }}'
        assert f'"${env_var}" == success' in command(publish)


# The real build-helper dependency check stays with process-bearing publication controls.
HERE = ROOT / ".devcontainer"


class TerminalWarningTests(unittest.TestCase):
    def test_build_helper_needs_only_the_standard_library(self):
        import os
        import subprocess
        import sys

        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        with tempfile.TemporaryDirectory() as empty:
            result = subprocess.run([sys.executable, "-S", str(HERE / "install-python-notices.py"), "--help"],
                                    cwd=empty, env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)



@pytest.fixture
def inputs(sbom_license_data):
    return sbom_license_data[0]


def test_report_import_requires_only_the_standard_library():
    result = subprocess.run(
        [sys.executable, '-I', '-S', '-c',
         'import runpy, sys; sys.path.insert(0, sys.argv[1]); '
         'runpy.run_path(sys.argv[2], run_name="sbom_report_import_check"); '
         'assert "core.http.egress_backend" not in sys.modules; '
         'assert "urllib3" not in sys.modules',
         str(ROOT), str(ROOT / '.github/scripts/report_sbom_licenses.py')],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr



def test_cli_returns_success_and_emits_downloadable_unavailable_report(tmp_path):
    result = subprocess.run([sys.executable, str(ROOT / ".github/scripts/report_sbom_licenses.py"),
                             "--audit-dir", str(tmp_path), "--image-digest", "sha256:" + "a" * 64,
                             "--emit-annotations"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "::warning" in result.stdout
    report = json.loads((tmp_path / "license-report.json").read_text())
    assert report["status"] == "unavailable" and report["metrics"] is None
    assert (tmp_path / "license-report.md").exists()



def test_failed_preparation_cannot_reuse_a_clean_report(tmp_path, inputs):
    _, _, digest = inputs(tmp_path)
    result = subprocess.run([sys.executable, str(ROOT / ".github/scripts/report_sbom_licenses.py"),
                             "--audit-dir", str(tmp_path), "--image-digest", digest,
                             "--audit-status", "failure", "--emit-annotations"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((tmp_path / "license-report.json").read_text())
    assert report["status"] == "unavailable" and report["metrics"] is None
    assert "Evidence preparation outcome: failure" in result.stdout



with fresh_module_tree('write_sbom_checksums'):
    _original_checksum_path = sys.path
    try:
        sys.path = [str(ROOT / '.github/scripts'), *_original_checksum_path]
        import write_sbom_checksums as SCRIPT
        _expected_checksum = ROOT / '.github/scripts/write_sbom_checksums.py'
        if (SCRIPT.__file__ is None
                or Path(SCRIPT.__file__).resolve() != _expected_checksum.resolve()):
            raise ImportError('Checksum helper belongs to a different source tree')
        if (SCRIPT.__spec__ is None or SCRIPT.__spec__.origin is None
                or Path(SCRIPT.__spec__.origin).resolve() != _expected_checksum.resolve()):
            raise ImportError('Checksum helper has a foreign import origin')
    finally:
        sys.path = _original_checksum_path


def build_steps(source):
    items = source['jobs']['build-push'].get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    return items



@pytest.fixture
def evidence(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    raw = b'{"schemaVersion":2}'
    (root / "manifest.json").write_bytes(raw)
    (root / "image-digest.txt").write_text("sha256:" + sha256_bytes(raw) + "\n")
    (root / "prepared").mkdir()
    (root / "prepared/notice with spaces.txt").write_bytes(b"Original notice\r\n")
    return root



@pytest.mark.parametrize("fail_read", [False, True])
def test_checksum_step_exports_the_digest_of_the_original_manifest(evidence, tmp_path, fail_read):
    import os
    import subprocess
    import sys

    block = command(owner(build_steps(workflow()), "evidence_checksums")[1])
    runtime = tmp_path / "runner"
    runtime.mkdir()
    original = evidence.rename(runtime / "container-sbom")
    tools = tmp_path / "bin"
    tools.mkdir()
    python = tools / "python3"
    if fail_read:
        # Fail only the digest read; the real manifest writer still runs.
        python.write_text("#!" + sys.executable + "\nHASH_CODE = " + repr(HASH_FILE_CODE) + "\n"
                          + 'import os, sys\nargs = sys.argv[1:]\nif args and args[0] == "-c":\n    assert len(args) == 3 and args[1] == HASH_CODE\n    raise SystemExit(91)\nos.execv(sys.executable, [sys.executable, "-B", *args])\n')
        python.chmod(0o700)
    else:
        python.symlink_to(sys.executable)
    outputs = tmp_path / "outputs"
    result = subprocess.run(["bash", "-euo", "pipefail", "-c", block],
                            cwd=ROOT, capture_output=True, text=True, timeout=10,
                            env={"PATH": str(tools) + os.pathsep + os.defpath,
                                 "RUNNER_TEMP": str(runtime), "GITHUB_OUTPUT": str(outputs),
                                 "PYTHONDONTWRITEBYTECODE": "1"})
    if fail_read:
        assert result.returncode == 91
        assert not outputs.exists(), "a failed hash must not expose a signing subject"
    else:
        assert result.returncode == 0, result.stderr
        assert outputs.read_text() == "digest=sha256:" + sha256_file(original / SCRIPT.MANIFEST) + "\n"
    # The writer completed before the injected later digest-read failure.
    assert (original / SCRIPT.MANIFEST).is_file()

