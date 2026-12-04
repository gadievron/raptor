"""Publication cannot bypass verification or switch images after the audit."""
from pathlib import Path
import re
import subprocess
import sys

import pytest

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


def test_publication_reports_gaps_without_gating_the_exact_image():
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    builder = workflow.split("  build-push:\n", 1)[1].split("  authenticate-evidence:\n", 1)[0]
    steps = re.findall(r"^      - name: ([^\n]+)\n(.*?)(?=^      - name: |\Z)", builder, re.MULTILINE | re.DOTALL)
    by_name = {name: (i, body) for i, (name, body) in enumerate(steps)}
    build = by_name["Build and verify cleaned image"][0]
    export, exported = by_name["Export immutable image"]
    inventory, scanned = by_name["Generate container inventories"]
    ownership, owned = by_name["Prepare audit output permissions"]
    audit, audited = by_name["Collect and prepare container notice evidence"]
    report, reported = by_name["Report container license and notice coverage"]
    publish, published = by_name["Publish verified image"]
    assert build < export < inventory < ownership < audit < report < publish
    assert "chown -R 0:0" in owned
    assert "chmod -R a+rX" in exported
    assert "--format v2s2 --compression-format gzip" in exported
    assert "continue-on-error" not in exported
    assert "--scope squashed" in scanned
    for step in (scanned, audited, reported):
        assert "continue-on-error: true" in step
    assert "--require-license-declarations" not in workflow
    assert "license_declaration_gate" not in published
    assert "--owner-oci-layout /image" in audited and "--network none" in audited
    assert "--emit-annotations" in reported
    assert "--preserve-digests" in published
    assert 'source="oci:${RUNNER_TEMP}/container-oci:verified"' in published
    assert published.count(HASH_FILE_CODE) == 2
    assert published.index(HASH_FILE_CODE) < published.index("skopeo copy")
    assert "sha256sum" not in workflow
    assert "if: always()" not in published
    artifact = by_name["Retain container SBOM and notice evidence"][1]
    assert "if: always()" in artifact and "name: container-sbom" in artifact
    assert "${{ runner.temp }}/container-sbom/" in artifact
    assert "coverage is unknown" in by_name["Summarize container license coverage"][1]
    assert "SYFT_PARALLELISM: \"4\"" in workflow


def test_workflow_shell_blocks_parse_without_executing_them():
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    blocks = re.findall(r"^        run: \|\n((?:          .*\n|\n)+)", workflow, re.MULTILINE)
    assert len(blocks) >= 8
    for block in blocks:
        body = "\n".join(line[10:] if line.startswith("          ") else line for line in block.splitlines())
        subprocess.run(["bash", "-n"], input=body, text=True, check=True)



def publication_script():
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    body = workflow.split("      - name: Publish verified image\n", 1)[1]
    block = re.search(r"^        run: \|\n((?:          .*\n|\n)+)", body, re.MULTILINE).group(1)
    return "\n".join(line[10:] if line.startswith("          ") else line for line in block.splitlines())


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


def test_publication_gate_covers_every_evidence_producing_step():
    """Closure: a new continue-on-error evidence step must join the publish gate.

    Every step in the build-push job that carries both an `id:` and
    `continue-on-error: true` must either be gated by the publish step
    (its outcome exported into the publish env) or sit on the explicit
    retention-only allowlist. Steps without an id cannot be referenced
    at all, so the only tolerated id-less continue-on-error step is the
    artifact upload.
    """
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    builder = workflow.split("  build-push:\n", 1)[1].split("  authenticate-evidence:\n", 1)[0]
    steps = re.findall(r"^      - name: ([^\n]+)\n(.*?)(?=^      - name: |\Z)", builder, re.MULTILINE | re.DOTALL)
    assert steps, "no steps parsed from the build-push job"
    swallowing_ids = set()
    for name, body in steps:
        if "continue-on-error: true" not in body:
            continue
        id_match = re.search(r"^        id: (\S+)$", body, re.MULTILINE)
        if id_match is None:
            assert "uses: actions/upload-artifact" in body, (
                f"continue-on-error step {name!r} has no id and is not an artifact "
                "upload; give it an id and gate it in the publish step"
            )
            continue
        swallowing_ids.add(id_match.group(1))
    gated_ids = set(CHAIN_STEP_IDS.values())
    assert swallowing_ids == gated_ids | UNGATED_AUTH_OR_RETENTION_STEP_IDS
    publish_body = dict(steps)["Publish verified image"]
    for env_var, step_id in CHAIN_STEP_IDS.items():
        assert f"{env_var}: ${{{{ steps.{step_id}.outcome }}}}" in publish_body, (
            f"publish step does not import {step_id}'s outcome"
        )
        assert f'"${env_var}" == success' in publish_body, (
            f"publish step does not check {env_var}"
        )


def test_documentation_updates_only_follow_verified_latest_publication():
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    builder, docs = workflow.split("  update-image-docs:\n", 1)
    assert "needs: [scope, build-push]" in docs
    assert "needs.build-push.outputs.published == 'true'" in docs
    assert "github.event.inputs.tag == ''" in docs
    assert "contents: write" in docs and "contents: write" not in builder
    assert "persist-credentials: false" in docs
    assert "--sync-main" in docs
    assert "GIT_CONFIG_VALUE_0" in docs
    assert "published_at: ${{ steps.publish.outputs.published_at }}" in builder
    trigger = workflow.split("  schedule:", 1)[0]
    assert "'README.md'" not in trigger and "'docs/**'" not in trigger
    assert "'.github/published-image.json'" not in trigger


@pytest.mark.parametrize('failure', ['', 'fetch', 'finalize'])
def test_uv_binding_authenticates_only_on_host_and_keeps_failures(tmp_path, failure):
    import json
    import os
    import sys
    import textwrap

    workflow = (ROOT / '.github/workflows/dockerhub-publish.yml').read_text()
    body = workflow.split('      - name: Bind installed uv to its publisher image\n', 1)[1].split('      - name:', 1)[0]
    assert 'GH_TOKEN: ${{ github.token }}' in body
    block = re.search(r'^        run: \|\n((?:          .*\n|\n)+)', body, re.M).group(1)
    script = textwrap.dedent(block)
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
