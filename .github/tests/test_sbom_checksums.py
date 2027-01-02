"""The signed manifest binds exact evidence bytes without following foreign paths."""
import importlib
import sys
from pathlib import Path

import pytest

from core.hash import sha256_bytes, sha256_file
from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
HASH_FILE_CODE = 'from pathlib import Path; import sys; from core.hash import sha256_file; print(sha256_file(Path(sys.argv[1]), chunk_size=65536))'
with fresh_module_tree('write_sbom_checksums'), fresh_module_tree('ci_workflow_yaml'):
    _original_sys_path = sys.path
    try:
        sys.path = [str(ROOT / '.github/scripts'), *_original_sys_path]
        SCRIPT = importlib.import_module('write_sbom_checksums')
        _YAML = importlib.import_module('ci_workflow_yaml')
        for _module, _filename in (
            (SCRIPT, 'write_sbom_checksums.py'),
            (_YAML, 'ci_workflow_yaml.py'),
        ):
            _expected = ROOT / '.github/scripts' / _filename
            if not isinstance(_module.__file__, str) or Path(_module.__file__).resolve() != _expected:
                raise ImportError('SBOM test helper resolved outside script directory')
            if (_module.__spec__ is None or not isinstance(_module.__spec__.origin, str)
                    or Path(_module.__spec__.origin).resolve() != _expected):
                raise ImportError('SBOM test helper has an unexpected source origin')
    finally:
        sys.path = _original_sys_path


def _workflow():
    return _YAML.load_mapping((ROOT / '.github/workflows/dockerhub-publish.yml').read_text())


def _owner(items, identity):
    matches = [(index, item) for index,item in enumerate(items) if item.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]


def _build_steps(source):
    items = source['jobs']['build-push'].get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    return items


def _command(item):
    body = item.get('run')
    assert isinstance(body, str), 'literal run field required'
    return body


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


def test_manifest_covers_image_original_notices_and_partial_reports(evidence):
    assert SCRIPT.write_checksums(evidence) == 3
    manifest = (evidence / SCRIPT.MANIFEST).read_text()
    header, records = manifest.split("\n", 1)
    assert header == "# OCI image: " + (evidence / "image-digest.txt").read_text().strip()
    assert sha256_bytes(b"Original notice\r\n") + "  prepared/notice with spaces.txt\n" in manifest
    entries = [line.split("  ", 1) for line in records.splitlines()]
    assert len(entries) == 3
    assert {name for _, name in entries} == {
        "manifest.json", "image-digest.txt", "prepared/notice with spaces.txt",
    }
    # Use the shared streaming hash API, independent of platform CLI dialect.
    # Explicit chunk size keeps this lint-tier test free of config imports.
    assert all(
        sha256_file(evidence / name, chunk_size=4096) == digest
        for digest, name in entries
    )
    (evidence / "prepared/notice with spaces.txt").write_bytes(b"Changed")
    assert [
        name for digest, name in entries
        if sha256_file(evidence / name, chunk_size=4096) != digest
    ] == ["prepared/notice with spaces.txt"]


@pytest.mark.parametrize("problem", ["symlink", "directory-link", "fifo", "newline", "backslash", "digest", "missing-manifest", "size", "total", "entries", "existing", "signature"])
def test_unsafe_or_incomplete_evidence_does_not_produce_a_manifest(evidence, tmp_path, monkeypatch, problem):
    import os
    if problem == "symlink":
        (evidence / "linked").symlink_to(tmp_path / "outside")
    elif problem == "directory-link":
        (evidence / "linked").symlink_to(tmp_path, target_is_directory=True)
    elif problem == "fifo":
        os.mkfifo(evidence / "pipe")
    elif problem == "newline":
        (evidence / "bad\nname").write_bytes(b"x")
    elif problem == "backslash":
        (evidence / "bad\\name").write_bytes(b"x")
    elif problem == "digest":
        (evidence / "image-digest.txt").write_text("sha256:" + "f" * 64)
    elif problem == "missing-manifest":
        (evidence / "manifest.json").unlink()
    elif problem == "size":
        monkeypatch.setattr(SCRIPT, "MAX_FILE_BYTES", 8)
    elif problem == "total":
        monkeypatch.setattr(SCRIPT, "MAX_TOTAL_BYTES", 80)
    elif problem == "entries":
        monkeypatch.setattr(SCRIPT, "MAX_ENTRIES", 2)
    elif problem == "existing":
        (evidence / SCRIPT.MANIFEST).write_bytes(b"keep")
    elif problem == "signature":
        (evidence / SCRIPT.BUNDLE).write_bytes(b"stale bundle")
    with pytest.raises(ValueError):
        SCRIPT.write_checksums(evidence)
    if problem == "existing":
        assert (evidence / SCRIPT.MANIFEST).read_bytes() == b"keep"
    else:
        assert not (evidence / SCRIPT.MANIFEST).exists()


def test_refused_internal_open_leaves_no_partial_manifest(evidence, monkeypatch):
    monkeypatch.setattr(SCRIPT, "open_regular_beneath", lambda *args: None)
    with pytest.raises(ValueError, match="safely"):
        SCRIPT.write_checksums(evidence)
    assert not (evidence / SCRIPT.MANIFEST).exists()


def test_attestation_uses_a_separate_digest_only_signing_job():
    source = _workflow()
    jobs = source['jobs']
    build = jobs['build-push']
    signing = jobs['authenticate-evidence']
    assert build.get('permissions', {}).get('contents') == 'read'
    for key in ('id-token', 'attestations'):
        assert signing.get('permissions', {}).get(key) == 'write'
        assert all(job.get('permissions', {}).get(key) != 'write' for name, job in jobs.items() if name != 'authenticate-evidence')
    assert build.get('outputs', {}).get('evidence_digest') == '${{ steps.evidence_checksums.outputs.digest }}'
    commands = '\n'.join(_command(item) for item in _build_steps(source) if 'run' in item)
    assert commands.count(HASH_FILE_CODE) == 5
    assert 'sha256sum' not in str(source)
    assert signing.get('needs') == 'build-push'
    assert signing.get('if') == "always() && needs.build-push.outputs.evidence_digest != ''"
    assert signing.get('continue-on-error') == 'true'
    items = signing['steps']
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    attest, attestation = _owner(items, 'evidence_attestation')
    retain_signature, signature_retention = _owner(items, 'retain_attestation')
    retain, retention = _owner(items, 'retain_authentication')
    artifacts = [(index, item) for index, item in enumerate(items) if str(item.get('uses', '')).startswith('actions/upload-artifact@') and item.get('with', {}).get('name') == 'container-sbom-authentication']
    assert len(artifacts) == 1 and attest < retain_signature < retain == artifacts[0][0]
    assert artifacts[0][1] is retention, 'retention is the owned authentication upload step'
    inputs = attestation.get('with', {})
    assert inputs.get('subject-name') == 'evidence-checksums.sha256'
    assert inputs.get('subject-digest') == '${{ needs.build-push.outputs.evidence_digest }}'
    assert 'subject-path' not in inputs and inputs.get('push-to-registry') == 'false'
    assert "steps.evidence_attestation.outcome == 'success'" in signature_retention.get('if', '')
    assert "steps.retain_attestation.outcome == 'success'" in retention.get('if', '')
    assert all(not str(item.get('uses', '')).startswith(('actions/checkout', 'actions/download-artifact')) for item in items)
    assert 'GH_TOKEN' not in str(signing) and 'github.token' not in str(signing)
    assert 'Container evidence authentication unavailable' in str(items)
    assert 'steps.retain_authentication.outcome' in str(items)
    assert 'attestation' not in str(_owner(_build_steps(source), 'publish')[1])


def test_uv_signature_result_is_required_before_reporting_authenticated_origin():
    source = _workflow()
    items = _build_steps(source)
    binding, _ = _owner(items, 'uv_binding')
    readable, _ = _owner(items, 'audit_readable')
    verify, verification = _owner(items, 'uv_attestation')
    report, status = _owner(items, 'uv_status')
    checksums, _ = _owner(items, 'evidence_checksums')
    assert binding < readable < verify < report < checksums
    assert "steps.uv_binding.outcome == 'success'" in verification.get('if', '')
    block = _command(verification)
    assert 'set -euo pipefail' in block and verification.get('continue-on-error') == 'true'
    assert 'gh attestation verify index.json --repo astral-sh/uv' in block
    assert 'GH_TOKEN' not in str(verification) and 'github.token' not in str(verification)
    assert '--signer-workflow astral-sh/uv/.github/workflows/build-docker.yml' in block
    assert '--deny-self-hosted-runners --bundle uv-publisher-attestation.jsonl' in block
    assert status.get('env', {}).get('UV_ATTESTATION_OUTCOME') == '${{ steps.uv_attestation.outcome }}'
    assert '::warning::uv publisher provenance unavailable' in _command(status)


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-labels', True), ('missing-verify', False),
    ('duplicate-verify', False), ('subject-env-decoy', False),
    ('registry-env-decoy', False), ('order-inverted', False),
    ('foreign-token', False), ('permission-env-decoy', False),
])
def test_owned_attestation_fields_preserve_evidence_and_token_roles(tmp_path, monkeypatch, variant, accepted):
    import json
    source = _YAML.load_mapping((ROOT / '.github/workflows/dockerhub-publish.yml').read_text())
    build = source['jobs']['build-push']
    steps = build['steps']
    ids = {'Make audit artifacts readable': 'audit_readable',
           'Report uv provenance status': 'uv_status',
           'Report evidence authentication status': 'evidence_status'}
    for item in steps:
        if item.get('name') in ids:
            item['id'] = ids[item['name']]
    verify = next(item for item in steps if item.get('id') == 'uv_attestation')
    signing = source['jobs']['authenticate-evidence']
    signing_steps = signing['steps']
    attest = next(item for item in signing_steps if item.get('id') == 'evidence_attestation')
    if variant == 'renamed-labels':
        for item in steps:
            if 'name' in item:
                item['name'] = 'Display only'
    elif variant == 'missing-verify':
        verify.pop('id')
    elif variant == 'duplicate-verify':
        steps.append(dict(verify))
    elif variant == 'subject-env-decoy':
        attest.setdefault('env', {})['EXAMPLE'] = attest['with'].pop('subject-digest')
    elif variant == 'registry-env-decoy':
        attest['with']['push-to-registry'] = 'true'
        attest.setdefault('env', {})['EXAMPLE'] = 'push-to-registry: false'
    elif variant == 'order-inverted':
        left = next(i for i,item in enumerate(signing_steps) if item.get('id') == 'retain_attestation')
        right = next(i for i,item in enumerate(signing_steps) if item.get('with', {}).get('name') == 'container-sbom-authentication')
        signing_steps[left],signing_steps[right] = signing_steps[right],signing_steps[left]
    elif variant == 'foreign-token':
        verify.setdefault('env', {})['GH_TOKEN'] = '${{ github.token }}'
    elif variant == 'permission-env-decoy':
        signing['permissions'].pop('id-token')
        signing.setdefault('env', {})['EXAMPLE'] = 'id-token: write'
    path = tmp_path / '.github/workflows/dockerhub-publish.yml'
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(source))
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    def verify_fields():
        test_attestation_uses_a_separate_digest_only_signing_job()
        test_uv_signature_result_is_required_before_reporting_authenticated_origin()
    if accepted:
        verify_fields()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify_fields()


