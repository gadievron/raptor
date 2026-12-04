"""The signed manifest binds exact evidence bytes without following foreign paths."""
import importlib.util
from pathlib import Path

import pytest

from core.hash import sha256_bytes, sha256_file

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("write_sbom_checksums", ROOT / ".github/scripts/write_sbom_checksums.py")
SCRIPT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCRIPT)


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
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    scope, rest = workflow.split("  build-push:\n", 1)
    build, rest = rest.split("  authenticate-evidence:\n", 1)
    signing, docs = rest.split("  update-image-docs:\n", 1)
    assert "contents: read" in build
    assert "id-token: write" not in scope + build + docs
    assert "attestations: write" not in scope + build + docs
    assert "id-token: write" in signing and "attestations: write" in signing
    assert "evidence_digest: ${{ steps.evidence_checksums.outputs.digest }}" in build
    assert "sha256sum \"${RUNNER_TEMP}/container-sbom/evidence-checksums.sha256\"" in build
    assert "needs: build-push" in signing
    assert "if: always() && needs.build-push.outputs.evidence_digest != ''" in signing
    assert "continue-on-error: true" in signing.split("    steps:", 1)[0]
    assert "subject-name: evidence-checksums.sha256" in signing
    assert "subject-digest: ${{ needs.build-push.outputs.evidence_digest }}" in signing
    assert "subject-path:" not in signing
    assert "actions/checkout" not in signing and "actions/download-artifact" not in signing
    assert "GH_TOKEN" not in signing and "github.token" not in signing
    assert "push-to-registry: false" in signing
    assert "steps.evidence_attestation.outcome == 'success'" in signing
    assert signing.index("Retain evidence signature bundle") < signing.index("Upload evidence authentication bundle")
    assert "name: container-sbom-authentication" in signing
    assert "steps.retain_authentication.outcome" in signing
    assert "Container evidence authentication unavailable" in signing
    publishing = build.split("      - name: Publish verified image\n", 1)[1]
    assert "attestation" not in publishing


def test_uv_signature_result_is_required_before_reporting_authenticated_origin():
    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    binding = workflow.index("      - name: Bind installed uv to its publisher image")
    readable = workflow.index("      - name: Make audit artifacts readable")
    verify = workflow.index("      - name: Verify and retain uv publisher attestation")
    report = workflow.index("      - name: Report uv provenance status")
    checksums = workflow.index("      - name: Hash retained container evidence")
    assert binding < readable < verify < report < checksums
    block = workflow[verify:report]
    assert "steps.uv_binding.outcome == 'success'" in block
    assert "set -euo pipefail" in block and "continue-on-error: true" in block
    assert "gh attestation verify index.json --repo astral-sh/uv" in block
    assert "GH_TOKEN" not in block and "github.token" not in block
    assert "--signer-workflow astral-sh/uv/.github/workflows/build-docker.yml" in block
    assert "--deny-self-hosted-runners --bundle uv-publisher-attestation.jsonl" in block
    assert "steps.uv_attestation.outcome" in workflow[report:checksums]
    assert "::warning::uv publisher provenance unavailable" in workflow[report:checksums]


@pytest.mark.parametrize("fail_read", [False, True])
def test_checksum_step_exports_the_digest_of_the_original_manifest(evidence, tmp_path, fail_read):
    import os
    import re
    import subprocess
    import sys
    import textwrap

    workflow = (ROOT / ".github/workflows/dockerhub-publish.yml").read_text()
    body = workflow.split("      - name: Hash retained container evidence\n", 1)[1]
    block = re.search(r"^        run: \|\n((?:          .*\n|\n)+)", body, re.M).group(1)
    runtime = tmp_path / "runner"
    runtime.mkdir()
    original = evidence.rename(runtime / "container-sbom")
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "python3").symlink_to(sys.executable)
    # Keep the Linux workflow literal, but hash real bytes on every host.
    hash_tool = tools / "sha256sum"
    hash_tool.write_text("#!" + sys.executable + "\n" + 'import hashlib, pathlib, sys\nif len(sys.argv) != 2 or sys.argv[1].startswith("-"):\n    raise SystemExit(64)\npath = pathlib.Path(sys.argv[1])\nwith path.open("rb") as source:\n    digest = hashlib.sha256()\n    for chunk in iter(lambda: source.read(65536), b""):\n        digest.update(chunk)\nprint(digest.hexdigest() + "  " + str(path))\n')
    hash_tool.chmod(0o700)
    if fail_read:
        failing_hash = tools / "sha256sum"
        failing_hash.write_text("#!/bin/sh\nexit 91\n")
        failing_hash.chmod(0o700)
    outputs = tmp_path / "outputs"
    result = subprocess.run(["bash", "-euo", "pipefail", "-c", textwrap.dedent(block)],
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
