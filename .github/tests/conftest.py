"""Shared measurements of the read-only checkout for whole-tree CI tests."""
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def whole_repo_import_graph():
    """Build the real graph once per process for both CI scoper suites.

    Synthetic repositories and mutation tests still build their own graphs.
    Collect entry-script references in the same AST pass used by dispatch.
    """
    import sys
    from unittest.mock import patch

    from core.testing.module_registry import module_registry_scope

    repo = Path(__file__).resolve().parents[2]
    scripts = repo / ".github/scripts"
    with (
        patch.object(sys, "path", [str(scripts), *sys.path]),
        module_registry_scope("codeql_scope") as modules,
    ):
        from codeql_scope import build_graph, discover_py_files

        source = modules["codeql_scope"]
        expected = (scripts / "codeql_scope.py").resolve()
        if source.__file__ is None or Path(source.__file__).resolve() != expected:
            raise ImportError("Import graph helper belongs to a different checkout")
        spec = source.__spec__
        if (spec is None or spec.loader is None or spec.origin is None
                or Path(spec.origin).resolve() != expected):
            raise ImportError("Import graph helper has a foreign import origin")

    references = {
        literal: set() for root in (repo / "bin", repo / "libexec")
        for script in root.rglob("*") if script.is_file()
        for literal in (str(script.relative_to(repo)), script.name)
    }
    files = discover_py_files(repo)
    reverse, failures = build_graph(files, repo, literal_references=references)
    return files, reverse, failures, references, repo


@pytest.fixture
def sbom_license_data():
    """Share the original report input factory with its CLI checks."""
    import base64
    import hashlib
    import json

    from core.oci.evidence import subject

    def sha(data):
        return "sha256:" + hashlib.sha256(data).hexdigest()


    def inputs(tmp_path):
        config = json.dumps({"os": "linux", "architecture": "amd64", "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "a" * 64]}}).encode()
        manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": sha(config), "size": len(config)},
                               "layers": [{"digest": "sha256:" + "b" * 64, "size": 1, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]}).encode()
        native = {"schema": {"version": "16.1.11"}, "source": {"type": "image", "name": "example/image", "version": sha(manifest), "metadata": {"manifestDigest": sha(manifest), "imageID": sha(config),
                  "manifest": base64.b64encode(manifest).decode(), "config": base64.b64encode(config).decode()}},
                  "descriptor": {"configuration": {"search": {"scope": "squashed"}}},
                  "files": [{"location": {"path": "/usr/bin/known"}}], "artifacts": [{"id": "package", "name": "example", "version": "1", "type": "npm", "licenses": [{"value": "MIT"}]}]}
        raw = json.dumps(native).encode()
        provenance = {"inputs": [{"sha256": hashlib.sha256(raw).hexdigest()}], "packages": [{"id": "package", "name": "example", "gaps": []}],
                      "notice_evidence": {"subject": subject(native)[0], "packages": [{"id": "package", "status": "notice_candidate_captured", "files": [{"path": "/LICENSE", "catalogue_layer_diff_id": "layer", "sha256": "c" * 64, "content_kind": "notice_candidate"}], "gaps": []}]}}
        (tmp_path / "prepared").mkdir()
        (tmp_path / "syft.json").write_bytes(raw)
        save(tmp_path, provenance)
        return native, provenance, sha(manifest)


    def save(root, provenance):
        (root / "prepared/provenance.json").write_text(json.dumps(provenance))


    return inputs, save


@pytest.fixture
def _load_watchdog():
    """Give each caller a fresh supervisor module without invoking its CLI."""
    def load():
        import sys
        from unittest.mock import patch

        from core.testing.module_registry import fresh_module_tree

        script = Path(__file__).resolve().parents[1] / "scripts/pytest_session_watchdog.py"
        with fresh_module_tree("pytest_session_watchdog"), patch.object(
            sys, "path", [str(script.parent), *sys.path]
        ):
            import pytest_session_watchdog as module

        if module.__file__ is None or Path(module.__file__).resolve() != script:
            raise ImportError("Watchdog belongs to a different source tree")
        spec = module.__spec__
        if (spec is None or spec.loader is None or spec.origin is None
                or Path(spec.origin).resolve() != script):
            raise ImportError("Watchdog has a foreign import origin")
        return module

    return load
