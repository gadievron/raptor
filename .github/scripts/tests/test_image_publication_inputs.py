"""Check Dockerfile inputs, registry responses and publication filters as data."""
from __future__ import annotations

from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

with (
    fresh_module_tree("test_ci_publish_scope"),
    patch.object(sys, "path", [str(Path(__file__).resolve().parent), *sys.path]),
):
    import test_ci_publish_scope as _owner

_expected = Path(__file__).with_name("test_ci_publish_scope.py").resolve()
_spec = _owner.__spec__
if (_owner.__file__ is None or Path(_owner.__file__).resolve() != _expected
        or _spec is None or _spec.name != "test_ci_publish_scope" or _spec.loader is None
        or _spec.origin is None or Path(_spec.origin).resolve() != _expected):
    raise ImportError("image publication fixtures belong to a different checkout")

_registered_helpers = _owner._registered_helpers
SCRIPTS = _owner.SCRIPTS
image = _owner.image


@pytest.mark.parametrize('text,expected', [
    ('COPY --from=base /uv /uv\nCOPY --chown=0:0 a b /dest/', ['a', 'b']),
    ('COPY ["file with spaces", "/dest"]', ['file with spaces']),
    ('COPY\ta /dest', ['a']), ('COPY a \\\n b /dest', ['a', 'b']),
])
def test_copy_syntax(text, expected):
    assert image.copy_sources(text) == expected


@pytest.mark.parametrize('source', ['$VARIABLE', '../outside', '/absolute', 'https://example.invalid/source'])
def test_unresolved_sources_are_not_silently_omitted(source):
    with pytest.raises(ValueError):
        image.copy_sources(f'COPY {source} /dest')


@pytest.mark.parametrize('valid,labels', [(True, True), (True, False), (False, True)])
def test_registry_label_requires_verified_config_digest(monkeypatch, valid, labels):
    import hashlib
    import io
    import json
    config = json.dumps({'config': {'Labels': {image.LABEL: 'a' * 64} if labels else {}}}).encode()
    digest = 'sha256:' + (hashlib.sha256(config).hexdigest() if valid else '0' * 64)
    class Opener:
        def open(self, request, timeout):
            if request.full_url.startswith('https://auth.docker.io/'):
                return io.BytesIO(b'{"token":"public-read-only"}')
            assert request.get_header('Authorization') == 'Bearer public-read-only'
            if '/manifests/' in request.full_url:
                return io.BytesIO(json.dumps({'config': {'digest': digest}}).encode())
            return io.BytesIO(config)
    monkeypatch.setattr(image.urllib.request, 'build_opener', lambda *args: Opener())
    assert image.published_fingerprint() == ('a' * 64 if valid and labels else None)


def test_registry_redirect_does_not_forward_auth_to_cdn():
    request = image.urllib.request.Request('https://registry-1.docker.io/blob', headers={'Authorization': 'Bearer read-only'})
    redirected = image.RegistryRedirects().redirect_request(request, None, 302, 'Moved', {}, 'https://cdn.example.invalid/blob')
    assert redirected.get_header('Authorization') is None
    with pytest.raises(ValueError):
        image.RegistryRedirects().redirect_request(request, None, 302, 'Moved', {}, 'http://cdn.example.invalid/blob')


def test_every_actual_image_input_can_wake_the_publish_workflow():
    """A future COPY outside .devcontainer must also extend the event filter."""
    import ast
    import re
    root = SCRIPTS.parents[1]
    workflow = (root / '.github/workflows/dockerhub-publish.yml').read_text()
    patterns = [ast.literal_eval(value) for value in re.findall(r"^      - ('[^']*')$", workflow, re.MULTILINE)]
    sources = image.BUILD_INPUTS + image.OPTIONAL_INPUTS + image.copy_sources((root / image.DOCKERFILE).read_text())
    sources += image.attribute_inputs(sources)
    def covered(source):
        source = source.rstrip('/')
        return any(source == p or p == '**/.gitattributes' and source.endswith('/.gitattributes') or p.endswith('/**') and
                   (source == p[:-3] or source.startswith(p[:-3] + '/')) for p in patterns)
    assert all(covered(source) for source in sources), [source for source in sources if not covered(source)]
    assert covered(image.SCOPE_SCRIPT)  # selector changes must still wake the scope job
    assert 'schedule:' in workflow  # mutable external image/package inputs need refreshing
