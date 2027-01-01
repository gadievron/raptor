"""CycloneDX notice references retain distinct evidence in encounter order."""
from copy import deepcopy
import hashlib

import pytest

from packages.sca.sbom_notices import append_notices


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def test_append_notices_preserves_reference_order_and_full_equality():
    def row(name):
        return {'notice_file': name, 'sha256': _sha(name.encode()), 'content_kind': 'notice_candidate'}

    def reference(name, comment='Captured notice_candidate; applicable terms remain unreviewed'):
        return {'type': 'evidence', 'url': name, 'hashes': [{'alg': 'SHA-256', 'content': row(name)['sha256']}],
                'comment': comment}

    existing = ['other', {'url': []}, {'type': 'website', 'url': 'site'}, reference('a'),
                {**reference('b'), 'extra': True}]
    components = {'child': {'externalReferences': deepcopy(existing)}, 'owner': {'bom-ref': 'owner'}}
    packages = {'child': {}, 'owner': {'SPDXID': 'owner'}}
    context = {'owner_package_id': 'owner', 'scope': 'enclosing_distro_package',
               'files': [row('b'), row('a'), row('b')]}
    child = {'id': 'child', 'files': [row('c'), row('a'), row('b'), row('c')],
             'distro_owner_context': {'checksum_matched_notices': [context]}}
    summary = {'scope': 'test', 'packages': [child, {'id': 'owner', 'files': []}]}
    append_notices({}, {}, components, packages, summary)

    enclosing = 'Enclosing distro package notice context; component coverage unreviewed'
    assert components['child']['externalReferences'] == existing + [
        reference('c'), reference('b'), reference('b', enclosing), reference('a', enclosing)]
    assert 'externalReferences' not in components['owner']


@pytest.mark.parametrize('size', [16, 64, 256])
def test_append_notices_limits_comparisons_to_matching_urls(size):
    comparisons = 0

    class CountingReference(dict):
        def __eq__(self, other):
            nonlocal comparisons
            comparisons += 1
            return super().__eq__(other)

    files = [{'notice_file': str(i), 'sha256': _sha(str(i).encode()), 'content_kind': 'notice_candidate'}
             for i in range(size)]
    refs = [CountingReference(type='website', url=row['notice_file']) for row in files]
    components = {'child': {'externalReferences': refs}, 'owner': {'bom-ref': 'owner'}}
    context = {'owner_package_id': 'owner', 'scope': 'enclosing_python_distribution', 'files': files}
    child = {'id': 'child', 'files': files, 'python_record_owner_context': {'checksum_matched_notices': [context]}}
    append_notices({}, {}, components, {'child': {}, 'owner': {'SPDXID': 'owner'}},
                   {'scope': 'test', 'packages': [child]})
    assert len(refs) == 3 * size
    assert comparisons <= 2 * size
