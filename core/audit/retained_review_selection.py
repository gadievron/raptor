"""Select signed historical report DATA; never issue native/G/source authority.

The live family issuer separately proves the original retained prior and final
canonical slot. This loader serves only its exact admitted signed journal row,
not a generation match, model field, cached DTO, or recovered runtime owner.
"""
from pathlib import Path


_FLAGS = ('authoritative', 'native_sdk_attested', 'current_source_authority', 'mechanical_proof')
_MAX_SITES = 512
_MAX_BINDINGS = 64


def _closed_dict(value, bound=128):
    return (type(value) is dict and len(value) <= bound
            and all(type(key) is str and len(key)<=128 for key in dict.keys(value)))


def _flags(value):
    return (_closed_dict(value, 4) and set(value) == set(_FLAGS)
            and all(value[name] is False for name in _FLAGS))


def _site(value):
    if (type(value) is not list or len(value) != 3
            or type(value[0]) is not str or not 0 < len(value[0]) <= 1024
            or type(value[1]) is not str or not 0 < len(value[1]) <= 512
            or type(value[2]) is not int or not 0 < value[2] <= 1_000_000_000):
        return None
    return tuple(value)


def _hex(value, size):
    return (type(value) is str and len(value) == size
            and all(char in '0123456789abcdef' for char in value))


def _binding(value):
    if (not _closed_dict(value, 2) or set(value) != {'commit_id', 'row_sha256'}
            or not _hex(value['commit_id'], 32) or not _hex(value['row_sha256'], 64)):
        return None
    return value['commit_id'], value['row_sha256']


def _frontier(value):
    if type(value) is not list or not 1 <= len(value) <= _MAX_BINDINGS:
        return None
    rows = [_binding(row) for row in value]
    if any(row is None for row in rows) or len(set(rows)) != len(rows):
        return None
    return frozenset(rows)


def _callee_snapshot(value):
    """Return a full finalizer snapshot; an empty list clears old choices."""
    if (not _closed_dict(value) or set(value) != {'schema_version', 'role', 'flags', 'selections'}
            or type(value['schema_version']) is not int or value['schema_version'] != 1
            or type(value['role']) is not str or value['role'] != 'original-callee-retained-selection-DATA'
            or not _flags(value['flags']) or type(value['selections']) is not list
            or len(value['selections']) > _MAX_SITES):
        return None
    result = {}
    for row in value['selections']:
        if (not _closed_dict(row) or set(row) != {'occurrence', 'prior_binding',
                'fresh_unadopted_bindings', 'observed_bindings', 'reason', 'flags'}
                or not _flags(row['flags']) or type(row['reason']) is not str
                or row['reason'] not in ('original_callee_known_work_failed_before_ACK',
                    'original_callee_known_work_failed_after_ACK', 'original_callee_unknown_work_failed')):
            return None
        site = _site(row['occurrence'])
        prior = _binding(row['prior_binding'])
        frontier = _frontier(row['observed_bindings'])
        fresh = row['fresh_unadopted_bindings']
        if (site is None or site in result or prior is None or frontier is None
                or prior not in frontier or type(fresh) is not list or len(fresh) > _MAX_BINDINGS):
            return None
        fresh = [_binding(binding) for binding in fresh]
        if (any(binding is None or binding not in frontier or binding == prior for binding in fresh)
                or len(set(fresh)) != len(fresh)):
            return None
        result[site] = (prior, frontier)
    return result


def _study_snapshot(value):
    """Use only the separate study role in the latest full panel export."""
    if (not _closed_dict(value) or type(value.get('schema_version')) is not int
            or value['schema_version'] != 1 or type(value.get('role')) is not str
            or value['role'] != 'original-returned-panel-history-not-authority'
            or not _flags(value.get('flags'))):
        return None
    retained, bindings, selected = (value.get('retained_dispositions', []),
        value.get('publication_bindings', []), value.get('selections'))
    if (type(retained) is not list or len(retained) > _MAX_SITES
            or type(bindings) is not list or len(bindings) > _MAX_SITES
            or type(selected) is not list or len(selected) > _MAX_SITES):
        return None
    result = {}
    for row in retained:
        if not _closed_dict(row):
            return None
        role = row.get('role')
        if type(role) is not str:
            return None
        if role != 'original-study-retained-historical-DATA':
            continue  # Existing caller receipts keep their original consumer.
        if (not _flags(row.get('flags')) or type(row.get('reason')) is not str
                or row['reason'] not in ('original_study_known_work_failed_before_ACK',
                    'original_study_known_work_failed_after_ACK',
                    'original_study_partial_work_failed_before_ACK')):
            return None
        site = _site(row.get('occurrence'))
        generation, ids = row.get('prior_generation'), row.get('prior_record_ids')
        frontier = _frontier(row.get('observed_bindings'))
        if (site is None or site in result or not _hex(generation, 32)
                or type(ids) is not list or not 2<=len(ids)<=16
                or any(not _hex(identity, 32) for identity in ids)
                or len(set(ids)) != len(ids) or frontier is None):
            return None
        choices = [binding for binding in bindings if _closed_dict(binding)
            and _site(binding.get('occurrence')) == site
            and type(binding.get('generation')) is str and binding['generation'] == generation
            and type(binding.get('record_ids')) is list and 2<=len(binding['record_ids'])<=16
            and all(_hex(identity, 32) for identity in binding['record_ids'])
            and binding['record_ids'] == ids]
        matching = [choice for choice in selected if _closed_dict(choice)
            and _site(choice.get('occurrence')) == site
            and type(choice.get('generation')) is str and choice['generation'] == generation
            and type(choice.get('record_ids')) is list and 2<=len(choice['record_ids'])<=16
            and all(_hex(identity, 32) for identity in choice['record_ids'])
            and choice['record_ids'] == ids]
        if len(choices) != 1 or len(matching) != 1:
            return None
        pair = _binding({name: choices[0].get(name) for name in ('commit_id', 'row_sha256')})
        if pair is None or pair not in frontier:
            return None
        result[site] = (pair, frontier)
    return result


def select_retained_review_entries(out_dir, entries):
    """Return (owned selected rows, unavailable sites, DATA limitations).

    A later full family snapshot supersedes every earlier snapshot, including
    when empty. An observed same-occurrence commit frontier prevents a stale
    export overriding newer work or confusing G1/G2 with the same generation.
    This predicate is not usable as a source/native/Flow/SDK admission receipt.
    """
    from .record import load_verified_audit_log
    from core.coverage.ordinary_commit import committed_snapshot, descriptor, _raw_snapshot, signed_row_sha256
    root = Path(out_dir)
    latest = {}
    for event in load_verified_audit_log(root):
        if not _closed_dict(event, 1024):
            continue
        action = event.get('action')
        if type(action) is not str:
            continue
        if action == 'original_callee_retained_selection_snapshot':
            latest['callee'] = event.get('callee_retention')
        elif action == 'original_panel_canonical_selection_snapshot':
            latest['study'] = event.get('panel_history')
    requested, blocked, problems = {}, set(), []
    for family, payload in latest.items():
        rows = _callee_snapshot(payload) if family == 'callee' else _study_snapshot(payload)
        if rows is None:
            problems.append('Signed historical review selection unavailable')
            if _closed_dict(payload):
                suspect=payload.get('selections' if family=='callee' else 'retained_dispositions')
                if type(suspect) is list and len(suspect)<=_MAX_SITES:
                    for row in suspect:
                        if not _closed_dict(row):continue
                        role=row.get('role')
                        if family=='study' and (type(role) is not str or role!='original-study-retained-historical-DATA'):continue
                        site=_site(row.get('occurrence'))
                        if site is not None:blocked.add(site)
            continue
        for site, selection in rows.items():
            if site in requested and requested[site] != selection:
                blocked.add(site)
            else:
                requested[site] = selection
    if not requested:
        return {}, blocked, problems
    from .journal import load_entries
    available = {}
    for entry in load_entries(root,fresh=True):
        try:
            owned = committed_snapshot(entry, out_dir=root)
            if owned is None:
                continue
            claim = descriptor(owned)
            site = tuple(claim['occurrence'])
            if site not in requested:
                continue
            pair = claim['commit_id'], signed_row_sha256(_raw_snapshot(owned))
            rows = available.setdefault(site, {})
            if len(rows) >= _MAX_BINDINGS and pair not in rows:
                blocked.add(site)
            else:
                rows[pair] = owned
        except (ValueError, TypeError, AttributeError, OSError, RecursionError):
            continue
    result = {}
    for site, (prior, frontier) in requested.items():
        rows = available.get(site, {})
        if site in blocked or frozenset(rows) != frontier or prior not in rows:
            blocked.add(site)
            problems.append('Signed historical review selection unavailable')
            continue
        result[site] = rows[prior]  # Serve the SAME owned admitted clone.
    return result, blocked, list(dict.fromkeys(problems))
