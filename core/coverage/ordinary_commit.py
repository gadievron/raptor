def _committed_snapshot_result(entry, *, out_dir=None):
    """Serve the EXACT verified owned DATA snapshot, never a live input alias.

    Legacy rows retain their original behavior. A NEW G row is deep-captured
    before all artifact I/O; neither live-field mutation during that I/O nor
    caller mutation of a returned snapshot changes another serve's DATA.
    """
    if not has_descriptor(entry):
        return entry,None
    captured_cost = None
    try:
        from . import journal_mac
        if type(entry) is dict:
            captured = None
            raw = _closed_json(entry)
        else:
            captured = _closed_json(_entry_fields(entry))
            raw = {name:value for name,value in captured.items() if value is not None}
            raw["schema_version"] = captured["schema_version"]
        cost = raw.get("cost_usd")
        if type(cost) in (int,float) and _FINITE(cost) and cost >= 0:
            captured_cost = cost
        value = descriptor(raw)
        # Authenticate namespace before any descriptor-controlled filesystem read.
        if value is None or not journal_mac.verify_row(raw, raw.get("integrity")):
            return None,captured_cost
        run_path = raw.get("run_path")
        if type(run_path) is not str or not Path(run_path).is_absolute():
            return None,captured_cost
        root = Path(run_path).resolve()
        if out_dir is not None and Path(out_dir).resolve() != root:
            return None,captured_cost
        binding = journal_mac.audit_log_run_binding(root)
        if binding != value["run_binding"]:
            return None,captured_cost
        artifact = _read_artifact(root, value)
        if (artifact is None or frozenset(artifact) != _ARTIFACT_KEYS
                or artifact.get("version") != 1 or type(artifact.get("version")) is not int
                or artifact.get("role") != ROLE or artifact.get("commit_id") != value["commit_id"]
                or artifact.get("run_binding") != binding
                or artifact.get("linearization") != "original-ordinary-g-cas-v1"
                or artifact.get("signed_row_sha256") != signed_row_sha256(raw)
                or artifact.get("descriptor_sha256") != hashlib.sha256(_canonical(value)).hexdigest()
                or not journal_mac.verify_ordinary_commit(artifact, artifact.get("integrity"), binding)):
            return None,captured_cost
        if not predecessor_admitted(value['predecessor_commit'],root):
            return None,captured_cost
        if captured is None:
            return raw,captured_cost
        served = _construct_g_record(_original_journal_layout(),captured)
        _identity_set(_G_FAMILY_SEEN,served,True)
        return served,captured_cost
    except Exception as error:
        if _owner_stop(error):
            raise
        return None,captured_cost
def committed_snapshot(entry, *, out_dir=None):
    """The exact verified clone. Predicate-only admission cannot serve DATA."""
    return _committed_snapshot_result(entry,out_dir=out_dir)[0]
def require_no_reuse(entry):
    if has_descriptor(entry):
        raise ValueError("ordinary_G_zero_cost_reuse_and_reemission_unsupported")
def write_original_commit(snapshot):
    """Only an exact actual semantic-CAS snapshot may mint this artifact."""
    from core.audit.ordinary_primary_publication import original_commit_payload
    from . import journal_mac
    from core.atomic_fs import write_bytes_atomically
    # This original producer reader verifies private exact snapshot registration;
    # arbitrary caller payload, a signed row or public ACK cannot mint a commit.
    root, value, raw, payload = original_commit_payload(snapshot)
    token = journal_mac.mint_ordinary_commit(payload, value["run_binding"])
    if token is None:
        raise ValueError("ordinary_commit_signing_key_unavailable")
    document = {**payload, "integrity": token}
    encoded = _canonical(document)
    if len(encoded) > MAX_ARTIFACT:
        raise ValueError("ordinary_commit_artifact_bound")
    path = root / _artifact_relative(value)
    write_bytes_atomically(path, encoded, root=root, replace=False, mode=0o600)
    # Atomic helper has best-effort parent fsync; live durable ACK is STRICT.
    _strict_sync_directory(path.parent)
    _strict_sync_directory(root)
    if _read_artifact(root, value) != document or not row_admitted(raw, out_dir=root):
        raise ValueError("ordinary_commit_readback_unavailable")
    return document
